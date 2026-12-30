// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/manager"
	"github.com/google/syzkaller/pkg/manager/diff"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/repro"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
	"github.com/google/syzkaller/syz-cluster/pkg/build"
	"github.com/google/syzkaller/syz-cluster/pkg/fuzz"
	"github.com/google/syzkaller/syz-cluster/pkg/fuzzconfig"
	"github.com/google/syzkaller/syz-cluster/pkg/triage"
	"github.com/google/syzkaller/syz-cluster/pkg/workspace"
	"golang.org/x/sync/errgroup"
)

var (
	flagConfig       = flag.String("config", "", "path to the fuzz config")
	flagSession      = flag.String("session", "", "session ID")
	flagBaseBuild    = flag.String("base_build", "", "base build ID")
	flagPatchedBuild = flag.String("patched_build", "", "patched build ID")
	flagTime         = flag.String("time", "1h", "how long to fuzz")
	flagWorkdir      = flag.String("workdir", "/workdir", "base workdir path")
	flagTestName     = flag.String("test_name", "", "test name")
	flagRepository   = flag.String("repository", "", "path to a kernel checkout")
)

func main() {
	flag.Parse()
	if *flagConfig == "" || *flagSession == "" || *flagTime == "" || *flagTestName == "" {
		app.Fatalf("--config, --session, --time and --test_name must be set")
	}
	client := app.DefaultClient()
	d, err := time.ParseDuration(*flagTime)
	if err != nil {
		app.Fatalf("invalid --time: %v", err)
	}
	if !prog.GitRevisionKnown() {
		log.Fatalf("the binary is built without the git revision information")
	}

	config := readFuzzConfig()
	ctx := context.Background()
	if err := reportStatus(ctx, config, client, api.TestRunning, nil); err != nil {
		app.Fatalf("failed to report the test: %v", err)
	}

	artifactsDir := filepath.Join(*flagWorkdir, "artifacts")
	osutil.MkdirAll(artifactsDir)
	store := &manager.DiffFuzzerStore{BasePath: artifactsDir}

	// Until there's a way to pass the log.Logger object and capture all,
	// use the global log collection.
	const MB = 1000000
	log.EnableLogCaching(100000, 10*MB)

	start := time.Now()
	triager := &findingTriager{
		client:   client,
		store:    store,
		deadline: start.Add(d + postFuzzTriageTimeout),
	}
	setupCtx, setupCancel := context.WithTimeout(ctx, 5*time.Minute)
	if err := triager.setupAI(setupCtx, config); err != nil {
		log.Logf(0, "AI triage is disabled: %v", err)
	} else {
		defer triager.aiClient.Close()
	}
	setupCancel()
	// Let the fuzzer continue while the previous findings are being triaged.
	reproduced := make(chan *diff.Bug, 64)
	var wg sync.WaitGroup
	wg.Go(func() { triager.Loop(ctx, reproduced) })

	// We want to only cancel the run() operation in order to be able to also report
	// the final test result back.
	runCtx, cancel := context.WithDeadline(context.Background(), start.Add(d))
	defer cancel()
	err = run(runCtx, config, client, d, store, reproduced)
	status := api.TestPassed // TODO: what about TestFailed?
	if errors.Is(err, fuzz.ErrSkipFuzzing) {
		status = api.TestSkipped
	} else if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		app.Errorf("the step failed: %v", err)
		status = api.TestError
	}
	log.Logf(0, "fuzzing is finished")
	logFinalState(store)
	close(reproduced)
	wg.Wait()
	if err := reportStatus(ctx, config, client, status, store); err != nil {
		app.Fatalf("failed to update the test: %v", err)
	}
}

func readFuzzConfig() *api.FuzzConfig {
	raw, err := os.ReadFile(*flagConfig)
	if err != nil {
		app.Fatalf("failed to read config: %v", err)
		return nil
	}
	var req api.FuzzConfig
	err = json.Unmarshal(raw, &req)
	if err != nil {
		app.Fatalf("failed to unmarshal request: %v, %s", err, raw)
		return nil
	}
	return &req
}

func logFinalState(store *manager.DiffFuzzerStore) {
	log.Logf(0, "status at the end:\n%s", store.PlainTextDump())

	// There can be findings that we did not report only because we failed
	// to come up with a reproducer.
	// Let's log such cases so that it's easier to find and manually review them.
	const countCutOff = 10
	for _, bug := range store.List() {
		if bug.Base.Crashes == 0 && bug.Patched.Crashes >= countCutOff {
			log.Logf(0, "possibly patched-only: %s", bug.Title)
		}
	}
}

func run(ctx context.Context, config *api.FuzzConfig, client *api.Client,
	timeout time.Duration, store *manager.DiffFuzzerStore, reproduced chan<- *diff.Bug) error {
	series, err := client.GetSessionSeries(ctx, *flagSession)
	if err != nil {
		return fmt.Errorf("failed to query the series info: %w", err)
	}

	base, err := fuzzconfig.GenerateBase(config)
	if err != nil {
		return fmt.Errorf("failed to prepare base config: %w", err)
	}
	base.Workdir = filepath.Join(*flagWorkdir, "base")
	patched, err := fuzzconfig.GeneratePatched(config)
	if err != nil {
		return fmt.Errorf("failed to prepare patched config: %w", err)
	}
	patched.Workdir = filepath.Join(*flagWorkdir, "patched")

	// These are saved by the build step.
	baseSymbols, err := build.ReadSymbolHashes("/base")
	if err != nil {
		log.Errorf("failed to read base symbol hashes: %v", err)
	}
	patchedSymbols, err := build.ReadSymbolHashes("/patched")
	if err != nil {
		log.Errorf("failed to read patched symbol hashes: %v", err)
	}
	log.Logf(0, "extracted %d text symbol hashes for base and %d for patched",
		len(baseSymbols.Text), len(patchedSymbols.Text))

	eg, groupCtx := errgroup.WithContext(ctx)
	statusCtx, stopStatus := context.WithCancel(groupCtx)
	eg.Go(func() error {
		defer stopStatus()
		return fuzz.Run(groupCtx, &fuzz.Params{
			Base:           base,
			Patched:        patched,
			BaseSymbols:    baseSymbols,
			PatchedSymbols: patchedSymbols,
			Config:         config,
			Series:         series,
			Timeout:        timeout,
			Store:          store,
			OnBaseCrash: func(ctx context.Context, title string) {
				err := client.UploadBaseFinding(ctx, &api.BaseFindingInfo{
					BuildID: *flagBaseBuild,
					Title:   title,
				})
				if err != nil {
					app.Errorf("failed to report a base kernel crash %q: %v", title, err)
				}
			},
			OnBug: func(_ context.Context, bug *diff.Bug) {
				reproduced <- bug
			},
			ShouldIgnoreCrash: func(ctx context.Context, title string) (bool, error) {
				ret, err := client.BaseFindingStatus(ctx, &api.BaseFindingInfo{
					BuildID: *flagBaseBuild,
					Title:   title,
				})
				if err != nil {
					return false, err
				}
				if ret.Observed {
					log.Logf(1, "crash %q is already known", title)
				}
				return ret.Observed, nil
			},
		})
	})
	const (
		updatePeriod         = 5 * time.Minute
		artifactUploadPeriod = 30 * time.Minute
	)
	lastArtifactUpdate := time.Now()
	eg.Go(func() error {
		defer log.Logf(0, "status reporting terminated")
		for {
			select {
			case <-statusCtx.Done():
				return nil
			case <-time.After(updatePeriod):
			}
			var useStore *manager.DiffFuzzerStore
			if time.Since(lastArtifactUpdate) > artifactUploadPeriod {
				lastArtifactUpdate = time.Now()
				useStore = store
			}
			err := reportStatus(statusCtx, config, client, api.TestRunning, useStore)
			if err != nil {
				app.Errorf("failed to update status: %v", err)
			}
		}
	})
	return eg.Wait()
}

func reportStatus(ctx context.Context, config *api.FuzzConfig, client *api.Client,
	status string, store *manager.DiffFuzzerStore) error {
	testResult := &api.SessionTest{
		SessionID:      *flagSession,
		TestName:       *flagTestName,
		BaseBuildID:    *flagBaseBuild,
		PatchedBuildID: *flagPatchedBuild,
		Result:         status,
		Log:            []byte(log.CachedLogOutput()),
	}
	err := client.UploadSessionTest(ctx, testResult)
	if err != nil {
		return fmt.Errorf("failed to upload the status: %w", err)
	}
	if store == nil {
		return nil
	}
	tarGzReader, err := compressArtifacts(store.BasePath)
	if errors.Is(err, errWriteOverLimit) {
		app.Errorf("the artifacts archive is too big to upload")
	} else if err != nil {
		return fmt.Errorf("failed to compress the artifacts dir: %w", err)
	} else {
		err = client.UploadTestArtifacts(ctx, *flagSession, *flagTestName, tarGzReader)
		if err != nil {
			return fmt.Errorf("failed to upload the status: %w", err)
		}
	}
	return nil
}

func reportFinding(ctx context.Context, client *api.Client,
	crashReport *report.Report, reproResult *repro.Result,
	aiResult *triage.AIFindingTriageResult) error {
	finding := &api.RawFinding{
		SessionID: *flagSession,
		TestName:  *flagTestName,
		Title:     crashReport.Title,
		Report:    crashReport.Report,
		Log:       crashReport.Output,
	}
	if reproResult != nil {
		if reproResult.Prog != nil {
			finding.SyzRepro = reproResult.Prog.Serialize()
			finding.SyzReproOpts = reproResult.Opts.Serialize()
		}
		if reproResult.CRepro {
			var err error
			finding.CRepro, err = reproResult.CProgram()
			if err != nil {
				app.Errorf("failed to generate C program: %v", err)
			}
		}
	}
	if aiResult != nil {
		finding.ConfirmedByAI = aiResult.Introduced
		finding.TriageTrajectory = aiResult.Trajectory
	}
	return client.UploadFinding(ctx, finding)
}

func compressArtifacts(dir string) (io.Reader, error) {
	var buf bytes.Buffer
	lw := &LimitedWriter{
		writer: &buf,
		// Don't create an archive larger than 128MB.
		limit: 128 * 1000 * 1000,
	}
	err := osutil.TarGzDirectory(dir, lw)
	if err != nil {
		return nil, err
	}
	return &buf, nil
}

type LimitedWriter struct {
	written int
	limit   int
	writer  io.Writer
}

var errWriteOverLimit = errors.New("the writer exceeded the limit")

func (lw *LimitedWriter) Write(p []byte) (n int, err error) {
	if len(p)+lw.written > lw.limit {
		return 0, errWriteOverLimit
	}
	n, err = lw.writer.Write(p)
	lw.written += n
	return
}

// Stop AI triage early enough to still upload the final results before the Argo step times out.
const postFuzzTriageTimeout = 30 * time.Minute

// findingTriager runs AI triage of the findings and reports them.
type findingTriager struct {
	client   *api.Client
	store    *manager.DiffFuzzerStore
	deadline time.Time

	aiClient *triage.AIClient
	series   *api.Series
}

// Loop handles the reproduced findings as they arrive. Once the channel is closed (= the fuzzing is
// over), it proceeds to the crashes that were left unreproduced.
func (t *findingTriager) Loop(ctx context.Context, reproduced <-chan *diff.Bug) {
	// A bug may arrive twice: first with a syz reproducer, then with a C one.
	results := map[string]*triage.AIFindingTriageResult{}
	for bug := range reproduced {
		title := bug.Report.Title
		aiResult, ok := results[title]
		if !ok && t.aiClient != nil && !bug.Report.Corrupted && len(bug.Report.Report) > 0 {
			var err error
			aiResult, err = t.evaluate(ctx, title, bug.Report.Report)
			if err != nil {
				log.Logf(0, "no AI triage for reproduced finding %q: %v", title, err)
			}
			results[title] = aiResult
		}
		// The bug is confirmed by a reproducer, so report it regardless of the AI triage result.
		if err := reportFinding(ctx, t.client, bug.Report, bug.Repro, aiResult); err != nil {
			app.Errorf("failed to report a finding %q: %v", title, err)
		}
	}
	if t.aiClient == nil {
		return
	}
	for _, bug := range fuzz.FilterFindingCandidates(t.store.List()) {
		if err := t.processUnreproduced(ctx, bug); err != nil {
			log.Logf(0, "failed to process unreproduced finding %q: %v", bug.Title, err)
		}
	}
}

func (t *findingTriager) setupAI(ctx context.Context, config *api.FuzzConfig) error {
	if *flagRepository == "" {
		return errors.New("--repository is not set")
	}
	appConfig, err := app.Config()
	if err != nil {
		return fmt.Errorf("failed to load app config: %w", err)
	}
	if appConfig.AI.Empty() {
		return errors.New("AI is not configured")
	}
	t.series, err = t.client.GetSessionSeries(ctx, *flagSession)
	if err != nil {
		return fmt.Errorf("failed to query series: %w", err)
	}
	if t.series.IsStableRC() {
		return errors.New("stable RC series are not supported")
	}
	tracer := &debugtracer.GenericTracer{TraceWriter: log.VerboseWriter(0)}
	if err := setupTriageWorkspace(config, t.series, tracer); err != nil {
		return fmt.Errorf("failed to prepare workspace: %w", err)
	}
	t.aiClient, err = triage.NewAIClient(ctx, appConfig, tracer)
	return err
}

func setupTriageWorkspace(config *api.FuzzConfig, series *api.Series, tracer debugtracer.DebugTracer) error {
	ws, err := workspace.New(*flagRepository, tracer)
	if err != nil {
		return fmt.Errorf("failed to initialize workspace: %w", err)
	}

	if _, err := ws.Checkout(config.BaseTree, config.BaseCommit, series.PatchBodies()); err != nil {
		return fmt.Errorf("failed to checkout and apply patches: %w", err)
	}
	if err := ws.CommitPatches(); err != nil {
		return fmt.Errorf("failed to commit patches: %w", err)
	}
	return nil
}

func (t *findingTriager) evaluate(ctx context.Context, title string,
	reportBytes []byte) (*triage.AIFindingTriageResult, error) {
	ctx, cancel := context.WithDeadline(ctx, t.deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	log.Logf(0, "evaluating finding %q with AI", title)
	aiResult, err := t.aiClient.EvaluateFinding(ctx, t.series, string(reportBytes), *flagRepository)
	if aiResult != nil && len(aiResult.Trajectory) > 0 {
		t.store.SaveFile(title, "triage.html", aiResult.Trajectory)
	}
	if err != nil {
		return nil, fmt.Errorf("AI evaluation failed: %w", err)
	}
	return aiResult, nil
}

func (t *findingTriager) processUnreproduced(ctx context.Context, bug manager.DiffBug) error {
	reportBytes, err := os.ReadFile(filepath.Join(t.store.BasePath, bug.Patched.Report))
	if err != nil {
		return fmt.Errorf("failed to read report: %w", err)
	}
	aiResult, err := t.evaluate(ctx, bug.Title, reportBytes)
	if err != nil {
		return err
	}

	var logBytes []byte
	if bug.Patched.CrashLog != "" {
		var readErr error
		logBytes, readErr = os.ReadFile(filepath.Join(t.store.BasePath, bug.Patched.CrashLog))
		if readErr != nil {
			return fmt.Errorf("failed to read crash log: %w", readErr)
		}
	}

	if aiResult.Introduced {
		log.Logf(0, "AI confirmed unreproduced finding %q was introduced by patch series (reason: %s)",
			bug.Title, aiResult.Reasoning)
		err := reportFinding(ctx, t.client, &report.Report{
			Title:  bug.Title,
			Report: reportBytes,
			Output: logBytes,
		}, nil, aiResult)
		if err != nil {
			return fmt.Errorf("failed to upload AI-confirmed finding: %w", err)
		}
	} else {
		log.Logf(0, "AI rejected unreproduced finding %q (reason: %s)", bug.Title, aiResult.Reasoning)
		if *flagBaseBuild != "" {
			if bErr := t.client.UploadBaseFinding(ctx, &api.BaseFindingInfo{
				BuildID: *flagBaseBuild,
				Title:   bug.Title,
			}); bErr != nil {
				return fmt.Errorf("failed to upload base finding: %w", bErr)
			}
		}
	}
	return nil
}
