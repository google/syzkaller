// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/email/lore"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
)

var (
	flagVerbose = flag.Bool("verbose", false, "enable verbose output")
)

func main() {
	flag.Parse()
	ctx := context.Background()
	manifest := NewManifestSource(`https://lore.kernel.org`)
	fetcher := &SeriesFetcher{
		gitRepoFolder: `/git-repo`, // Set in deployment.yaml.
		client:        app.DefaultClient(),
		manifest:      manifest,
		archives:      archivesToPoll(),
	}
	go manifest.Loop(ctx)

	// On start, look at the last week of messages.
	nextFrom := time.Now().Add(-time.Hour * 24 * 7)
	for {
		oldFrom := nextFrom
		// Then, parse last 30 minutes every 15 minutes.
		nextFrom = time.Now().Add(-time.Minute * 15)
		err := fetcher.Update(ctx, oldFrom)
		if err != nil {
			app.Errorf("fetching failed: %v", err)
		}
		time.Sleep(15 * time.Minute)
	}
}

func archivesToPoll() []string {
	cfg, err := app.Config()
	if err != nil {
		app.Fatalf("failed to fetch the config: %v", err)
	}
	if len(cfg.LoreArchives) == 0 {
		app.Fatalf("the list of archives to poll is empty")
	}
	return cfg.LoreArchives
}

type SeriesFetcher struct {
	gitRepoFolder string
	client        *api.Client
	manifest      *ManifestSource
	archives      []string
}

func (sf *SeriesFetcher) Update(ctx context.Context, from time.Time) error {
	log.Printf("querying email threads since %v", from)

	manifest := sf.manifest.Get(ctx)
	if manifest == nil {
		return fmt.Errorf("failed to query the manifest data")
	}
	var list []lore.EmailReader
	for _, name := range sf.archives {
		info, ok := manifest[name]
		if !ok {
			return fmt.Errorf("manifest has no info for %q", name)
		}
		url := info.LastEpochURL()
		log.Printf("polling %s", url)

		folderName := sanitizeName(name)
		if folderName == "" {
			return fmt.Errorf("invalid archive name: %q", name)
		}
		repoPath := filepath.Join(sf.gitRepoFolder, archiveEpochDir(folderName, info.Epochs-1))
		gitRepo := vcs.NewLKMLRepo(repoPath)
		// TODO: by querying only the last archive, we risk losing the series that are split between both.
		// But for now let's ignore this possibility.
		_, err := gitRepo.Poll(url, "master")
		if err != nil {
			return fmt.Errorf("failed to poll %q: %w", url, err)
		}
		if err := cleanupOldArchiveEpochs(sf.gitRepoFolder, folderName, info.Epochs-1); err != nil {
			return fmt.Errorf("failed to clean up old epochs for %q: %w", name, err)
		}
		// We could have been fetching the emails precisely starting from the last Update() attempt,
		// but since we may only save it once the whole series is there, it's easier to just look at all
		// the recent messages.
		repoList, err := lore.ReadArchive(gitRepo, "", from)
		if err != nil {
			return err
		}
		log.Printf("queried %d emails", len(repoList))
		list = append(list, repoList...)
	}

	var emails []*lore.Email
	idToReader := map[string]lore.EmailReader{}
	cfg, err := app.Config()
	if err != nil {
		return fmt.Errorf("failed to fetch the config: %w", err)
	}
	ownEmails := cfg.EmailReporting.OwnEmails()
	for _, item := range list {
		// TODO: this could be done in several threads.
		rawBody, err := item.Read()
		if err != nil {
			return fmt.Errorf("failed to read email %s: %w", item.Hash, err)
		}
		email, err := lore.Parse(rawBody, ownEmails, nil)
		if err != nil {
			log.Printf("failed to parse email: %v", err)
			continue
		}
		idToReader[email.MessageID] = item
		emails = append(emails, email)
	}
	log.Printf("extracted: %d", len(list))

	allSeries := lore.PatchSeries(emails)
	log.Printf("collected %d series", len(allSeries))

	for _, series := range allSeries {
		if *flagVerbose {
			logSeries(series)
		}
		err := sf.handleSeries(ctx, cfg, series, idToReader)
		if err != nil {
			app.Errorf("failed to save the series: %v", err)
		}
	}
	return nil
}

func archiveEpochDir(archive string, epoch int) string {
	return filepath.Join("epochs", archive, strconv.Itoa(epoch))
}

func cleanupOldArchiveEpochs(root, archive string, currentEpoch int) error {
	epochRoot := filepath.Join(root, "epochs", archive)
	entries, err := os.ReadDir(epochRoot)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		epoch, err := strconv.Atoi(entry.Name())
		if err == nil && epoch != currentEpoch {
			if err := os.RemoveAll(filepath.Join(epochRoot, entry.Name())); err != nil {
				return err
			}
		}
	}
	// Remove the pre-epoch directory used by older versions.
	return os.RemoveAll(filepath.Join(root, archive))
}

func (sf *SeriesFetcher) handleSeries(ctx context.Context, cfg *app.AppConfig, series *lore.Series,
	idToReader map[string]lore.EmailReader) error {
	if series.Corrupted != "" {
		log.Printf("skipping %s because of %q", series.MessageID, series.Corrupted)
		return nil
	}
	first := series.Patches[0]
	var directRequest bool
	if cfg.DirectList != "" {
		canonicalDirect := email.CanonicalEmail(cfg.DirectList)
		directRequest = slices.ContainsFunc(first.RawCc, func(addr string) bool {
			return email.CanonicalEmail(addr) == canonicalDirect
		})
	}
	reportLevel := api.ReportLevelBugs
	if directRequest {
		reportLevel = api.ReportLevelAll
	}
	if first.OwnEmail {
		// If another bot instance reads the same mailing list, we don't want to
		// spam it back. So we still fuzz the series, but don't report the results.
		reportLevel = api.ReportLevelNone
	}
	date := first.Date
	if date.IsZero() || date.After(time.Now()) {
		// We cannot fully trust dates from the mailing list as some of them are very weird, e.g.
		// https://lore.kernel.org/all/20770915-nolibc-run-user-v1-1-3caec61726dc@weissschuh.net/raw.
		date = time.Now()
	}
	apiSeries := &api.Series{
		ExtID:             series.MessageID,
		AuthorEmail:       first.Author,
		Title:             series.Subject,
		Version:           series.Version,
		SubjectTags:       series.Tags,
		Link:              lore.LinkToMessage(series.MessageID),
		PublishedAt:       date,
		BaseCommitHint:    series.BaseCommitHint,
		XStable:           series.XStable,
		XKernelTestBranch: series.XKernelTestBranch,
	}
	// Only developer backports with an explicit stable version in the subject/tags are skipped here.
	// Upstream bug fixes that just Cc stable@vger.kernel.org are processed as normal upstream series.
	if apiSeries.IsStableBackport() {
		log.Printf("skipping stable backport %s (%s)", series.MessageID, series.Subject)
		return nil
	}
	sp := seriesProcessor{}
	for i, patch := range series.Patches {
		raw, err := idToReader[patch.MessageID].Read()
		if err != nil {
			return fmt.Errorf("failed to extract %q: %w", patch.MessageID, err)
		}
		body, err := sp.Process(raw)
		if err != nil {
			// Fall back to the raw message.
			body = raw
			log.Printf("failed to parse %d: %v", i, err)
		}
		apiSeries.Patches = append(apiSeries.Patches, api.SeriesPatch{
			Seq:   patch.Seq,
			Title: patch.Subject,
			Link:  "https://lore.kernel.org/all/" + patch.MessageID,
			Body:  body,
		})
	}
	if len(series.CoverCc) > 0 && series.XStable == "review" {
		coverSp := seriesProcessor{}
		for _, email := range series.CoverCc {
			coverSp[email] = struct{}{}
		}
		apiSeries.Cc = coverSp.Emails()
	} else {
		apiSeries.Cc = sp.Emails()
	}
	ret, err := sf.client.UploadSeries(ctx, apiSeries)
	if err != nil {
		return fmt.Errorf("failed to save series: %w", err)
	} else if !ret.Saved {
		log.Printf("series %s already exists in the DB", series.MessageID)
		return nil
	}

	_, err = sf.client.UploadSession(ctx, &api.NewSession{
		ExtID:         series.MessageID,
		DirectRequest: directRequest,
		ReportLevel:   reportLevel,
	})
	if err != nil {
		return fmt.Errorf("failed to request a fuzzing session: %w", err)
	}
	log.Printf("series %s saved to the DB", series.MessageID)
	return nil
}

type seriesProcessor map[string]struct{}

var errFailedToParse = errors.New("failed to parse the email")

func (sp seriesProcessor) Process(raw []byte) ([]byte, error) {
	msg, err := email.Parse(bytes.NewReader(raw), nil, nil, nil)
	if err != nil {
		return raw, fmt.Errorf("%w: %w", errFailedToParse, err)
	}
	for _, email := range msg.Cc {
		sp[email] = struct{}{}
	}
	return []byte(msg.Body), nil
}

func (sp seriesProcessor) Emails() []string {
	return slices.Sorted(maps.Keys(sp))
}

func logSeries(series *lore.Series) {
	log.Printf("series ID=%s Subject=%s Patches=%d Version=%d Corrupted=%q",
		series.MessageID, series.Subject, len(series.Patches), series.Version,
		series.Corrupted)
	for _, m := range series.Patches {
		log.Printf("  #%d ID=%s Subject=%s", m.Seq, m.MessageID, m.Subject)
	}
}

var sanitizeNameRe = regexp.MustCompile("[^a-zA-Z0-9]+")

func sanitizeName(str string) string {
	return sanitizeNameRe.ReplaceAllString(str, "")
}
