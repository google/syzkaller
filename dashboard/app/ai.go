// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"maps"
	"math/rand"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/spanner"
	"github.com/google/syzkaller/dashboard/app/aidb"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	aflowhtml "github.com/google/syzkaller/pkg/aflow/trajectory/html"
	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/email/lore"
	"github.com/google/syzkaller/pkg/gerrit"
	"github.com/google/syzkaller/pkg/html"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report/crash"
	"github.com/google/syzkaller/pkg/subsystem"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
	db "google.golang.org/appengine/v2/datastore"
	"google.golang.org/appengine/v2/log"
)

type uiAIJobsPage struct {
	Header          *uiHeader
	Jobs            []*uiAIJob
	Workflows       []string
	CurrentWorkflow string
	ShowAborted     bool
	ManualWorkflows []ManualWorkflowSpec
	Managers        []string
	HasNextPage     bool
	NextCursorTime  string
	NextCursorID    string
	HasPrevPage     bool
	PrevCursorTime  string
	PrevCursorID    string
}

func (p *uiAIJobsPage) GetJobs() []*uiAIJob {
	return p.Jobs
}

func (p *uiAIJobsPage) IsAdmin() bool {
	return p.Header.Admin
}

func (p *uiAIJobsPage) ShowTestOnManager() bool {
	return false
}

type ManualWorkflowSpec struct {
	Name        string
	Type        ai.WorkflowType
	Description string
	Fields      []ManualWorkflowField
}

type ManualWorkflowField struct {
	ID           string
	Title        string
	Placeholder  string
	DefaultValue string
	Required     bool
	Hidden       bool
	IsDBColumn   bool
	Options      []string
}

const (
	maxAIJobDoneErrorLen     = 1 << 20
	maxAIJobListErrorSummary = 200
	aiErrorPlaceholder       = "log-in to see details"
)

func manualAIWorkflows(cfg *Config) []ManualWorkflowSpec {
	if cfg == nil || cfg.AI == nil {
		return nil
	}
	defaultRepo, defaultBranch := cfg.mainRepoBranch()
	ret := []ManualWorkflowSpec{
		{
			Name: string(ai.WorkflowPatching),
			Type: ai.WorkflowPatching,
			Fields: []ManualWorkflowField{
				{
					ID:       "ReproC",
					Title:    "C reproducer",
					Required: true,
				},
				{
					ID:     "ReproSyz",
					Hidden: true,
				},
				{
					ID:     "ReproOpts",
					Hidden: true,
				},
				{
					ID:           "BaseRepository",
					DefaultValue: cfg.AI.BaseRepository,
					Hidden:       true,
				},
				{
					ID:           "BaseBranch",
					DefaultValue: cfg.AI.BaseBranch,
					Hidden:       true,
				},
				{
					ID:           "BaseCommit",
					DefaultValue: cfg.AI.BaseCommit,
					Hidden:       true,
				},
			},
		},
		{
			Name: string(ai.WorkflowReproC),
			Type: ai.WorkflowReproC,
			Fields: []ManualWorkflowField{
				{
					ID:          "BugDescription",
					Title:       "Bug Description",
					Placeholder: "Describe the bug here...",
					Required:    true,
				},
				{
					ID:           "KernelRepo",
					Title:        "Kernel repo git address",
					DefaultValue: defaultRepo,
					Required:     true,
				},
				{
					ID:           "KernelCommit",
					Title:        "Kernel Commit Hash or branch name",
					DefaultValue: defaultBranch,
					Required:     true,
				},
			},
		},
	}
	for i := range ret {
		ret[i].Fields = append(ret[i].Fields,
			ManualWorkflowField{
				ID:           "TargetOS",
				DefaultValue: targets.Linux,
				Hidden:       true,
			},
			ManualWorkflowField{
				ID:           "TargetArch",
				Title:        "Target Arch",
				DefaultValue: targets.AMD64,
				Required:     true,
				Hidden:       ret[i].Type != ai.WorkflowReproC,
				Options:      aiSupportedArches,
			},
			ManualWorkflowField{
				ID:          "ExternalBugID",
				Title:       "External Bug ID",
				Placeholder: "e.g. b/12345",
				IsDBColumn:  true,
			},
		)
	}
	return ret
}

func getManualWorkflowSpec(cfg *Config, name string) *ManualWorkflowSpec {
	specs := manualAIWorkflows(cfg)
	if i := slices.IndexFunc(specs, func(s ManualWorkflowSpec) bool { return s.Name == name }); i != -1 {
		return &specs[i]
	}
	return nil
}

type uiAIJobArg struct {
	Key   string
	Value string
	Large bool
}

type uiAIJobPage struct {
	Header *uiHeader
	Job    *uiAIJob
	// The slice contains the same single Job, just for HTML templates convenience.
	Jobs               []*uiAIJob
	Args               []*uiAIJobArg
	CrashReport        template.HTML
	TrajectoryHTML     template.HTML
	History            []*uiJobReviewHistory
	CurrentStage       string
	NextStage          string
	CanPushToReporting bool
	CanSetCorrectness  bool
	Reportings         []*uiJobReporting
	CanRestart         bool
	TestJobs           *uiJobList
	Managers           []string
	DefaultManager     string
}

func (p *uiAIJobPage) GetJobs() []*uiAIJob {
	return p.Jobs
}

func (p *uiAIJobPage) IsAdmin() bool {
	return p.Header.Admin
}

func (p *uiAIJobPage) ShowTestOnManager() bool {
	// The page has a separate form that also lets one select the manager.
	return false
}

type uiAIJobDetails struct {
	Job        *uiAIJob
	Trajectory []*aflowhtml.UIAITrajectorySpan
	Args       []*uiAIJobArg
}

type uiJobReporting struct {
	Reporting *aidb.JobReporting
	Comments  []*aidb.JobComment
	Link      string
}

type uiJobReviewHistory struct {
	Date    time.Time
	User    string
	Correct string
	Source  string
	Stage   string
	Error   string
}

type uiPatchVersion struct {
	Version     int
	Stage       string
	Reported    time.Time
	Link        string
	JobID       string
	JobLink     string
	ReportingID string
	CanIterate  bool
}

type uiAIJob struct {
	ID               string
	Link             string
	Workflow         string
	Description      string
	DescriptionLink  string
	ExternalBugID    string
	AgentName        string
	Created          time.Time
	Started          time.Time
	Finished         time.Time
	CodeRevision     string
	CodeRevisionLink string
	Error            string
	ErrorSummary     string
	Correct          string
	CorrectTitle     string
	Results          []*uiAIResult
	IsCurrent        bool
	CanTestOnManager bool
}

type uiAIResult struct {
	Name   string
	IsBool bool
	Value  any
}

func handleAIJobsPage(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	if r.Method == http.MethodPost {
		if err := handleAIJobCreate(ctx, r, hdr); err != nil {
			hdr.Message = err.Error()
		} else {
			hdr.Message = fmt.Sprintf("AI workflow %v is created", r.PostFormValue("ai-job-create"))
		}
	}
	currentWorkflow := r.FormValue("workflow")
	showAborted := r.FormValue("show_aborted") != ""

	cursorTimeStr := r.FormValue("cursor_time")
	var cursorTime time.Time
	if cursorTimeStr != "" {
		t, err := time.Parse(time.RFC3339Nano, cursorTimeStr)
		if err != nil {
			return fmt.Errorf("%w: invalid cursor_time %q", ErrClientBadRequest, cursorTimeStr)
		}
		cursorTime = t
	}
	cursorIDStr := r.FormValue("cursor_id")
	reverse := r.FormValue("reverse") != ""
	const limit = 300

	jobs, err := aidb.LoadNamespaceJobsSummary(ctx, hdr.Namespace, &aidb.JobFilter{
		Workflow:    currentWorkflow,
		ShowAborted: showAborted,
		CursorTime:  cursorTime,
		CursorID:    cursorIDStr,
		Reverse:     reverse,
		Limit:       limit + 1,
	})
	if err != nil {
		return err
	}

	hasNextPage := false
	hasPrevPage := false

	if reverse {
		if len(jobs) > limit {
			hasPrevPage = true
			jobs = jobs[1:]
		}
		if cursorTimeStr != "" {
			hasNextPage = true
		}
	} else {
		if len(jobs) > limit {
			hasNextPage = true
			jobs = jobs[:limit]
		}
		if cursorTimeStr != "" {
			hasPrevPage = true
		}
	}

	var nextCursorTime string
	var nextCursorID string
	var prevCursorTime string
	var prevCursorID string

	if len(jobs) > 0 {
		firstJob := jobs[0]
		prevCursorTime = firstJob.Created.Format(time.RFC3339Nano)
		prevCursorID = firstJob.ID

		lastJob := jobs[len(jobs)-1]
		nextCursorTime = lastJob.Created.Format(time.RFC3339Nano)
		nextCursorID = lastJob.ID
	}

	jobs, err = filterJobsAccess(ctx, r, jobs)
	if err != nil {
		return err
	}

	var uiJobs []*uiAIJob
	for _, job := range jobs {
		uiJobs = append(uiJobs, makeUIAIJob(job))
	}
	if !hdr.Admin {
		sanitizeUIJobs(uiJobs...)
	}
	workflows, err := aidb.LoadActiveWorkflows(ctx)
	if err != nil {
		return err
	}
	workflowNames := []string{aidb.WorkflowAll, aidb.WorkflowNeedsModeration}
	for _, w := range workflows {
		workflowNames = append(workflowNames, w.Name)
	}
	slices.Sort(workflowNames)
	if currentWorkflow == "" {
		currentWorkflow = aidb.WorkflowAll
	}
	managers, err := CachedManagerList(ctx, hdr.Namespace)
	if err != nil {
		return err
	}
	slices.Sort(managers)

	cfg := getNsConfig(ctx, hdr.Namespace)
	page := &uiAIJobsPage{
		Header:          hdr,
		Jobs:            uiJobs,
		Workflows:       workflowNames,
		CurrentWorkflow: currentWorkflow,
		ShowAborted:     showAborted,
		ManualWorkflows: manualAIWorkflows(cfg),
		Managers:        managers,
		HasNextPage:     hasNextPage,
		NextCursorTime:  nextCursorTime,
		NextCursorID:    nextCursorID,
		HasPrevPage:     hasPrevPage,
		PrevCursorTime:  prevCursorTime,
		PrevCursorID:    prevCursorID,
	}

	if r.FormValue("json") == "1" {
		w.Header().Set("Content-Type", "application/json")
		return writeJSONVersionOf(w, page)
	}

	return serveTemplate(w, "ai_jobs.html", page)
}

func handleAIJobCreate(ctx context.Context, r *http.Request, hdr *uiHeader) error {
	if !hdr.AIActions {
		return ErrAccess
	}
	workflow := r.PostFormValue("ai-job-create")

	if workflow == "" {
		return fmt.Errorf("%w: workflow is required", ErrClientBadRequest)
	}

	cfg := getNsConfig(ctx, hdr.Namespace)
	spec := getManualWorkflowSpec(cfg, workflow)
	if spec == nil {
		return fmt.Errorf("%w: manual workflow schema for %v not found", ErrClientBadRequest, workflow)
	}

	args := map[string]any{}

	if config := r.PostFormValue("KernelConfig"); config != "" {
		args["KernelConfig"] = config
	} else if manager := r.PostFormValue("KernelConfigManager"); manager != "" {
		build, err := lastManagerBuild(ctx, hdr.Namespace, manager)
		if err != nil {
			return fmt.Errorf("%w: failed to get manager build config: %w", ErrClientBadRequest, err)
		}
		args["KernelConfigID"] = build.KernelConfig
		args["KernelConfigManager"] = manager
		args["VMType"] = build.BuildEnv.VMType
	} else {
		return fmt.Errorf("%w: either a custom kernel config or a manager is required", ErrClientBadRequest)
	}

	for _, field := range spec.Fields {
		if field.Hidden {
			args[field.ID] = field.DefaultValue
			continue
		}
		val := r.PostFormValue(field.ID)
		if field.Required && val == "" {
			return fmt.Errorf("%w: %v is required", ErrClientBadRequest, field.Title)
		}
		if field.IsDBColumn {
			continue
		}
		args[field.ID] = val
	}

	externalBugID := strings.TrimSpace(r.PostFormValue("ExternalBugID"))
	_, err := aidb.CreateJob(ctx, &aidb.Job{
		Type:          spec.Type,
		Workflow:      workflow,
		Namespace:     hdr.Namespace,
		ExternalBugID: spanner.NullString{StringVal: externalBugID, Valid: externalBugID != ""},
		Args:          spanner.NullJSON{Valid: true, Value: args},
	})
	return err
}

func getJobStageInfo(ctx context.Context, job *aidb.Job) (*aidb.JobReporting, *AIPatchStageConfig, error) {
	reportings, err := aidb.LoadJobReportings(ctx, job.ID)
	if err != nil {
		return nil, nil, err
	}
	var latest *aidb.JobReporting
	currentStage := ""
	nsCfg := getNsConfig(ctx, job.Namespace)

	if len(reportings) > 0 && nsCfg.AI != nil && len(nsCfg.AI.Stages) > 0 {
		stageMap := make(map[string]*aidb.JobReporting)
		for _, r := range reportings {
			stageMap[r.Stage] = r
		}
		for _, v := range slices.Backward(nsCfg.AI.Stages) {
			stageName := v.Name
			if r, ok := stageMap[stageName]; ok {
				latest = r
				currentStage = stageName
				break
			}
		}
	}

	var nextStageCfg *AIPatchStageConfig
	if nsCfg.AI != nil && len(nsCfg.AI.Stages) > 0 {
		nextStageCfg, _ = determineNextStage(ctx, nsCfg.AI, job, currentStage)
	}
	return latest, nextStageCfg, nil
}

func handleAIJobPagePost(ctx context.Context, job *aidb.Job, r *http.Request, hdr *uiHeader) (string, error) {
	action := r.PostFormValue("action")
	if action == "" {
		return "", nil
	}
	if !hdr.AIActions {
		return "", ErrAccess
	}
	user := currentUser(ctx)
	if user == nil {
		return "", ErrAccess
	}

	switch action {
	case "restart":
		if err := checkJobRestartable(job, hdr.AIActions); err != nil {
			return "", err
		}
		newJobID, err := aidb.RestartJob(ctx, job.ID)
		// If the same job is already queued, redirect to the queued job.
		if err != nil && !errors.Is(err, aidb.ErrDuplicateJob) {
			return "", err
		}
		return newJobID, nil

	case "push_to_reporting":
		if !job.Finished.Valid || job.Error != "" {
			return "", fmt.Errorf("job is in wrong state to be modified")
		}
		return "", handleAIJobPagePushToReporting(ctx, job, "", user.Email)

	case "set_correctness":
		if !job.Finished.Valid || job.Error != "" {
			return "", fmt.Errorf("job is in wrong state to be modified")
		}
		correct := r.PostFormValue("correct")
		return "", handleAIJobPageCorrectness(ctx, job, correct, "", user.Email)

	case "test_repro_c":
		if job.Workflow != string(ai.WorkflowReproC) {
			return "", fmt.Errorf("%w: only C reproducer jobs can be tested", ErrClientBadRequest)
		}
		return handleAITestReproCJob(ctx, job, user.Email, r)

	default:
		return "", fmt.Errorf("%w: unknown action %q", ErrClientBadRequest, action)
	}
}

func handleAIJobPagePushToReporting(ctx context.Context, job *aidb.Job, userName, userEmail string) error {
	if !aiJobUsesReportingStages(ctx, job) {
		return fmt.Errorf("job is not configured to use AI reporting stages")
	}
	if job.Type != ai.WorkflowPatching {
		return fmt.Errorf("only patching jobs can be manually pushed to reporting")
	}

	if err := checkJobUpstreamable(job); err != nil {
		return err
	}

	reportings, err := aidb.LoadJobReportings(ctx, job.ID)
	if err != nil {
		return err
	}
	if len(reportings) > 0 {
		return fmt.Errorf("job already has reportings")
	}

	nsCfg := getNsConfig(ctx, job.Namespace)
	stageCfg, err := determineNextStage(ctx, nsCfg.AI, job, "")
	if err != nil {
		return err
	}
	if stageCfg == nil {
		return fmt.Errorf("no valid next stage found")
	}

	upstreamedBy := email.FormatAddress(userName, userEmail)
	args := aidb.UpstreamReportArgs{
		Job: job,
		Reporting: &aidb.JobReporting{
			Stage:        stageCfg.Name,
			Source:       stageCfg.ServingIntegration,
			Version:      spanner.NullInt64{Int64: 1, Valid: true},
			UpstreamedAt: spanner.NullTime{Time: aidb.TimeNow(ctx), Valid: true},
			UpstreamedBy: spanner.NullString{StringVal: upstreamedBy, Valid: upstreamedBy != ""},
		},
		NoParallel:    stageCfg.NoParallelReports,
		CommandSource: SourceWebUI,
		CommandExtID:  "",
		User:          userEmail,
		Reason:        "Manual push to reporting",
	}
	if err := aidb.UpstreamReportCommand(ctx, args); err != nil {
		return fmt.Errorf("failed to upstream job: %w", err)
	}
	return nil
}

func handleAIJobPageCorrectness(ctx context.Context, job *aidb.Job, correct, userName, userEmail string) error {
	if aiJobUsesReportingStages(ctx, job) {
		return fmt.Errorf("correctness cannot be set manually for jobs reported via stages")
	}

	switch correct {
	case aiCorrectnessCorrect:
		currentReporting, _, err := getJobStageInfo(ctx, job)
		if err != nil {
			return err
		}
		var cmdErr error
		if err := checkJobUpstreamable(job); err == nil {
			cmdErr = processUpstreamSubcommand(ctx, job, currentReporting, &dashapi.SendExternalCommandReq{
				Source:     SourceWebUI,
				Author:     userEmail,
				AuthorName: userName,
			})
		} else {
			cmdErr = aidb.UpstreamReportCommand(ctx, aidb.UpstreamReportArgs{
				Job:           job,
				CommandSource: SourceWebUI,
				User:          userEmail,
			})
		}
		if cmdErr != nil {
			return cmdErr
		}
	case aiCorrectnessIncorrect:
		err := aidb.RejectReportCommand(ctx, aidb.RejectReportArgs{
			Job:           job,
			CommandSource: SourceWebUI,
			CommandExtID:  "",
			User:          userEmail,
			Reason:        "",
		})
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unknown correct value %q", ErrClientBadRequest, correct)
	}
	job, err := aidb.LoadJob(ctx, job.ID)
	if err != nil {
		return err
	}
	return aiJobApplyLabels(ctx, job)
}

func buildUIJobChain(ctx context.Context, r *http.Request, job *aidb.Job, uiJob *uiAIJob) ([]*uiAIJob, error) {
	lineage, err := loadPatchLineage(ctx, job.ID)
	if err == nil && len(lineage) > 0 {
		var chainJobs []*aidb.Job
		for _, item := range slices.Backward(lineage) {
			chainJobs = append(chainJobs, item.Job)
		}
		chainJobs, err = filterJobsAccess(ctx, r, chainJobs)
		if err != nil {
			return nil, err
		}
		var uiJobs []*uiAIJob
		for _, j := range chainJobs {
			if j.ID == job.ID {
				uiJob.IsCurrent = true
				uiJobs = append(uiJobs, uiJob)
			} else {
				uiJobs = append(uiJobs, makeUIAIJob(j))
			}
		}
		return uiJobs, nil
	}
	uiJob.IsCurrent = true
	return []*uiAIJob{uiJob}, nil
}

func loadAndFilterJob(ctx context.Context, r *http.Request) (*aidb.Job, error) {
	job, err := aidb.LoadJob(ctx, r.FormValue("id"))
	if err != nil {
		if errors.Is(err, aidb.ErrNotFound) {
			return nil, fmt.Errorf("failed to query the job: %w", ErrClientNotFound)
		}
		return nil, err
	}
	if jobs, err := filterJobsAccess(ctx, r, []*aidb.Job{job}); err != nil {
		return nil, err
	} else if len(jobs) == 0 {
		return nil, ErrAccess
	}
	return job, nil
}

func checkJobRestartable(job *aidb.Job, userHasAIActions bool) error {
	if !userHasAIActions {
		return ErrAccess
	}
	if job.Type == ai.WorkflowPatchIteration {
		return fmt.Errorf("%w: cannot restart a patch iteration workflow", ErrClientBadRequest)
	}
	if !job.Finished.Valid {
		return fmt.Errorf("%w: cannot restart a running job", ErrClientBadRequest)
	}
	if job.Error == "" {
		return fmt.Errorf("%w: cannot restart a successful job", ErrClientBadRequest)
	}
	return nil
}

func determineJobActions(ctx context.Context, job *aidb.Job, hdr *uiHeader,
	uiReportings []*uiJobReporting) (bool, bool, bool) {
	usesReportingStages := aiJobUsesReportingStages(ctx, job)

	canPushToReporting := false
	if len(uiReportings) == 0 && job.Type == ai.WorkflowPatching && job.Finished.Valid && job.Error == "" {
		if usesReportingStages && checkJobUpstreamable(job) == nil {
			canPushToReporting = true
		}
	}

	canSetCorrectness := !usesReportingStages
	canRestart := checkJobRestartable(job, hdr.AIActions) == nil

	return canPushToReporting, canSetCorrectness, canRestart
}

func handleAIJobPage(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	job, err := loadAndFilterJob(ctx, r)
	if err != nil {
		return err
	}
	hdr, err := commonHeader(ctx, r, w, job.Namespace)
	if err != nil {
		return err
	}

	newJobID, err := handleAIJobPagePost(ctx, job, r, hdr)
	if err != nil {
		return err
	}
	if newJobID != "" {
		redirectURL := newJobID
		if !strings.HasPrefix(redirectURL, "/") {
			redirectURL = "/ai_job?id=" + newJobID
		}
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return nil
	}

	trajectory, err := aidb.LoadTrajectory(ctx, job.ID)
	if err != nil {
		return err
	}
	uiHistory, err := LoadUIJobReviewHistory(ctx, job.ID)
	if err != nil {
		return err
	}

	currentStageStr, nextStageStr, err := getJobStageNames(ctx, job)
	if err != nil {
		return err
	}

	var args map[string]any
	if job.Args.Valid {
		args = job.Args.Value.(map[string]any)
	}
	uiArgs, crashReport, err := formatUIJobArgs(ctx, args)
	if err != nil {
		return err
	}

	uiJob := makeUIAIJob(job)
	uiTrajectory := makeUIAITrajectory(trajectory)
	uiReportings, err := loadJobReportingsWithComments(ctx, job.ID)
	if err != nil {
		return err
	}

	uiJobs, err := buildUIJobChain(ctx, r, job, uiJob)
	if err != nil {
		return err
	}

	if !hdr.Admin {
		sanitizeAIJobPage(uiJobs, uiHistory, uiTrajectory)
	}
	if handled, err := handleAIJobPageJSON(ctx, w, r, job, uiJob, uiTrajectory, uiArgs); handled {
		return err
	}

	trajectoryHTML, err := aflowhtml.RenderTrajectory(uiTrajectory)
	if err != nil {
		return err
	}

	canPushToReporting, canSetCorrectness, canRestart := determineJobActions(ctx, job, hdr, uiReportings)

	var testJobs *uiJobList
	var managers []string
	var defaultManager string
	if job.Workflow == string(ai.WorkflowReproC) {
		jobs, err := loadReproCTests(ctx, job.ID)
		if err != nil {
			return err
		}
		testJobs = &uiJobList{Title: "C reproducer tests:", PerAIJob: true, Jobs: jobs}
		if hdr.AIActions && uiJob.CanTestOnManager {
			managers, defaultManager, err = loadReproCTestManagers(ctx, job)
			if err != nil {
				return err
			}
		}
	}

	page := &uiAIJobPage{
		Header:             hdr,
		Job:                uiJob,
		Jobs:               uiJobs,
		Args:               uiArgs,
		CrashReport:        crashReport,
		History:            uiHistory,
		TrajectoryHTML:     trajectoryHTML,
		CurrentStage:       currentStageStr,
		NextStage:          nextStageStr,
		CanPushToReporting: canPushToReporting,
		CanSetCorrectness:  canSetCorrectness,
		Reportings:         uiReportings,
		CanRestart:         canRestart,
		TestJobs:           testJobs,
		Managers:           managers,
		DefaultManager:     defaultManager,
	}
	return serveTemplate(w, "ai_job.html", page)
}

func getJobStageNames(ctx context.Context, job *aidb.Job) (string, string, error) {
	currentReporting, nextStageCfg, err := getJobStageInfo(ctx, job)
	if err != nil {
		return "", "", err
	}
	var currentStage, nextStage string
	if currentReporting != nil {
		currentStage = currentReporting.Stage
	}
	if nextStageCfg != nil {
		nextStage = nextStageCfg.Name
	}
	return currentStage, nextStage, nil
}

func sanitizeAIJobPage(uiJobs []*uiAIJob, uiHistory []*uiJobReviewHistory,
	uiTrajectory []*aflowhtml.UIAITrajectorySpan) {
	sanitizeUIJobs(uiJobs...)
	for _, h := range uiHistory {
		if h.Error != "" {
			h.Error = aiErrorPlaceholder
		}
	}
	for _, span := range uiTrajectory {
		if span.Error != "" {
			span.Error = aiErrorPlaceholder
		}
	}
}

func handleAIJobPageJSON(ctx context.Context, w http.ResponseWriter, r *http.Request,
	job *aidb.Job, uiJob *uiAIJob, uiTrajectory []*aflowhtml.UIAITrajectorySpan, uiArgs []*uiAIJobArg) (bool, error) {
	if r.FormValue("json") == "1" {
		w.Header().Set("Content-Type", "application/json")
		return true, writeJSONVersionOf(w, &uiAIJobDetails{
			Job:        uiJob,
			Trajectory: uiTrajectory,
			Args:       uiArgs,
		})
	}
	if r.FormValue("export") == "1" {
		w.Header().Set("Content-Type", "application/json")
		pollArgs, err := buildAIJobPollArgs(ctx, job)
		if err != nil {
			return true, err
		}
		return true, json.NewEncoder(w).Encode(&dashapi.AIJobPollResp{
			ID:       job.ID,
			Workflow: job.Workflow,
			Args:     pollArgs,
		})
	}
	return false, nil
}

func formatUIJobArgs(ctx context.Context, args map[string]any) ([]*uiAIJobArg, template.HTML, error) {
	args = maps.Clone(args)
	var crashReport template.HTML
	report, err := loadTextArg(ctx, args["CrashReportID"], textCrashReport)
	if err != nil {
		return nil, "", err
	}
	if report != "" {
		repo, _ := args["KernelRepo"].(string)
		// The report refers to the sources of the kernel that crashed, which is CrashCommit.
		// KernelCommit differs from it for fix bisection jobs; older jobs have only KernelCommit.
		commit, _ := args["CrashCommit"].(string)
		if commit == "" {
			commit, _ = args["KernelCommit"].(string)
		}
		crashReport = linkifyText(ctx, report, repo, commit)
	}

	config, err := loadTextArg(ctx, args["KernelConfigID"], textKernelConfig)
	if err == nil && config != "" {
		args["KernelConfig"] = config
		delete(args, "KernelConfigID")
	}
	analysis, err := loadTextArg(ctx, args["RootCauseAnalysisID"], textAIRootCause)
	if err == nil && analysis != "" {
		args["RootCauseAnalysis"] = analysis
		delete(args, "RootCauseAnalysisID")
	}

	const maxArgLength = 100
	var uiArgs []*uiAIJobArg
	for k, v := range args {
		valStr := fmt.Sprintf("%v", v)
		uiArgs = append(uiArgs, &uiAIJobArg{
			Key:   k,
			Value: valStr,
			Large: len(valStr) > maxArgLength || strings.Contains(valStr, "\n"),
		})
	}
	slices.SortFunc(uiArgs, func(a, b *uiAIJobArg) int {
		return strings.Compare(a.Key, b.Key)
	})
	return uiArgs, crashReport, nil
}

// loadTextArg loads the text referenced by a text ID job argument.
// It returns an empty string if the argument is not set or is 0.
func loadTextArg(ctx context.Context, arg any, tag string) (string, error) {
	if arg == nil {
		return "", nil
	}
	num, ok := arg.(json.Number)
	if !ok {
		return "", fmt.Errorf("unexpected text ID type %T", arg)
	}
	id, err := num.Int64()
	if err != nil {
		return "", err
	}
	if id == 0 {
		return "", nil
	}
	text, _, err := getText(ctx, tag, id)
	return string(text), err
}

func loadJobReportingsWithComments(ctx context.Context, jobID string) ([]*uiJobReporting, error) {
	allReportings, err := aidb.LoadJobReportings(ctx, jobID)
	if err != nil {
		return nil, err
	}
	allComments, err := aidb.LoadJobComments(ctx, jobID)
	if err != nil {
		return nil, err
	}
	var uris []string
	for _, c := range allComments {
		uris = append(uris, c.BodyURI)
	}
	resolved, err := loadContent(ctx, uris)
	if err != nil {
		return nil, err
	}
	for _, c := range allComments {
		if text, ok := resolved[c.BodyURI]; ok {
			c.BodyURI = text
		}
	}

	var uiReportings []*uiJobReporting
	for _, r := range allReportings {
		var comments []*aidb.JobComment
		for _, c := range allComments {
			if c.ReportingID == r.ID {
				comments = append(comments, c)
			}
		}
		link := ""
		if r.Source == string(dashapi.AIJobSourceLore) && r.ExtID.Valid {
			link = lore.LinkToMessage(r.ExtID.StringVal)
		}
		uiReportings = append(uiReportings, &uiJobReporting{
			Reporting: r,
			Comments:  comments,
			Link:      link,
		})
	}
	return uiReportings, nil
}

func loadContent(ctx context.Context, uris []string) (map[string]string, error) {
	res := make(map[string]string)
	for _, uri := range uris {
		if !strings.HasPrefix(uri, "text://") {
			return nil, fmt.Errorf("unrecognized content prefix: %q", uri)
		}
		idStr := strings.TrimPrefix(uri, "text://")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid content id %q: %w", idStr, err)
		}
		if id != 0 {
			body, _, err := getText(ctx, textJobComment, id)
			if err != nil {
				return nil, fmt.Errorf("failed to fetch content for %v: %w", id, err)
			}
			res[uri] = string(body)
		}
	}
	return res, nil
}

func filterJobsAccess(ctx context.Context, r *http.Request, jobs []*aidb.Job) ([]*aidb.Job, error) {
	if accessLevel(ctx, r) == AccessAdmin {
		return jobs, nil
	}
	bugKeyIDs := map[string]bool{}
	bugAccess := map[string]AccessLevel{}
	// Datastore has this limit for number of entities selected with GetMulti.
	// Pretend that older bugs are AccessAdmin for simplicity until we have proper pagination/filtering.
	const maxBugs = 1000
	for _, job := range jobs {
		if !job.BugID.Valid {
			bugAccess[job.BugID.StringVal] = buglessAIJobAccess
		} else if len(bugKeyIDs) < maxBugs {
			bugKeyIDs[job.BugID.StringVal] = true
		} else {
			bugAccess[job.BugID.StringVal] = AccessAdmin
		}
	}
	var bugKeys []*db.Key
	for id := range bugKeyIDs {
		bugKeys = append(bugKeys, db.NewKey(ctx, "Bug", id, 0, nil))
	}
	bugs := make([]*Bug, len(bugKeys))
	if err := db.GetMulti(ctx, bugKeys, bugs); err != nil {
		return nil, err
	}
	accessLevel := accessLevel(ctx, r)
	for _, bug := range bugs {
		bugAccess[bug.keyHash(ctx)] = bug.sanitizeAccess(ctx, accessLevel)
	}
	jobs = slices.DeleteFunc(jobs, func(job *aidb.Job) bool {
		return accessLevel < bugAccess[job.BugID.StringVal]
	})
	return jobs, nil
}

func sanitizeUIJobs(jobs ...*uiAIJob) {
	for _, job := range jobs {
		if job != nil && job.Error != "" {
			job.Error = aiErrorPlaceholder
			job.ErrorSummary = ""
		}
	}
}

func makeUIAIJob(job *aidb.Job) *uiAIJob {
	var results []*uiAIResult
	if m, ok := job.Results.Value.(map[string]any); ok && job.Results.Valid {
		for name, value := range m {
			_, isBool := value.(bool)
			results = append(results, &uiAIResult{
				Name:   name,
				IsBool: isBool,
				Value:  value,
			})
		}
	}
	slices.SortFunc(results, func(a, b *uiAIResult) int {
		// Pop up bool flags to the top.
		if a.IsBool != b.IsBool {
			if a.IsBool {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})

	correct := aiCorrectnessIncorrect
	title := "Incorrect"
	if !job.Started.Valid {
		correct = aiCorrectnessPending
		title = "Job is pending"
	} else if !job.Finished.Valid {
		correct = aiCorrectnessRunning
		title = "Job is running"
	} else if job.Error != "" {
		correct = aiCorrectnessErrored
		title = "Job failed with an error"
	} else if !job.Correct.Valid {
		correct = aiCorrectnessUnset
		title = "Not yet reviewed"
	} else if job.Correct.Bool {
		correct = aiCorrectnessCorrect
		title = "Correct"
	}
	desc := job.Description
	if desc == "" {
		desc = "---"
	}
	canTestOnManager := false
	if job.Workflow == string(ai.WorkflowReproC) && job.Error == "" && job.Finished.Valid {
		if resMap, ok := job.Results.Value.(map[string]any); ok {
			if reproC, _ := resMap[textReproC].(string); reproC != "" {
				canTestOnManager = true
			}
		}
	}
	return &uiAIJob{
		ID:               job.ID,
		Link:             fmt.Sprintf("/ai_job?id=%v", job.ID),
		Workflow:         job.Workflow,
		Description:      desc,
		DescriptionLink:  job.Link,
		ExternalBugID:    job.ExternalBugID.StringVal,
		AgentName:        nullString(job.AgentName),
		Created:          job.Created,
		Started:          nullTime(job.Started),
		Finished:         nullTime(job.Finished),
		CodeRevision:     job.CodeRevision,
		CodeRevisionLink: vcs.LogLink(vcs.SyzkallerRepo, job.CodeRevision),
		Error:            job.Error,
		Correct:          correct,
		CorrectTitle:     title,
		Results:          results,
		ErrorSummary:     summarizeAIJobError(job.Error),
		CanTestOnManager: canTestOnManager,
	}
}

func makeUIAITrajectory(trajetory []*aidb.TrajectorySpan) []*aflowhtml.UIAITrajectorySpan {
	var res []*aflowhtml.UIAITrajectorySpan
	for _, span := range trajetory {
		var duration time.Duration
		if span.Finished.Valid {
			duration = span.Finished.Time.Sub(span.Started)
		}
		res = append(res, &aflowhtml.UIAITrajectorySpan{
			Started:              span.Started,
			Seq:                  span.Seq,
			Nesting:              span.Nesting,
			Type:                 span.Type,
			Name:                 span.Name,
			Model:                span.Model,
			Duration:             duration,
			Error:                nullString(span.Error),
			Args:                 nullJSON(span.Args),
			Results:              nullJSON(span.Results),
			Instruction:          nullString(span.Instruction),
			Prompt:               nullString(span.Prompt),
			Reply:                nullString(span.Reply),
			Thoughts:             nullString(span.Thoughts),
			InputTokens:          nullInt64(span.InputTokens),
			OutputTokens:         nullInt64(span.OutputTokens),
			OutputThoughtsTokens: nullInt64(span.OutputThoughtsTokens),
		})
	}
	return res
}

func makeUIJobReviewHistory(history []*aidb.Journal, reportings []*aidb.JobReporting) []*uiJobReviewHistory {
	stageMap := make(map[string]string)
	for _, r := range reportings {
		stageMap[r.ID] = r.Stage
	}
	var res []*uiJobReviewHistory
	for _, h := range history {
		val := aiCorrectnessUnset
		switch h.Action {
		case aidb.ActionApprove:
			val = aiCorrectnessCorrect
		case aidb.ActionReject:
			val = aiCorrectnessIncorrect
		case aidb.ActionHold:
			val = "hold"
		case aidb.ActionUnhold:
			val = "unhold"
		case aidb.ActionJobReview:
			// ActionJobReview is obsolete, we only keep it because there are entities in the DB.
			if h.Details.Valid {
				if details, err := parseJSON[aidb.JobReviewDetails](h.Details); err == nil {
					if details.Correct {
						val = aiCorrectnessCorrect
					} else {
						val = aiCorrectnessIncorrect
					}
				}
			}
		default:
			val = "?"
		}
		res = append(res, &uiJobReviewHistory{
			Date:    h.Date,
			User:    h.User,
			Correct: val,
			Error:   h.Error.StringVal,
			Source:  h.Source.StringVal,
			Stage:   stageMap[h.ReportingID.StringVal],
		})
	}
	return res
}

func LoadUIJobReviewHistory(ctx context.Context, jobID string) ([]*uiJobReviewHistory, error) {
	history, err := aidb.LoadJobJournal(ctx, jobID)
	if err != nil {
		return nil, err
	}
	reportings, err := aidb.LoadJobReportings(ctx, jobID)
	if err != nil {
		return nil, err
	}
	return makeUIJobReviewHistory(history, reportings), nil
}

func apiAIJobPoll(ctx context.Context, req *dashapi.AIJobPollReq) (any, error) {
	if len(req.Workflows) == 0 || req.CodeRevision == "" || req.AgentName == "" {
		return nil, fmt.Errorf("invalid request")
	}
	client := apiContext(ctx).client
	if err := aidb.AgentIsAlive(ctx, req.AgentName); err != nil {
		log.Errorf(ctx, "failed to update agent %q: %v", req.AgentName, err)
	}
	for _, flow := range req.Workflows {
		if flow.Type == "" || flow.Name == "" {
			return nil, fmt.Errorf("invalid request")
		}
		if err := aiCheckClientWorkflow(ctx, flow.Name); err != nil {
			return nil, err
		}
	}
	if err := aidb.UpdateWorkflows(ctx, req.AgentName, req.Workflows); err != nil {
		return nil, fmt.Errorf("failed UpdateWorkflows: %w", err)
	}
	job, err := pollAIJob(ctx, req, client)
	if err != nil {
		return nil, err
	}
	if job == nil {
		return &dashapi.AIJobPollResp{}, nil
	}
	args, err := buildAIJobPollArgs(ctx, job)
	if err != nil {
		return nil, err
	}

	return &dashapi.AIJobPollResp{
		ID:       job.ID,
		Workflow: job.Workflow,
		Args:     args,
	}, nil
}

func buildAIJobPollArgs(ctx context.Context, job *aidb.Job) (map[string]any, error) {
	if !job.Args.Valid {
		return map[string]any{}, nil
	}
	args := make(map[string]any)
	textFields := map[string]struct{ tag, name string }{
		"ReproSyzID":          {textReproSyz, "ReproSyz"},
		"ReproCID":            {textReproC, "ReproC"},
		"CrashReportID":       {textCrashReport, "CrashReport"},
		"CrashLogID":          {textCrashLog, "CrashLog"},
		"KernelConfigID":      {textKernelConfig, "KernelConfig"},
		"RootCauseAnalysisID": {textAIRootCause, "RootCauseAnalysis"},
	}
	for name, val := range job.Args.Value.(map[string]any) {
		if text, ok := textFields[name]; ok {
			data, err := loadTextArg(ctx, val, text.tag)
			if err != nil {
				return nil, err
			}
			args[text.name] = data
		} else {
			args[name] = val
		}
	}

	if spec := getManualWorkflowSpec(getNsConfig(ctx, job.Namespace), job.Workflow); spec != nil {
		for _, field := range spec.Fields {
			if field.IsDBColumn {
				continue
			}
			if args[field.ID] == nil {
				args[field.ID] = field.DefaultValue
			}
		}
	}
	if job.Type == ai.WorkflowReproC {
		if args["BugDescription"] == nil || args["BugDescription"] == "" {
			args["BugDescription"] = fmt.Sprintf("%v\n\n%v", args["BugTitle"], args["CrashReport"])
		}
	}

	if job.Type == ai.WorkflowPatchIteration {
		history, err := buildPatchHistory(ctx, job)
		if err != nil {
			return nil, fmt.Errorf("failed to build patch history: %w", err)
		}
		args["PatchHistory"] = history
	}
	if vmType, _ := args["VMType"].(string); vmType == "" {
		if inferred := inferJobVMType(ctx, job, args); inferred != "" {
			args["VMType"] = inferred
		}
	}

	return args, nil
}

// inferJobVMType resolves VMType for jobs created before VMType was stored in job Args
// (including patch-iteration jobs cloned from older patching jobs).
func inferJobVMType(ctx context.Context, job *aidb.Job, args map[string]any) string {
	if manager, _ := args["KernelConfigManager"].(string); manager != "" {
		manager, _ = activeManager(ctx, manager, job.Namespace)
		if mgrBuild, err := lastManagerBuild(ctx, job.Namespace, manager); err == nil && mgrBuild.BuildEnv.VMType != "" {
			return mgrBuild.BuildEnv.VMType
		}
	}
	if !job.BugID.Valid || job.BugID.StringVal == "" {
		return ""
	}
	bug, err := loadBug(ctx, job.BugID.StringVal)
	if err != nil {
		return ""
	}
	crash, _, err := findCrashForBug(ctx, bug)
	if err != nil {
		return ""
	}
	build, err := loadBuild(ctx, bug.Namespace, crash.BuildID)
	if err != nil {
		return ""
	}
	if build.BuildEnv.VMType != "" {
		return build.BuildEnv.VMType
	}
	if manager, _ := activeManager(ctx, crash.Manager, bug.Namespace); manager != "" {
		if mgrBuild, err := lastManagerBuild(ctx, bug.Namespace, manager); err == nil {
			return mgrBuild.BuildEnv.VMType
		}
	}
	return ""
}

func pollAIJob(ctx context.Context, req *dashapi.AIJobPollReq, client APIClient) (*aidb.Job, error) {
	job, err := aidb.NextStaleJob(ctx, req, client.AIJobNamespaces)
	if err != nil {
		log.Errorf(ctx, "NextStaleJob failed: %v", err)
	}
	if job != nil {
		return job, nil
	}
	// These jobs are important for UX, others can wait.
	job, err = pollPatchIterationJob(ctx, req, client)
	if err != nil || job != nil {
		return job, err
	}
	// Filter out patch-iteration, as it has already been processed above.
	var remainingWorkflows []dashapi.AIWorkflow
	for _, w := range req.Workflows {
		if w.Type != ai.WorkflowPatchIteration {
			remainingWorkflows = append(remainingWorkflows, w)
		}
	}
	req.Workflows = remainingWorkflows
	if len(req.Workflows) == 0 {
		return nil, nil
	}
	job, err = aidb.StartJob(ctx, req, client.AIJobNamespaces)
	if err != nil {
		return nil, fmt.Errorf("failed StartJob: %w", err)
	}
	if job != nil {
		return job, nil
	}
	if _, err := autoCreateAIJobs(ctx, req.Workflows, client); err != nil {
		return nil, fmt.Errorf("autoCreateAIJobs failed: %w", err)
	}
	job, err = aidb.StartJob(ctx, req, client.AIJobNamespaces)
	if err != nil {
		return nil, fmt.Errorf("failed StartJob after autoCreate: %w", err)
	}
	return job, nil
}

func pollPatchIterationJob(ctx context.Context, req *dashapi.AIJobPollReq, client APIClient) (*aidb.Job, error) {
	idx := -1
	for i, w := range req.Workflows {
		if w.Type == ai.WorkflowPatchIteration {
			idx = i
			break
		}
	}
	if idx == -1 {
		return nil, nil
	}

	reqCopy := *req
	reqCopy.Workflows = []dashapi.AIWorkflow{req.Workflows[idx]}

	if job, err := aidb.StartJob(ctx, &reqCopy, client.AIJobNamespaces); err != nil || job != nil {
		return job, err
	}
	if _, err := autoCreatePatchIterationJobs(ctx, client); err != nil {
		return nil, fmt.Errorf("autoCreatePatchIterationJobs failed: %w", err)
	}
	return aidb.StartJob(ctx, &reqCopy, client.AIJobNamespaces)
}

func finishIterationJob(ctx context.Context, job *aidb.Job) error {
	if !job.Finished.Valid || job.Error != "" {
		return nil
	}

	var args PatchIterationArgs
	if m, ok := job.Args.Value.(map[string]any); ok {
		if ids, _ := m["TargetCommentIDs"].([]any); ids != nil {
			for _, id := range ids {
				if s, ok := id.(string); ok {
					args.TargetCommentIDs = append(args.TargetCommentIDs, s)
				}
			}
		}
	}

	res, err := castJobResults[ai.PatchIterationOutputs](job)
	if err != nil {
		return fmt.Errorf("failed to cast job results: %w", err)
	}
	hasPatch := res.PatchDiff != ""
	var replyToIDs []string
	seen := make(map[string]struct{})
	for _, r := range res.Replies {
		if _, ok := seen[r.ReplyTo]; ok || r.ReplyTo == "" {
			return fmt.Errorf("invalid or duplicate ReplyTo %q", r.ReplyTo)
		}
		seen[r.ReplyTo] = struct{}{}
		replyToIDs = append(replyToIDs, r.ReplyTo)
	}

	// Don't let reviewers add our own emails or the stage mailing lists to Cc.
	// Note: the agent may have already confirmed such additions in its replies, but this should be rare.
	addedCc := filterOwnEmails(ctx, res.AddedCc)
	addedCc = filterStageEmails(getNsConfig(ctx, job.Namespace), addedCc)
	err = aidb.IterationJobDone(ctx, aidb.IterationJobDoneArgs{
		JobID:             job.ID,
		ParentReportingID: job.ParentReportingID.StringVal,
		CommentIDs:        args.TargetCommentIDs,
		HasPatch:          hasPatch,
		ReplyToIDs:        replyToIDs,
		AddedCc:           addedCc,
		RemovedCc:         res.RemovedCc,
		IsReplyAllowed: func(ns, stage string) bool {
			nsCfg := getNsConfig(ctx, ns)
			if nsCfg == nil || nsCfg.AI == nil {
				return false
			}
			idx := nsCfg.AI.StageIndexByName(stage)
			if idx == -1 {
				return false
			}
			return nsCfg.AI.Stages[idx].ReplyToComments
		},
	})
	if err != nil {
		log.Errorf(ctx, "failed to finalize iteration job %v: %v", job.ID, err)
	}
	return err
}

func checkAiJobAccess(ctx context.Context, jobID string) (*aidb.Job, error) {
	job, err := aidb.LoadJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	client := apiContext(ctx).client
	if !client.AllowedNamespace(job.Namespace) {
		return nil, fmt.Errorf("client not authorized for namespace %q", job.Namespace)
	}
	return job, nil
}

type PatchIterationArgs struct {
	TargetCommentIDs []string
}

func apiAIJobDone(ctx context.Context, req *dashapi.AIJobDoneReq) (any, error) {
	job, err := checkAiJobAccess(ctx, req.ID)
	if err != nil {
		return nil, err
	}
	if err := aiCheckClientWorkflow(ctx, job.Workflow); err != nil {
		return nil, err
	}
	if job.Finished.Valid {
		return nil, fmt.Errorf("the job %v is already finished", req.ID)
	}
	finished := timeNow(ctx)
	jobError := truncateAIJobError(req.Error)
	job, err = aidb.SetJobDone(ctx, req.ID, finished, jobError, req.Results)
	if err != nil {
		return nil, err
	}
	if err = aiJobApplyLabels(ctx, job); err != nil {
		return nil, err
	}
	if job.Type == ai.WorkflowPatchIteration {
		if err := finishIterationJob(ctx, job); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if !shouldReportJob(job) {
		return nil, nil
	}
	nsCfg := getNsConfig(ctx, job.Namespace)
	if nsCfg.AI == nil {
		return nil, nil
	}
	if nsCfg.AI.UploadPatchesToGerrit {
		if bug, ok := bugForAIPatch(ctx, job); ok {
			if err := createGerritChange(ctx, job, bug); err != nil {
				log.Errorf(ctx, "failed to create gerrit change for job %v: %v", job.ID, err)
			}
		}
	}
	stageCfg, err := determineNextStage(ctx, nsCfg.AI, job, "")
	if err != nil {
		log.Errorf(ctx, "failed to determine next stage for job %v: %v", job.ID, err)
		return nil, nil
	}
	if stageCfg == nil {
		return nil, nil
	}
	reporting := &aidb.JobReporting{
		Stage:   stageCfg.Name,
		Source:  stageCfg.ServingIntegration,
		Version: spanner.NullInt64{Int64: 1, Valid: true},
	}
	if err := aidb.AddJobReportingTransactional(ctx, job, reporting, stageCfg.NoParallelReports); err != nil {
		log.Errorf(ctx, "failed to add initial job reporting for job %v: %v", job.ID, err)
	}
	return nil, nil
}

func truncateAIJobError(err string) string {
	if len(err) > maxAIJobDoneErrorLen {
		err = err[:maxAIJobDoneErrorLen] + "\n... [truncated]"
	}
	return err
}

func summarizeAIJobError(err string) string {
	if len(err) <= maxAIJobListErrorSummary {
		return err
	}
	return err[:maxAIJobListErrorSummary] + "..."
}

func shouldReportJob(job *aidb.Job) bool {
	return job.Type == ai.WorkflowPatching &&
		job.BugID.Valid &&
		job.Finished.Valid &&
		job.Error == ""
}

func aiCheckClientWorkflow(ctx context.Context, workflow string) error {
	suffix := apiContext(ctx).client.AIWorkflowSuffix
	if !strings.HasSuffix(workflow, suffix) {
		return fmt.Errorf("the client is not allowed to execute AI jobs without %q suffix", suffix)
	}
	return nil
}

func aiJobApplyLabels(ctx context.Context, job *aidb.Job) error {
	if !job.BugID.Valid || !job.Finished.Valid || job.Error != "" {
		return nil
	}
	bug, err := loadBug(ctx, job.BugID.StringVal)
	if err != nil {
		return err
	}
	labels, labelAdd, err := aiBugLabels(ctx, bug, job)
	if err != nil {
		return err
	}
	var rootCause *BugAIRootCause
	if job.Type == ai.WorkflowAssessmentSecurity {
		rc, analysis, err := aiBugRootCause(job)
		if err != nil {
			// The root cause is best-effort information, don't fail the whole update.
			log.Errorf(ctx, "failed to extract AI root cause from job %v: %v", job.ID, err)
		} else {
			if analysis != "" {
				// Text entities are deduplicated, so applying the same result again
				// (e.g. when it's marked as correct) does not create new entities.
				if rc.Text, err = putText(ctx, bug.Namespace, textAIRootCause, []byte(analysis)); err != nil {
					return err
				}
			}
			rootCause = &rc
		}
	}
	// What to do with the bisection result depends on the result stored on the bug,
	// so that is decided in the transaction.
	bisect, updateBisect := aiJobBisectUpdate(ctx, job)
	if len(labels) == 0 && rootCause == nil && !updateBisect {
		return nil
	}
	newSubsystems, subsystemsRev, updateSubsystems := aiJobSubsystemsUpdate(ctx, bug, rootCause)
	now := timeNow(ctx)
	labelSet := makeLabelSet(ctx, bug)
	return updateSingleBug(ctx, bug.key(ctx), func(bug *Bug) error {
		if job.Type == ai.WorkflowAssessmentKCSAN {
			bug.AIJobCheck = 0
		}
		if rootCause != nil {
			bug.AIRootCause = *rootCause
		}
		if updateSubsystems && !bug.hasUserSubsystems() {
			logSubsystemChange(ctx, bug, newSubsystems)
			bug.SetAutoSubsystems(ctx, newSubsystems, now, subsystemsRev)
		}
		if updateBisect {
			bug.applyAIBisect(ctx, job, bisect)
		}
		for _, label := range labels {
			if bug.HasUserLabel(label.Label) {
				continue
			}
			// RouteLabel is used for bug reporting stage filters, so never overwrite it once set.
			if label.Label == RouteLabel && len(bug.LabelValues(RouteLabel)) > 0 {
				continue
			}
			if !labelAdd {
				bug.UnsetLabels(label.Label)
				continue
			}
			label.Link = job.ID
			if err := bug.SetLabels(labelSet, []BugLabel{label}); err != nil {
				return err
			}
		}
		return nil
	})
}

// aiJobSubsystemsUpdate recomputes automatic bug subsystems when AI root cause files change.
func aiJobSubsystemsUpdate(ctx context.Context, bug *Bug, rootCause *BugAIRootCause) (
	[]*subsystem.Subsystem, int, bool) {
	service := getSubsystemService(ctx, bug.Namespace)
	if rootCause == nil || service == nil || bug.hasUserSubsystems() ||
		slices.Equal(bug.AIRootCause.Files, rootCause.Files) {
		return nil, 0, false
	}
	list, err := inferSubsystems(ctx, bug.Namespace, bug.key(ctx), rootCause.Files, &debugtracer.NullTracer{})
	if err != nil {
		// Subsystem inference is best-effort, don't fail the whole update.
		log.Errorf(ctx, "failed to infer subsystems for %v: %v", bug.keyHash(ctx), err)
		return nil, 0, false
	}
	return list, service.Revision, true
}

// aiBugRootCause extracts the root cause and the full analysis from an assessment-security job result.
// Both are empty if there is no analysis, or if the job result was marked as incorrect.
// Text in the returned root cause is not set.
func aiBugRootCause(job *aidb.Job) (BugAIRootCause, string, error) {
	if job.Correct.Valid && !job.Correct.Bool {
		return BugAIRootCause{}, "", nil
	}
	res, err := castJobResults[ai.AssessmentSecurityOutputs](job)
	if err != nil {
		return BugAIRootCause{}, "", err
	}
	if res.RootCauseSummary == "" || res.RootCauseAnalysis == "" {
		return BugAIRootCause{}, "", nil
	}
	// The analysis refers to specific files and lines, so remember the kernel revision it was done on.
	args, _ := job.Args.Value.(map[string]any)
	repo, _ := args["KernelRepo"].(string)
	commit, _ := args["KernelCommit"].(string)
	if repo == "" || commit == "" {
		return BugAIRootCause{}, "", fmt.Errorf("the job has no KernelRepo/KernelCommit arguments")
	}
	rootCause := BugAIRootCause{
		Summary:      res.RootCauseSummary,
		Files:        res.RootCauseFiles,
		KernelRepo:   repo,
		KernelCommit: commit,
	}
	return rootCause, res.RootCauseAnalysis, nil
}

// aiJobBisectUpdate returns what the finished job contributes to the AI bisection result of its bug.
// For a bisection job it returns the result of the job and true; the result is nil if the job was marked
// as incorrect. It returns false if there is nothing to apply: this is not a bisection job, or its result
// can't be extracted (the error is logged). Whether the bug changes is decided by Bug.updateAIBisect.
func aiJobBisectUpdate(ctx context.Context, job *aidb.Job) (*BugAIBisect, bool) {
	if job.Type != ai.WorkflowBisectCause && job.Type != ai.WorkflowBisectFix {
		return nil, false
	}
	if job.Correct.Valid && !job.Correct.Bool {
		return nil, true
	}
	res, err := aiBisectResult(job)
	if err != nil {
		// As with the root cause, don't fail the whole update:
		// the job is already finished, so failing the request would not help.
		log.Errorf(ctx, "failed to extract AI bisection result from job %v: %v", job.ID, err)
		return nil, false
	}
	return &res, true
}

// aiBisectResult extracts the result of a finished bisect-cause or bisect-fix job.
func aiBisectResult(job *aidb.Job) (BugAIBisect, error) {
	// Each workflow has its own output type, and unknown fields are rejected when parsing,
	// so the results need to be parsed as the type of the job's workflow.
	var outputs ai.BisectOutputs
	stillPresent := false
	switch job.Type {
	case ai.WorkflowBisectCause:
		res, err := castJobResults[ai.BisectCauseOutputs](job)
		if err != nil {
			return BugAIBisect{}, err
		}
		outputs = res.BisectOutputs
	case ai.WorkflowBisectFix:
		res, err := castJobResults[ai.BisectFixOutputs](job)
		if err != nil {
			return BugAIBisect{}, err
		}
		outputs, stillPresent = res.BisectOutputs, res.BugStillPresent
	default:
		return BugAIBisect{}, fmt.Errorf("%v is not a bisection job", job.Type)
	}
	args, _ := job.Args.Value.(map[string]any)
	repo, _ := args["KernelRepo"].(string)
	// Jobs that were created before the crash was recorded in the arguments don't have CrashID.
	var crashID int64
	if arg, ok := args["CrashID"]; ok {
		num, ok := arg.(json.Number)
		if !ok {
			return BugAIBisect{}, fmt.Errorf("unexpected CrashID argument type %T", arg)
		}
		var err error
		if crashID, err = num.Int64(); err != nil {
			return BugAIBisect{}, fmt.Errorf("bad CrashID argument: %w", err)
		}
	}
	res := BugAIBisect{
		JobID:        job.ID,
		Finished:     nullTime(job.Finished),
		KernelRepo:   repo,
		CrashID:      crashID,
		StillPresent: stillPresent,
	}
	if outputs.IsRelease {
		// If the primary commit is a release, treat the bisection as inconclusive
		// (the commits remain visible on the AI job page).
		return res, nil
	}
	for _, com := range outputs.Commits {
		var cc []string
		for _, r := range com.Recipients {
			cc = append(cc, r.Email)
		}
		res.Commits = append(res.Commits, Commit{
			Hash:       com.Hash,
			Title:      com.Title,
			Author:     com.AuthorEmail,
			AuthorName: com.AuthorName,
			CC:         strings.Join(email.MergeEmailLists(cc), "|"),
			Date:       com.Date,
		})
	}
	return res, nil
}

// updateAIBisect updates the AI bisection result of the bug when a bisection job is finished,
// or when its correctness is changed. The res argument is the result of the job,
// or nil if the job was marked as incorrect.
//
// The job that was finished or marked as correct last wins, except that a job that did not
// determine anything does not replace a result of another job that did.
// A job marked as incorrect only removes its own result (and the bug is left without an AI result,
// even if it has other suitable jobs).
//
// This must be called in the transaction that updates the bug.
func (bug *Bug) updateAIBisect(job *aidb.Job, res *BugAIBisect) {
	cur := &bug.AIBisectCause
	if job.Type == ai.WorkflowBisectFix {
		cur = &bug.AIBisectFix
	}
	if res == nil {
		if cur.JobID == job.ID {
			*cur = BugAIBisect{}
		}
		return
	}
	if res.determined() || !cur.determined() || cur.JobID == job.ID {
		*cur = *res
	}
}

// applyAIBisect applies the result of a bisection job to the bug: the AI bisection result itself
// (see updateAIBisect) and, for fix bisections of open public bugs, the fix commits of the bug.
// If the bug's fix commits have not been changed externally, they are kept in sync with the
// fixing commits identified by the AI fix bisection (set when commits are found, and
// updated or cleared if the result is replaced or marked as incorrect).
// Only bugs that are already public are auto-closed, because setting fixing commits makes a bug
// publicly visible.
// The res argument is the result of the job, or nil if the job was marked as incorrect.
//
// This must be called in the transaction that updates the bug.
func (bug *Bug) applyAIBisect(ctx context.Context, job *aidb.Job, res *BugAIBisect) {
	prevCommits := bug.AIBisectFix.fixCommits()
	bug.updateAIBisect(job, res)
	if job.Type != ai.WorkflowBisectFix || bug.Status != BugStatusOpen ||
		bug.reportingAccessLevel(ctx) != AccessPublic {
		return
	}
	newCommits := bug.AIBisectFix.fixCommits()
	if slices.Equal(bug.Commits, newCommits) ||
		len(bug.Commits) != 0 && !slices.Equal(bug.Commits, prevCommits) {
		return
	}
	bug.updateCommits(newCommits, timeNow(ctx))
}

// loadAIRootCauseAnalysis returns the full AI root cause analysis for the bug (if any).
// The analysis is best-effort information, so errors are only logged.
func loadAIRootCauseAnalysis(ctx context.Context, bug *Bug) string {
	data, _, err := getText(ctx, textAIRootCause, bug.AIRootCause.Text)
	if err != nil {
		log.Errorf(ctx, "failed to load AI root cause text for bug %v: %v", bug.keyHash(ctx), err)
	}
	return string(data)
}

// makeUIAIRootCause returns the AI root cause analysis of the bug for the bug page,
// or whether the analysis was requested, but the bug does not have it.
// Source file references in the analysis are linked to the kernel revision the analysis was done on.
func makeUIAIRootCause(ctx context.Context, bug *Bug, requested bool) (*uiAIRootCause, bool) {
	rc := &bug.AIRootCause
	if rc.Summary == "" {
		return nil, requested
	}
	render := func(text string) template.HTML {
		md, err := html.LinkifyMarkdown(text, rc.KernelRepo, rc.KernelCommit)
		if err != nil {
			// The links are only cosmetic, so show the analysis without them.
			log.Errorf(ctx, "failed to linkify AI root cause for bug %v: %v", bug.keyHash(ctx), err)
			md = text
		}
		return html.RenderMarkdown(md)
	}
	return &uiAIRootCause{
		Summary:          render(rc.Summary),
		Analysis:         render(loadAIRootCauseAnalysis(ctx, bug)),
		KernelCommit:     rc.KernelCommit,
		KernelCommitLink: vcs.CommitLink(rc.KernelRepo, rc.KernelCommit),
		Expanded:         requested,
	}, false
}

// The bug page shows the full AI root cause analysis expanded if aiRootCauseParam is set.
const aiRootCauseParam = "ai_root_cause"

// aiRootCauseLink returns a short link to the AI root cause analysis of the bug with the given reporting ID.
// It redirects to the bug page, which always shows the current state of the analysis,
// so the links that were already published don't break if the analysis is later replaced or dropped.
func aiRootCauseLink(ctx context.Context, extID string) string {
	return fmt.Sprintf("%v/x/ai_root_cause?x=%v", appURL(ctx), extID)
}

func handleAIRootCause(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	extID := r.FormValue("x")
	if !looksLikeReportingHash(extID) {
		return fmt.Errorf("%w: bad bug id %q", ErrClientBadRequest, extID)
	}
	http.Redirect(w, r, fmt.Sprintf("/bug?extid=%v&%v=1#ai-root-cause", extID, aiRootCauseParam), http.StatusFound)
	return nil
}

// aiBugLabels returns the labels to set (or to unset, if set is false) based on the AI job results.
func aiBugLabels(ctx context.Context, bug *Bug, job *aidb.Job) (labels []BugLabel, set bool, err0 error) {
	switch job.Type {
	case ai.WorkflowAssessmentKCSAN:
		if job.Correct.Valid && !job.Correct.Bool {
			return []BugLabel{{Label: RaceLabel}}, false, nil
		}
		res, err := castJobResults[ai.AssessmentKCSANOutputs](job)
		if err != nil {
			err0 = err
			return
		}
		if res.Benign {
			return []BugLabel{{Label: RaceLabel, Value: BenignRace}}, true, nil
		}
		return []BugLabel{{Label: RaceLabel, Value: HarmfulRace}}, true, nil
	case ai.WorkflowAssessmentSecurity:
		if job.Correct.Valid && !job.Correct.Bool {
			return nil, false, nil
		}
		res, err := castJobResults[ai.AssessmentSecurityOutputs](job)
		if err != nil {
			err0 = err
			return
		}
		assessment := getNsConfig(ctx, job.Namespace).AI.SecurityAssessment(bug, res)
		if assessment.Prio != "" {
			labels = append(labels, BugLabel{Label: PriorityLabel, Value: string(assessment.Prio)})
		}
		if assessment.Route != "" && len(bug.LabelValues(RouteLabel)) == 0 {
			labels = append(labels, BugLabel{Label: RouteLabel, Value: assessment.Route})
		}
		return labels, true, nil
	case ai.WorkflowModeration:
		if job.Correct.Valid && !job.Correct.Bool {
			return []BugLabel{{Label: ActionableLabel}}, false, nil
		}
		res, err := castJobResults[ai.ModerationOutputs](job)
		if err != nil {
			err0 = err
			return
		}
		return []BugLabel{{Label: ActionableLabel}}, res.Actionable, nil
	}
	return
}

func castJobResults[T any](job *aidb.Job) (T, error) {
	if !job.Results.Valid {
		var res T
		return res, fmt.Errorf("finished job %v %v does not have results", job.Type, job.ID)
	}
	return parseJSON[T](job.Results)
}

func parseJSON[T any](val spanner.NullJSON) (T, error) {
	var res T
	// Database may store older versions of the output structs.
	// It's not possible to automatically handle all possible changes to the structs.
	// For now we just parse in some way. Later when we start changing output structs,
	// we may need to reconsider and use more careful parsing.
	data, err := json.Marshal(val.Value)
	if err != nil {
		return res, err
	}
	return osutil.ParseJSON[T](data)
}

func apiAITrajectoryLog(ctx context.Context, req *dashapi.AITrajectoryReq) (any, error) {
	_, err := checkAiJobAccess(ctx, req.JobID)
	if err != nil {
		return nil, err
	}
	if req.AgentName != "" {
		if err := aidb.AgentIsAlive(ctx, req.AgentName); err != nil {
			log.Errorf(ctx, "failed to update agent %q: %v", req.AgentName, err)
		}
	}
	err = aidb.StoreTrajectorySpan(ctx, req.JobID, req.Span)
	return nil, err
}

type uiWorkflow struct {
	Name             string
	CustomBaseCommit bool
	SelectManager    bool
}

// aiBugWorkflows returns active workflows that are applicable for the bug.
func aiBugWorkflows(ctx context.Context, bug *Bug) ([]*uiWorkflow, error) {
	workflows, err := aidb.LoadActiveWorkflows(ctx)
	if err != nil {
		return nil, err
	}
	applicable := workflowsForBug(ctx, bug, true)
	var result []*uiWorkflow
	for _, flow := range workflows {
		// Also check that the workflow is active on some syz-agent's.
		if applicable[flow.Type] && timeSince(ctx, flow.LastActive) < 25*time.Hour {
			result = append(result, &uiWorkflow{
				Name:             flow.Name,
				CustomBaseCommit: flow.Type == ai.WorkflowPatching,
				SelectManager:    flow.Type == ai.WorkflowReproC || flow.Type == ai.WorkflowRepro,
			})
		}
	}
	slices.SortFunc(result, func(a, b *uiWorkflow) int {
		return strings.Compare(a.Name, b.Name)
	})
	return result, nil
}

func aiBugJobCreate(ctx context.Context, workflow string, bug *Bug, extraArgs map[string]any) (string, error) {
	workflows, err := aidb.LoadActiveWorkflows(ctx)
	if err != nil {
		return "", err
	}
	var typ ai.WorkflowType
	for _, flow := range workflows {
		if flow.Name == workflow {
			typ = flow.Type
			break
		}
	}
	if typ == "" {
		return "", fmt.Errorf("workflow %v does not exist", workflow)
	}
	if typ == ai.WorkflowPatching && !canPatchBug(ctx, bug) {
		return "", fmt.Errorf("%w: AI patches of the namespace are published, but the bug is not public",
			ErrClientBadRequest)
	}
	return bugJobCreate(ctx, workflow, typ, bug, extraArgs)
}

func bugJobCreate(ctx context.Context, workflow string, typ ai.WorkflowType, bug *Bug, extraArgs map[string]any) (
	string, error) {
	crash, crashKey, err := findCrashForBug(ctx, bug)
	if err != nil {
		return "", err
	}
	build, err := loadBuild(ctx, bug.Namespace, crash.BuildID)
	if err != nil {
		return "", err
	}
	tx := func(ctx context.Context) error {
		return addCrashReference(ctx, crashKey.IntID(), bug.key(ctx),
			CrashReference{CrashReferenceAIJob, "", timeNow(ctx)})
	}
	if err := runInTransaction(ctx, tx, &db.TransactionOptions{
		XG: true,
	}); err != nil {
		return "", fmt.Errorf("addCrashReference failed: %w", err)
	}
	cfg := getNsConfig(ctx, bug.Namespace)
	// CrashCommit is the commit the crash happened on: bisection workflows need it in addition
	// to KernelCommit (fix bisection searches for the fix in CrashCommit..KernelCommit).
	args := map[string]any{
		"BugTitle":        bug.Title,
		"CrashCommit":     build.KernelCommit,
		"ReproOpts":       string(crash.ReproOpts),
		"ReproSyzID":      crash.ReproSyz,
		"ReproCID":        crash.ReproC,
		"CrashReportID":   crash.Report,
		"CrashLogID":      crash.Log,
		"KernelRepo":      build.KernelRepo,
		"KernelCommit":    build.KernelCommit, // overridden below for fix bisection jobs
		"KernelConfigID":  build.KernelConfig,
		"SyzkallerCommit": build.SyzkallerCommit,
		"TargetOS":        build.OS,
		"TargetArch":      build.Arch,
		"TargetVMArch":    build.VMArch,
		"VMType":          build.BuildEnv.VMType,
		"BaseRepository":  cfg.AI.BaseRepository,
		"BaseBranch":      cfg.AI.BaseBranch,
		"BaseCommit":      cfg.AI.BaseCommit,
	}
	if typ == ai.WorkflowBisectCause || typ == ai.WorkflowBisectFix {
		// The crash is remembered in the bisection result of the bug (see BugAIBisect.CrashID).
		args["CrashID"] = crashKey.IntID()
	}
	if typ == ai.WorkflowBisectCause || typ == ai.WorkflowBisectFix ||
		typ == ai.WorkflowPatching || typ == ai.WorkflowReproC {
		if bug.AIRootCause.Text != 0 {
			args["RootCauseAnalysisID"] = bug.AIRootCause.Text
			if typ != ai.WorkflowReproC {
				args["RootCauseCommit"] = bug.AIRootCause.KernelCommit
			}
		}
	}
	if typ == ai.WorkflowPatching && len(bug.AIBisectCause.Commits) != 0 {
		var commits []ai.Commit
		for _, com := range bug.AIBisectCause.Commits {
			commits = append(commits, ai.Commit{
				Hash:        com.Hash,
				Title:       com.Title,
				AuthorName:  com.AuthorName,
				AuthorEmail: com.Author,
				Date:        com.Date,
			})
		}
		args["BisectCauseCommits"] = commits
	}
	if typ == ai.WorkflowBisectFix {
		headBuild, err := fixBisectHeadBuild(ctx, bug.Namespace, crash)
		if err != nil {
			return "", fmt.Errorf("failed to get manager build for fix bisection: %w", err)
		}
		args["KernelCommit"] = headBuild.KernelCommit
		// On rebased trees the crash commit is not in the history of the latest commit.
		if kernelRepoInfo(ctx, build).Rebased {
			args["KernelRebased"] = true
		}
	}
	if manager, ok := extraArgs["KernelConfigManager"].(string); ok && manager != "" {
		manager, _ = activeManager(ctx, manager, bug.Namespace)
		mgrBuild, err := lastManagerBuild(ctx, bug.Namespace, manager)
		if err != nil {
			return "", fmt.Errorf("failed to get manager build config: %w", err)
		}
		args["KernelConfigID"] = mgrBuild.KernelConfig
		args["KernelConfigManager"] = manager
		args["TargetArch"] = mgrBuild.Arch
		args["TargetVMArch"] = mgrBuild.VMArch
		args["VMType"] = mgrBuild.BuildEnv.VMType
	}
	maps.Copy(args, extraArgs)
	return aidb.CreateJob(ctx, &aidb.Job{
		Type:        typ,
		Workflow:    workflow,
		Namespace:   bug.Namespace,
		BugID:       spanner.NullString{StringVal: bug.keyHash(ctx), Valid: true},
		Description: bug.displayTitle(),
		Link:        fmt.Sprintf("/bug?id=%v", bug.keyHash(ctx)),
		Args:        spanner.NullJSON{Valid: true, Value: args},
	})
}

// TODO: We could probably be more smart at avoiding looking into the specific
// reportings each time, e.g. in case of retrials on errors.
func autoCreatePatchIterationJobs(ctx context.Context, client APIClient) (bool, error) {
	var groups []*aidb.PendingCommentGroup
	for ns, cfg := range getConfig(ctx).Namespaces {
		if cfg.AI == nil || cfg.Decommissioned || !client.AllowedNamespace(ns) {
			continue
		}
		for _, stage := range cfg.AI.Stages {
			if !stage.AddressComments {
				continue
			}
			grp, err := aidb.LoadPendingCommentGroups(ctx, ns, stage.Name)
			if err != nil {
				return false, fmt.Errorf("failed to load pending comment groups for %v/%v: %w", ns, stage.Name, err)
			}
			for _, g := range grp {
				g.ReplyToComments = stage.ReplyToComments
				if timeNow(ctx).Sub(g.LatestComment) < stage.IterationDebounce {
					continue
				}
				groups = append(groups, g)
			}
		}
	}

	// Each attempt is an expensive transaction, and our query for selecting pending jobs is imprecise,
	// so limit the number, other jobs will be checked on next polls due to the random shuffle.
	rand.Shuffle(len(groups), func(i, j int) {
		groups[i], groups[j] = groups[j], groups[i]
	})
	const maxGroupsPerPoll = 5
	for _, g := range groups[:min(len(groups), maxGroupsPerPoll)] {
		job, err := aidb.CreatePatchIterationJob(ctx, g.ReportingID, g.ReplyToComments)
		if err != nil {
			log.Errorf(ctx, "failed to create patch iteration job for %v: %v", g.ReportingID, err)
		} else if job != nil {
			return true, nil
		}
	}
	return false, nil
}

func buildPatchHistory(ctx context.Context, job *aidb.Job) ([]ai.PatchHistoryEntry, error) {
	lineage, err := loadPatchLineage(ctx, job.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to load patch lineage: %w", err)
	}

	var history []ai.PatchHistoryEntry
	targetIDs := make(map[string]bool)
	if m, ok := job.Args.Value.(map[string]any); ok {
		if ids, _ := m["TargetCommentIDs"].([]any); ids != nil {
			for _, id := range ids {
				if s, ok := id.(string); ok {
					targetIDs[s] = true
				}
			}
		}
	}

	for _, node := range lineage {
		if node.Reporting == nil {
			continue // Skip the last node which is the job currently being polled.
		}

		reporting := node.Reporting
		parentDiff, parentDesc := extractPatch(node.Job)

		comments, err := aidb.LoadJobCommentsByReporting(ctx, reporting.ID)
		if err != nil {
			return nil, fmt.Errorf("failed to load comments for %s: %w", reporting.ID, err)
		}

		var uris []string
		for _, c := range comments {
			if c.BodyURI != "" {
				uris = append(uris, c.BodyURI)
			}
		}
		bodies, err := loadContent(ctx, uris)
		if err != nil {
			return nil, fmt.Errorf("failed to load comment bodies: %w", err)
		}

		var commentsInfo []ai.ExternalComment
		for _, c := range comments {
			isTarget := false
			if len(targetIDs) > 0 {
				isTarget = targetIDs[c.ID]
			} else {
				isTarget = !c.Processed
			}

			if !c.Processed && !isTarget {
				// This comment arrived after the job was created, or is not meant to be processed by this job.
				continue
			}

			commentsInfo = append(commentsInfo, ai.ExternalComment{
				ExtID:     c.ExtID,
				Author:    c.Author,
				Body:      bodies[c.BodyURI],
				Timestamp: c.Date,
				BotReply:  c.OwnEmail,
				New:       isTarget,
			})
		}

		history = append(history, ai.PatchHistoryEntry{
			Version:     int(reporting.Version.Int64),
			Diff:        parentDiff,
			Description: parentDesc,
			Comments:    commentsInfo,
		})
	}

	return history, nil
}

func extractPatch(job *aidb.Job) (diff, desc string) {
	if job != nil && job.Results.Valid {
		if m, ok := job.Results.Value.(map[string]any); ok {
			diff, _ = m["PatchDiff"].(string)
			desc, _ = m["PatchDescription"].(string)
		}
	}
	return diff, desc
}

type patchIterationNode struct {
	Job       *aidb.Job
	Reporting *aidb.JobReporting // The reporting of this job that led to the next iteration. (nil for the target job)
}

// loadPatchLineage returns the linear history of iterations up to the given job.
// The oldest job (root) is at index 0. The target job is at the last index.
func loadPatchLineage(ctx context.Context, jobID string) ([]patchIterationNode, error) {
	var nodes []patchIterationNode
	var childReporting *aidb.JobReporting
	for jobID != "" {
		j, err := aidb.LoadJob(ctx, jobID)
		if err != nil || j == nil {
			break
		}

		nodes = append(nodes, patchIterationNode{
			Job:       j,
			Reporting: childReporting,
		})

		if !j.ParentReportingID.Valid {
			break
		}

		rep, err := aidb.LoadJobReporting(ctx, j.ParentReportingID.StringVal)
		if err != nil || rep == nil {
			break
		}

		childReporting = rep
		jobID = rep.JobID
	}

	slices.Reverse(nodes)
	return nodes, nil
}

func collectChangelog(ctx context.Context, jobID, currentStage string) []dashapi.ChangelogEntry {
	lineage, _ := loadPatchLineage(ctx, jobID)
	var stageNodes []patchIterationNode
	for _, node := range lineage {
		if node.Reporting != nil && node.Reporting.Stage != currentStage {
			stageNodes = nil
		} else {
			stageNodes = append(stageNodes, node)
		}
	}

	var changes []dashapi.ChangelogEntry
	for i, node := range stageNodes {
		link := ""
		if node.Reporting != nil {
			link = node.Reporting.ExternalLink()
		}

		text := ""
		if i > 0 && node.Job.Results.Valid {
			if m, ok := node.Job.Results.Value.(map[string]any); ok {
				text, _ = m["NewChangeLog"].(string)
			}
		}
		if text == "" && link == "" {
			continue
		}
		changes = append(changes, dashapi.ChangelogEntry{
			Version: i + 1,
			Link:    link,
			Text:    text,
		})
	}
	slices.Reverse(changes)
	return changes
}

const (
	maxAutoReproCJobs     = 2
	maxAutoReproCAttempts = 2
	// As of Dec 2026, ~88% of syzkaller-native reproducers arrive within 18 hours of the first crash.
	reproCMinAge   = 18 * time.Hour
	reproCMaxAge   = 30 * 24 * time.Hour
	reproCPatchAge = 30 * 24 * time.Hour

	maxAutoBisectCauseAttempts = 2
	maxAutoBisectFixAttempts   = 2
	// Cause and fix bisection share this limit of unfinished jobs.
	maxAutoBisectJobs = 4
	// Fix bisection waits 30 days after the last crash, and is repeated 30 days after
	// the last successful job unless a fixing commit was found.
	fixBisectRepeat = 24 * 30 * time.Hour

	maxAutoPatchingAttempts = 1
	// Automatic patching jobs are created only while there are fewer than maxPatchJobsInProgress
	// unfinished patching and patch iteration jobs (including the manually created ones).
	maxPatchJobsInProgress = 2
	// Don't compete with the patches that people discuss.
	autoPatchHumanPatchAge = 30 * 24 * time.Hour
)

// Automatic creation of these workflows starts only while there are fewer than the configured
// number of unfinished jobs of that workflow type in the namespace, so they do not take over
// the agents. Cause and fix bisection share one limit: their unfinished jobs are counted together.
var maxAutoJobsInProgress = map[ai.WorkflowType]int64{
	ai.WorkflowReproC:      maxAutoReproCJobs,
	ai.WorkflowBisectCause: maxAutoBisectJobs,
	ai.WorkflowBisectFix:   maxAutoBisectJobs,
	ai.WorkflowPatching:    maxPatchJobsInProgress,
}

// Automatic retries of failed (non-aborted) jobs of these workflows are capped
// to avoid repeatedly creating doomed or costly jobs.
// Only the jobs after the last successful job of the workflow are counted.
var maxAutoAttempts = map[ai.WorkflowType]int{
	ai.WorkflowReproC:      maxAutoReproCAttempts,
	ai.WorkflowBisectCause: maxAutoBisectCauseAttempts,
	ai.WorkflowBisectFix:   maxAutoBisectFixAttempts,
	ai.WorkflowPatching:    maxAutoPatchingAttempts,
}

func filterWorkflowsForNS(ctx context.Context, ns string, cfg *Config, reqWorkflows []dashapi.AIWorkflow) (
	[]dashapi.AIWorkflow, error) {
	counts, err := aidb.CountUnfinishedJobs(ctx, ns)
	if err != nil {
		return nil, fmt.Errorf("failed to count AI jobs in progress for %v: %w", ns, err)
	}
	bisects := counts[ai.WorkflowBisectCause] + counts[ai.WorkflowBisectFix]
	counts[ai.WorkflowBisectCause], counts[ai.WorkflowBisectFix] = bisects, bisects
	counts[ai.WorkflowPatching] += counts[ai.WorkflowPatchIteration]
	var workflows []dashapi.AIWorkflow
	for _, w := range reqWorkflows {
		if w.Type == ai.WorkflowReproC && !cfg.AI.AutoReproC {
			continue
		}
		if w.Type == ai.WorkflowPatching && cfg.AI.AutoPatch == nil {
			continue
		}
		if limit, ok := maxAutoJobsInProgress[w.Type]; ok && counts[w.Type] >= limit {
			continue
		}
		workflows = append(workflows, w)
	}
	return workflows, nil
}

// autoCreateAIJobs attempts to auto-assign AI jobs for the given requested workflows.
// To avoid race conditions between concurrent agents, it operates in two phases,
// both leveraging Datastore transactions:
//  1. findPendingJobs: checks bugs that have matching AIPendingWorkflows.
//  2. processStaleBugs: evaluates stale bugs (AIJobCheck < currentDate).
//
// Both phases (re-)compute applicable workflows and update AIJobCheck and AIPendingWorkflows.
func autoCreateAIJobs(ctx context.Context, reqWorkflows []dashapi.AIWorkflow, client APIClient) (bool, error) {
	// Many bugs of the same manager may be checked below, see fixBisectHeadBuild.
	ctx = context.WithValue(ctx, &headBuildCacheKey, map[string]*Build{})
	date := int64(timeDate(timeNow(ctx)))
	for ns, cfg := range getConfig(ctx).Namespaces {
		if cfg.AI == nil || cfg.Decommissioned || !client.AllowedNamespace(ns) {
			continue
		}
		workflowsForNS, err := filterWorkflowsForNS(ctx, ns, cfg, reqWorkflows)
		if err != nil {
			return false, err
		}
		if len(workflowsForNS) == 0 {
			continue
		}
		if created, err := findPendingJobs(ctx, ns, date, workflowsForNS); err != nil {
			return false, err
		} else if created {
			return true, nil
		}
		if created, err := processStaleBugs(ctx, ns, date, workflowsForNS); err != nil {
			return false, err
		} else if created {
			return true, nil
		}
	}
	return false, nil
}

func findPendingJobs(ctx context.Context, ns string, date int64, reqWorkflows []dashapi.AIWorkflow) (bool, error) {
	for _, req := range reqWorkflows {
		query := db.NewQuery("Bug").
			Filter("Namespace=", ns).
			Filter("Status=", BugStatusOpen).
			Filter("AIPendingWorkflows=", string(req.Type))
		if req.Type == ai.WorkflowBisectCause || req.Type == ai.WorkflowPatching {
			// Newer bugs go first within the quota.
			query = query.Order("-FirstTime")
		}
		var bugs []*Bug
		keys, err := query.Limit(1).GetAll(ctx, &bugs)
		if err != nil {
			return false, fmt.Errorf("failed to fetch pending bugs: %w", err)
		}
		if len(bugs) == 0 {
			continue
		}
		created, err := tryCreateAIJobForBug(ctx, bugs[0], keys[0], date, reqWorkflows)
		if created || err != nil {
			return created, err
		}
	}
	return false, nil
}

func processStaleBugs(ctx context.Context, ns string, date int64, reqWorkflows []dashapi.AIWorkflow) (bool, error) {
	var bugs []*Bug
	_, err := db.NewQuery("Bug").
		Filter("Namespace=", ns).
		Filter("Status=", BugStatusOpen).
		Filter("AIJobCheck<", date).
		Limit(100).
		GetAll(ctx, &bugs)
	if err != nil {
		return false, fmt.Errorf("failed to fetch stale bugs: %w", err)
	}
	// Prefer newer bugs when evaluating a stale batch so they get priority for limited workflows.
	slices.SortStableFunc(bugs, func(a, b *Bug) int {
		return b.FirstTime.Compare(a.FirstTime)
	})
	for _, bug := range bugs {
		created, err := tryCreateAIJobForBug(ctx, bug, bug.key(ctx), date, reqWorkflows)
		if created || err != nil {
			return created, err
		}
	}
	return false, nil
}

func tryCreateAIJobForBug(ctx context.Context, bug *Bug, bugKey *db.Key, date int64,
	reqWorkflows []dashapi.AIWorkflow) (bool, error) {
	pending, err := pendingWorkflowsForBug(ctx, bug, bugKey)
	if err != nil {
		log.Errorf(ctx, "failed to get pending workflows for bug %v: %v", bugKey.StringID(), err)
		return false, nil
	}

	created := false
	var matchedReq dashapi.AIWorkflow
	for _, req := range reqWorkflows {
		idx := slices.Index(pending, string(req.Type))
		if idx == -1 {
			continue
		}
		pending = slices.Delete(pending, idx, idx+1)
		created = true
		matchedReq = req
		break
	}

	errConflict := fmt.Errorf("bug already evaluated or modified")
	err = updateSingleBug(ctx, bugKey, func(txBug *Bug) error {
		if txBug.AIJobCheck != bug.AIJobCheck || !slices.Equal(txBug.AIPendingWorkflows, bug.AIPendingWorkflows) {
			return errConflict
		}
		txBug.AIJobCheck = max(txBug.AIJobCheck, date)
		txBug.AIPendingWorkflows = pending
		return nil
	})
	if err != nil {
		if errors.Is(err, errConflict) {
			return false, nil
		}
		return false, err
	}

	if created {
		var extraArgs map[string]any
		if matchedReq.Type == ai.WorkflowReproC && crash.TitleToType(bug.Title) == crash.KCSANDataRace {
			var createErr error
			extraArgs, createErr = kcsanReproExtraArgs(ctx, bug, bugKey)
			if createErr != nil {
				// Don't abort the entire auto-create pass if one bug's build/config lookup fails.
				log.Errorf(ctx, "failed to prepare kcsan repro-c args for bug %v: %v",
					bugKey.StringID(), createErr)
				return false, nil
			}
		}
		_, createErr := bugJobCreate(ctx, matchedReq.Name, matchedReq.Type, bug, extraArgs)
		if errors.Is(createErr, aidb.ErrDuplicateJob) {
			// The same job was queued manually in the meantime, it will be started as any other queued job.
			return false, nil
		}
		if createErr != nil {
			return false, fmt.Errorf("failed to create ai job %v for bug %v: %w", matchedReq.Type, bugKey.StringID(), createErr)
		}
		return true, nil
	}
	return false, nil
}

// pendingWorkflowsForBug returns a list of workflow types that the bug qualifies for,
// excluding workflows that already have running or completed jobs, or jobs that are
// in exponential backoff.
func pendingWorkflowsForBug(ctx context.Context, bug *Bug, bugKey *db.Key) ([]string, error) {
	workflows := workflowsForBug(ctx, bug, false)
	if len(workflows) == 0 {
		return nil, nil
	}
	jobs, err := aidb.LoadBugJobs(ctx, bugKey.StringID())
	if err != nil {
		return nil, err
	}
	// Schedule repro-c only after assessment-kcsan classifies the race as harmful;
	// defer the expensive manager/config lookup until after the attempts filter below.
	var kcsanRes *ai.AssessmentKCSANOutputs
	if crash.TitleToType(bug.Title) == crash.KCSANDataRace && canAutoReproBug(ctx, bug) {
		if kcsanRes = kcsanAssessment(bug, jobs); kcsanRes != nil && !kcsanRes.Benign {
			workflows[ai.WorkflowReproC] = true
		}
	}
	workflowAttempts := map[ai.WorkflowType]struct {
		count  int
		failed int
		last   time.Time
	}{}
	// The jobs are ordered from the newest to the oldest one.
	succeeded := map[ai.WorkflowType]bool{}
	for _, job := range jobs {
		typ := job.Type
		if !job.Finished.Valid {
			// Already have a pending or a running job.
			delete(workflows, typ)
			continue
		}
		if job.Error == "" {
			// Have a finished successful job.
			if !canRepeatAIJob(ctx, bug, job) {
				delete(workflows, typ)
			}
			succeeded[typ] = true
			continue
		}
		// Have a failed, or aborted job. Those before the last successful job don't count.
		if succeeded[typ] {
			continue
		}
		attempts := workflowAttempts[typ]
		attempts.count++
		if !job.Aborted {
			attempts.failed++
		}
		if jobTime := aiJobAttemptTime(job); jobTime.After(attempts.last) {
			attempts.last = jobTime
		}
		workflowAttempts[typ] = attempts
	}
	// For failed/aborted jobs, we don't know if the reason was temporary or permanent.
	// Failed kernel builds and failed repros may be permanent, but also may be flakes,
	// or may be fixed over time. So we retry failed/aborted jobs with an exponential
	// backoff based on attempts count. 1 job is retried in 1 day; 2 jobs - in 2 days;
	// 3 jobs - in 4 days, and so on up to the cap of 30 days.
	// Automatic retries of failed (non-aborted) jobs are capped, see maxAutoAttempts.
	for typ, attempts := range workflowAttempts {
		if limit, ok := maxAutoAttempts[typ]; ok && attempts.failed >= limit {
			delete(workflows, typ)
			continue
		}
		retryPeriod := time.Duration(min(30, 1<<(attempts.count-1))) * 24 * time.Hour
		if timeSince(ctx, attempts.last) < retryPeriod {
			delete(workflows, typ)
		}
	}
	// Check target manager availability last to avoid extra Datastore/blob reads for skipped jobs.
	if workflows[ai.WorkflowReproC] && kcsanRes != nil &&
		kcsanReproManager(ctx, bug, nil, kcsanRes) == "" {
		delete(workflows, ai.WorkflowReproC)
	}
	if len(workflows) == 0 {
		return nil, nil
	}
	if err := dropUnsupportedWorkflows(ctx, bug, jobs, workflows); err != nil {
		return nil, err
	}
	var pending []string
	for workflow := range workflows {
		pending = append(pending, string(workflow))
	}
	slices.Sort(pending)
	return pending, nil
}

// canRepeatAIJob says if a new job of the same workflow can be created after the successful job.
// Successful jobs are final, except for fix bisection that has not found a fixing commit
// (the bug is still present, or nothing was determined): it is repeated once fixBisectRepeat
// has passed since the last successful job.
func canRepeatAIJob(ctx context.Context, bug *Bug, job *aidb.Job) bool {
	return job.Type == ai.WorkflowBisectFix && len(bug.AIBisectFix.Commits) == 0 &&
		timeSince(ctx, job.Finished.Time) >= fixBisectRepeat
}

// aiJobAttemptTime returns when the job was started, or created if it was not started.
func aiJobAttemptTime(job *aidb.Job) time.Time {
	if job.Started.Valid {
		return job.Started.Time
	}
	return job.Created
}

// Arches supported by syz-agent (see syz-agent/k8s/overlays/prod-agent/agent-config.json).
var aiSupportedArches = []string{targets.AMD64, targets.ARM64, targets.ARM, targets.I386, targets.RiscV64}

// dropUnsupportedWorkflows removes the workflows that can't run for the bug now.
func dropUnsupportedWorkflows(ctx context.Context, bug *Bug, jobs []*aidb.Job,
	workflows map[ai.WorkflowType]bool) error {
	// The crash and its build are what jobs of the bug are created for (see bugJobCreate).
	crash, _, err := findCrashForBug(ctx, bug)
	if err != nil {
		return err
	}
	build, err := loadBuild(ctx, bug.Namespace, crash.BuildID)
	if err != nil {
		return err
	}
	if !buildHasSupportedAIArch(build) {
		clear(workflows)
		return nil
	}
	if !workflows[ai.WorkflowBisectFix] {
		return nil
	}
	if getNsConfig(ctx, bug.Namespace).Managers[crash.Manager].FixBisectionDisabled {
		delete(workflows, ai.WorkflowBisectFix)
		return nil
	}
	hasNewer, err := hasNewerKernelBuild(ctx, crash, build, lastFixBisectCommit(jobs))
	if err != nil {
		return err
	}
	if !hasNewer {
		delete(workflows, ai.WorkflowBisectFix)
	}
	return nil
}

func buildHasSupportedAIArch(build *Build) bool {
	return build.Type != BuildFailed && build.OS == targets.Linux &&
		slices.Contains(aiSupportedArches, build.Arch)
}

// hasNewerKernelBuild says if automatic fix bisection of the crash (that happened on the build)
// has something new to search through: the manager has built a newer kernel from the same tree
// since the crash and since the last successful fix bisection of the bug (which ran on the bisected
// commit, if any). Otherwise:
//   - if the manager has switched to another kernel tree, the crash commit and the latest commit
//     are unrelated,
//   - if the manager can't build the latest kernel, the agent would most likely fail to build it as well,
//   - if fix bisection already ran on the latest commit, repeating it would give the same result.
func hasNewerKernelBuild(ctx context.Context, crash *Crash, build *Build, bisected string) (bool, error) {
	head, err := fixBisectHeadBuild(ctx, build.Namespace, crash)
	if err != nil {
		return false, err
	}
	return vcs.SameRepo(head.KernelRepo, build.KernelRepo) && head.KernelBranch == build.KernelBranch &&
		head.KernelCommit != build.KernelCommit && head.KernelCommit != bisected, nil
}

// lastFixBisectCommit returns the kernel commit the last successful fix bisection job ran on,
// or an empty string if there was none. The jobs are ordered from the newest to the oldest one.
func lastFixBisectCommit(jobs []*aidb.Job) string {
	for _, job := range jobs {
		if job.Type == ai.WorkflowBisectFix && job.Finished.Valid && job.Error == "" {
			args, _ := job.Args.Value.(map[string]any)
			commit, _ := args["KernelCommit"].(string)
			return commit
		}
	}
	return ""
}

var headBuildCacheKey = "Cache of fixBisectHeadBuild results"

// fixBisectHeadBuild returns the build that fix bisection of the crash searches for the fix up to:
// the latest build of the manager the crash happened on.
// The builds are cached if the context has a cache (see autoCreateAIJobs).
func fixBisectHeadBuild(ctx context.Context, ns string, crash *Crash) (*Build, error) {
	manager, _ := activeManager(ctx, crash.Manager, ns)
	cache, _ := ctx.Value(&headBuildCacheKey).(map[string]*Build)
	key := ns + "/" + manager
	if build := cache[key]; build != nil {
		return build, nil
	}
	build, err := lastManagerBuild(ctx, ns, manager)
	if err != nil {
		return nil, err
	}
	if cache != nil {
		cache[key] = build
	}
	return build, nil
}

func (bug *Bug) hasRecentPatchCandidate(ctx context.Context, maxAge time.Duration) bool {
	lastPatch := bug.discussionSummary().LastPatchMessage
	return !lastPatch.IsZero() && timeSince(ctx, lastPatch) < maxAge
}

// Automatic C reproducer generation heuristics:
// - Namespace must have AutoReproC enabled.
// - Open bugs only, with no fixing commits.
// - Must have a crash report, but no existing C reproducer.
// - Wait at least 18h for human / syzkaller-native reproducers to arrive.
// - Last crash must be within 30 days to ensure the bug is still fresh / relevant.
// - Skip bugs that have recent patch candidates being discussed / tested.
func canAutoReproBug(ctx context.Context, bug *Bug) bool {
	nsCfg := getNsConfig(ctx, bug.Namespace)
	return nsCfg.AI != nil && nsCfg.AI.AutoReproC &&
		bug.Status == BugStatusOpen && len(bug.Commits) == 0 &&
		!bug.HasCRepro && bug.HasReport &&
		timeSince(ctx, bug.FirstTime) > reproCMinAge &&
		timeSince(ctx, bug.LastTime) < reproCMaxAge &&
		!bug.hasRecentPatchCandidate(ctx, reproCPatchAge)
}

// Automatic patching heuristics:
// - Namespace must enable it with AIConfig.AutoPatch, which also selects the bugs.
// - Public bugs only: the patches are sent to public mailing lists.
// - Open bugs only, with no fixing commits.
// - Must have a reproducer that still works: the patching workflow starts with reproducing the bug.
// - Skip bugs that have recent patch candidates being discussed / tested.
func canAutoPatchBug(ctx context.Context, bug *Bug) bool {
	cfg := getNsConfig(ctx, bug.Namespace).AI
	return cfg != nil && cfg.AutoPatch != nil &&
		bug.isPublic(ctx) &&
		bug.Status == BugStatusOpen && len(bug.Commits) == 0 &&
		bug.HasHeadRepro() &&
		!bug.hasRecentPatchCandidate(ctx, autoPatchHumanPatchAge) &&
		cfg.AutoPatch(bug)
}

func isKernelCrashBugTitle(title string, typ crash.Type) bool {
	if title == corruptedReportTitle ||
		title == suppressedReportTitle ||
		strings.HasPrefix(title, "panic:") ||
		strings.HasPrefix(title, "go runtime error") ||
		strings.Contains(title, "build error") ||
		strings.Contains(title, "boot error") ||
		strings.Contains(title, "test error") {
		return false
	}
	switch typ {
	case crash.SyzFailure, crash.NoOutput, crash.LostConnection, crash.UnexpectedReboot:
		return false
	}
	return true
}

func canAutoReproCBugTitle(title string, typ crash.Type) bool {
	if typ.IsKCSAN() {
		// Unassessed KCSAN bugs are skipped here; harmful ones are enabled in pendingWorkflowsForBug.
		return false
	}
	return isKernelCrashBugTitle(title, typ) &&
		!strings.HasPrefix(title, "INFO:") &&
		typ != crash.Hang
}

// kcsanAssessment returns the parsed outputs of the latest completed assessment-kcsan job
// (jobs are ordered newest-first by aidb.LoadBugJobs), or nil if none succeeded or a human
// reviewer marked the race benign or the AI job incorrect.
func kcsanAssessment(bug *Bug, jobs []*aidb.Job) *ai.AssessmentKCSANOutputs {
	if bug != nil && slices.ContainsFunc(bug.Labels, func(l BugLabel) bool {
		return l.Label == RaceLabel && l.Value == BenignRace
	}) {
		return nil
	}
	for _, job := range jobs {
		if job.Type != ai.WorkflowAssessmentKCSAN || !job.Finished.Valid || job.Error != "" {
			continue
		}
		if job.Correct.Valid && !job.Correct.Bool {
			return nil
		}
		res, err := castJobResults[ai.AssessmentKCSANOutputs](job)
		if err != nil {
			return nil
		}
		return &res
	}
	return nil
}

// kcsanReproManager selects a non-KCSAN target manager for reproducing a harmful KCSAN data race,
// so that only the downstream failure (not the race itself) is reported:
//   - "kasan" / "kmsan": an active same-arch manager with the required sanitizer enabled.
//   - "any": any active same-arch non-KCSAN manager.
//   - "user" / "none": return "" to skip repro-c.
func kcsanReproManager(ctx context.Context, bug *Bug, crash *Crash, assessment *ai.AssessmentKCSANOutputs) string {
	var want string
	switch assessment.FailureDetectableBy {
	case ai.KCSANFailureDetectableByKASAN:
		want = "CONFIG_KASAN=y"
	case ai.KCSANFailureDetectableByKMSAN:
		want = "CONFIG_KMSAN=y"
	case ai.KCSANFailureDetectableByAny:
	default:
		return ""
	}
	var err error
	if crash == nil {
		crash, _, err = findCrashForBug(ctx, bug)
		if err != nil {
			return ""
		}
	}
	crashBuild, err := loadBuild(ctx, bug.Namespace, crash.BuildID)
	if err != nil {
		return ""
	}
	return findManagerByConfig(ctx, bug.Namespace, crashBuild, func(cfg string) bool {
		return strings.Contains(cfg, want) && !strings.Contains(cfg, "CONFIG_KCSAN=y")
	})
}

// findManagerByConfig returns the highest-ranked active manager in ns whose latest Linux build
// matches crashBuild.Arch and satisfies match(kernelConfig), preferring managers on the same
// KernelRepo before ranking by (ConfigManager.Priority DESC, Repo.ReportingPriority DESC, Name ASC).
func findManagerByConfig(ctx context.Context, ns string, crashBuild *Build, match func(string) bool) string {
	if !slices.Contains(aiSupportedArches, crashBuild.Arch) {
		return ""
	}
	managers, _, err := loadAllManagers(ctx, ns)
	if err != nil {
		return ""
	}
	nsCfg := getNsConfig(ctx, ns)
	var bestName string
	var bestSameRepo, bestMgrPrio, bestRepoPrio int
	for _, mgr := range managers {
		build, err := lastManagerBuild(ctx, ns, mgr.Name)
		if err != nil || build.Type == BuildFailed || build.OS != targets.Linux ||
			build.Arch != crashBuild.Arch {
			continue
		}
		// Prefer managers on the same kernel repo since repro-c applies their .config to crash.Commit.
		sameRepo := 0
		if vcs.SameRepo(build.KernelRepo, crashBuild.KernelRepo) {
			sameRepo = 1
		}
		mgrPrio := nsCfg.Managers[mgr.Name].Priority
		repoPrio := kernelRepoInfo(ctx, build).ReportingPriority
		if bestName != "" && cmp.Or(
			cmp.Compare(sameRepo, bestSameRepo),
			cmp.Compare(mgrPrio, bestMgrPrio),
			cmp.Compare(repoPrio, bestRepoPrio),
			// Tie-break by name ascending (candidate mgr.Name < bestName):
			cmp.Compare(bestName, mgr.Name),
		) <= 0 {
			continue
		}
		cfg, _, err := getText(ctx, textKernelConfig, build.KernelConfig)
		if err != nil || !match(string(cfg)) {
			continue
		}
		bestName, bestSameRepo, bestMgrPrio, bestRepoPrio = mgr.Name, sameRepo, mgrPrio, repoPrio
	}
	return bestName
}

// kcsanReproExtraArgs builds the extra AI job arguments for reproducing a harmful KCSAN bug.
// Setting KernelConfigManager directs both repro-c's kernel build and the subsequent JobTestPatch
// verification run to the target manager.
func kcsanReproExtraArgs(ctx context.Context, bug *Bug, bugKey *db.Key) (map[string]any, error) {
	jobs, err := aidb.LoadBugJobs(ctx, bugKey.StringID())
	if err != nil {
		return nil, err
	}
	assessment := kcsanAssessment(bug, jobs)
	if assessment == nil || assessment.Benign {
		return nil, fmt.Errorf("bug does not have a harmful KCSAN assessment")
	}
	crash, _, err := findCrashForBug(ctx, bug)
	if err != nil {
		return nil, err
	}
	manager := kcsanReproManager(ctx, bug, crash, assessment)
	if manager == "" {
		return nil, fmt.Errorf("no target manager for %q", assessment.FailureDetectableBy)
	}
	var crashReport []byte
	if crash.Report != 0 {
		crashReport, _, err = getText(ctx, textCrashReport, crash.Report)
		if err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"KernelConfigManager": manager,
		"BugDescription":      formatKCSANReproDescription(bug.Title, string(crashReport), assessment),
	}, nil
}

// formatKCSANReproDescription combines the original KCSAN report with the assessment's downstream
// failure analysis and instructions for the repro-c generator.
func formatKCSANReproDescription(bugTitle, crashReport string, assessment *ai.AssessmentKCSANOutputs) string {
	failure := "kernel crash (BUG, WARNING, general protection fault, etc.)"
	switch assessment.FailureDetectableBy {
	case ai.KCSANFailureDetectableByKASAN:
		failure = "memory corruption (KASAN) report"
	case ai.KCSANFailureDetectableByKMSAN:
		failure = "uninitialized memory (KMSAN) report"
	}
	guidance := fmt.Sprintf("Note: The target VM runs a kernel without KCSAN, so the data race itself is not "+
		"reported and there are no KCSAN watchpoint stalls widening the race window. Your reproducer must "+
		"actively widen the race window (e.g. via setup_delay_bp / kallsyms_lookup in race_toolkit.h with "+
		"read/write data breakpoints on the racing memory; instruction breakpoints on kernel text may be "+
		"unavailable) and trigger the downstream %s described in the assessment.", failure)
	return fmt.Sprintf("%s\n\n%s\n\nKCSAN Assessment:\n%s\n\n%s",
		bugTitle, crashReport, assessment.Explanation, guidance)
}

func canAutoBisectBug(bug *Bug, typ crash.Type) bool {
	return bug.Status == BugStatusOpen && len(bug.Commits) == 0 &&
		bug.HasReport && !typ.IsKCSAN() && isKernelCrashBugTitle(bug.Title, typ)
}

// Automatic AI cause bisection heuristics:
// - Open bugs only, with no fixing commits.
// - Must have a crash report (a reproducer is not required).
// - Skip KCSAN bugs, non-kernel/syzkaller crashes, and build/boot/test errors (see isKernelCrashBugTitle).
func canAutoBisectCause(bug *Bug, typ crash.Type) bool {
	return canAutoBisectBug(bug, typ)
}

// Automatic AI fix bisection heuristics:
//   - Open bugs only, with no fixing commits.
//   - Must have a crash report (a reproducer is not required).
//   - Skip KCSAN bugs, non-kernel/syzkaller crashes, and build/boot/test errors (see isKernelCrashBugTitle).
//   - At least 30 days since the last crash or the last StillPresent AI fix bisection
//     (see also canRepeatAIJob for when fix bisection is repeated).
func canAutoBisectFix(ctx context.Context, bug *Bug, typ crash.Type) bool {
	return canAutoBisectBug(bug, typ) &&
		timeSince(ctx, bug.lastPresentTime()) >= fixBisectRepeat
}

func workflowsForBug(ctx context.Context, bug *Bug, manual bool) map[ai.WorkflowType]bool {
	workflows := make(map[ai.WorkflowType]bool)
	typ := crash.TitleToType(bug.Title)
	// UAF bugs stuck in last but one reporting.
	if typ.IsUAF() && len(bug.Reporting) > 1 &&
		bug.Reporting[len(bug.Reporting)-1].Reported.IsZero() &&
		!bug.Reporting[len(bug.Reporting)-2].Reported.IsZero() {
		workflows[ai.WorkflowModeration] = true
	}
	if typ == crash.KCSANDataRace {
		workflows[ai.WorkflowAssessmentKCSAN] = true
	}
	workflows[ai.WorkflowAssessmentSecurity] = true
	if manual {
		// Workflows created only manually, or manual overrides bypassing auto-creation filters.
		if typ.IsUAF() {
			workflows[ai.WorkflowModeration] = true
		}
		if bug.HasHeadRepro() && canPatchBug(ctx, bug) {
			workflows[ai.WorkflowPatching] = true
		}
		workflows[ai.WorkflowRepro] = true
		workflows[ai.WorkflowReproC] = true
		workflows[ai.WorkflowBisectCause] = true
		workflows[ai.WorkflowBisectFix] = true
	} else {
		if canAutoReproBug(ctx, bug) && canAutoReproCBugTitle(bug.Title, typ) {
			workflows[ai.WorkflowReproC] = true
		}
		if canAutoBisectCause(bug, typ) {
			workflows[ai.WorkflowBisectCause] = true
		}
		if canAutoBisectFix(ctx, bug, typ) {
			workflows[ai.WorkflowBisectFix] = true
		}
		if canAutoPatchBug(ctx, bug) {
			workflows[ai.WorkflowPatching] = true
		}
	}
	return workflows
}

func createGerritChange(ctx context.Context, job *aidb.Job, bug *Bug) error {
	res, err := castJobResults[ai.PatchingOutputs](job)
	if err != nil {
		return err
	}
	trajectory, err := aidb.LoadTrajectory(ctx, job.ID)
	if err != nil {
		return err
	}
	models := extractExecutedModels(trajectory)
	// Add Fixes tag if we have cause bisection, but we need to verify it with LLMs
	// somehow since lots of them are wrong.
	// Probably shouldn't cc stable for all patches (e.g. removing a WARNING)?
	// If we run assessment-security workflow for the bug, we can check the results,
	// or priority label (don't cc stable on low prio bugs).
	res.Recipients = append(res.Recipients, ai.Recipient{Email: "stable@vger.kernel.org"})
	// TODO: add a human who reviewed the patch to authors.
	var links []string
	var closes []string
	var reportedBy []string
	if bug != nil {
		link, reporter := bugInfoForPatch(ctx, bug)
		closes = append(closes, link)
		if reporter != "" {
			reportedBy = append(reportedBy, reporter)
		}
	}
	links = append(links, fmt.Sprintf("%s/ai_job?id=%s", appURL(ctx), job.ID))
	description := email.FormatPatchDescription(res.PatchDescription, email.PatchTemplateData{
		Fixes:      res.Fixes,
		Tools:      models,
		Recipients: res.Recipients,
		Links:      links,
		Closes:     closes,
		ReportedBy: reportedBy,
	})
	changeID, link, err := gerrit.CreateChange(ctx, res.KernelRepo, res.KernelBranch,
		res.KernelCommit, description, res.PatchDiff)
	if err != nil {
		return err
	}
	log.Infof(ctx, "created gerrit change %v for job %v: %v", changeID, job.ID, link)
	return nil
}

const (
	aiCorrectnessCorrect   = "✅"
	aiCorrectnessIncorrect = "❌"
	aiCorrectnessUnset     = "❓"
	aiCorrectnessPending   = "⏳"
	aiCorrectnessRunning   = "🏃"
	aiCorrectnessErrored   = "💥"
)

func nullTime(v spanner.NullTime) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return v.Time
}

func nullString(v spanner.NullString) string {
	if !v.Valid {
		return ""
	}
	return v.StringVal
}

func nullJSON(v spanner.NullJSON) string {
	if !v.Valid {
		return ""
	}
	return fmt.Sprint(v.Value)
}

func nullInt64(v spanner.NullInt64) int {
	if !v.Valid {
		return 0
	}
	return int(v.Int64)
}

func compactAIJobs(jobs []*aidb.Job) []*aidb.Job {
	// Only keep non-aborted jobs, and show aborted jobs if they are newest per workflow.
	newestJob := make(map[string]*aidb.Job)
	for _, job := range jobs {
		g := newestJob[job.Workflow]
		if g == nil || job.Created.After(g.Created) {
			newestJob[job.Workflow] = job
		}
	}

	var filtered []*aidb.Job
	for _, job := range jobs {
		if !job.Aborted {
			filtered = append(filtered, job)
		} else if job == newestJob[job.Workflow] {
			filtered = append(filtered, job)
		}
	}

	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].Created.After(filtered[j].Created)
	})

	return filtered
}

// bugInfoForPatch returns the link to the bug and the Reported-by address for patches that fix it.
func bugInfoForPatch(ctx context.Context, bug *Bug) (string, string) {
	bugReporting := lastReportedReporting(bug)
	if bugReporting == nil && len(bug.Reporting) > 0 {
		bugReporting = &bug.Reporting[0]
	}
	if bugReporting != nil && bugReporting.ID != "" {
		reportedBy := ""
		if creditEmail, err := email.AddAddrContext(ownEmail(ctx), bugReporting.ID); err == nil {
			reportedBy = creditEmail
		}
		return appURL(ctx) + "/bug?extid=" + bugReporting.ID, reportedBy
	}
	return appURL(ctx) + bugLink(bug.keyHash(ctx)), ""
}

func extractExecutedModels(trajectory []*aidb.TrajectorySpan) []string {
	models := make(map[string]bool)
	for _, span := range trajectory {
		// We only collect models from "llm" type spans because they represent the actual
		// successful executions of the model. "agent" type spans represent the agent
		// configuration and contain the full model pool (including models that might have failed).
		if span.Type == "llm" && span.Model != "" {
			models[span.Model] = true
		}
	}
	return slices.Sorted(maps.Keys(models))
}

// handleAITestReproCJob launches a C reproducer test job for a given AI job.
// It returns the link to the page where the test job will be displayed.
func handleAITestReproCJob(ctx context.Context, aiJob *aidb.Job, userEmail string, r *http.Request) (string, error) {
	bug, err := loadAIJobBug(ctx, aiJob)
	if err != nil {
		return "", err
	}
	reproC, manager := extractAIJobReproC(aiJob, bug)
	if len(reproC) == 0 {
		return "", fmt.Errorf("%w: C reproducer is empty", ErrClientBadRequest)
	}
	if selected := r.PostFormValue("manager"); selected != "" {
		manager = selected
	}
	if manager == "" {
		return "", fmt.Errorf("%w: target manager is not specified", ErrClientBadRequest)
	}
	_, _, err = testAIJobReproC(ctx, aiJob, bug, userEmail, manager, reproC)
	if err != nil {
		if _, ok := errors.AsType[*BadTestRequestError](err); ok || errors.Is(err, errNoManagerBuilds) {
			return "", fmt.Errorf("%w: %w", ErrClientBadRequest, err)
		}
		return "", err
	}
	if bug == nil {
		return fmt.Sprintf("/ai_job?id=%v", aiJob.ID), nil
	}
	return bugLink(bug.keyHash(ctx)), nil
}

// loadReproCTestManagers returns the sorted list of active managers in the AI job's namespace
// and the default manager for testing the reproducer (or empty if none can be inferred).
func loadReproCTestManagers(ctx context.Context, job *aidb.Job) ([]string, string, error) {
	managers, err := CachedManagerList(ctx, job.Namespace)
	if err != nil {
		return nil, "", err
	}
	slices.Sort(managers)
	bug, err := loadAIJobBug(ctx, job)
	if err != nil {
		return nil, "", err
	}
	_, defaultManager := extractAIJobReproC(job, bug)
	if defaultManager != "" {
		defaultManager, _ = activeManager(ctx, defaultManager, job.Namespace)
	}
	return managers, defaultManager, nil
}

// loadReproCTests returns the test jobs created for the C reproducer generated by the AI job.
func loadReproCTests(ctx context.Context, aiJobID string) ([]*uiJob, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("AIJobID=", aiJobID).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, fmt.Errorf("failed to query jobs: %w", err)
	}
	uiJobs := getUIJobs(ctx, keys, jobs)
	slices.SortFunc(uiJobs, func(a, b *uiJob) int {
		return b.Created.Compare(a.Created)
	})
	return uiJobs, nil
}
