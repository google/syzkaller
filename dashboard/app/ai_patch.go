// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/syzkaller/dashboard/app/aidb"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"google.golang.org/appengine/v2"
	db "google.golang.org/appengine/v2/datastore"
	"google.golang.org/appengine/v2/log"
)

// The sync covers the bugs whose patches have seen any activity during this period.
// Bug.AIPatch of other bugs is not updated, but nothing has happened to their patches since then anyway.
const aiPatchSyncWindow = 30 * 24 * time.Hour

// Older patches are not worth advertising in bug reports.
const maxAIPatchMentionAge = 30 * 24 * time.Hour

// handleAIPatchSync periodically copies the state of AI-generated patches from the AI database
// to Bug.AIPatch, so that the code that deals with bugs (e.g. reporting filters) does not need
// to query the AI database. The state is fully recalculated every time and this is the only place
// where it's updated, so it may lag behind the AI database, but does not diverge from it.
func handleAIPatchSync(w http.ResponseWriter, r *http.Request) {
	ctx := appengine.NewContext(r)
	for ns, cfg := range getConfig(ctx).Namespaces {
		// Patches are reviewed only in namespaces with AI reporting stages.
		if cfg.AI == nil || len(cfg.AI.Stages) == 0 || cfg.Decommissioned {
			continue
		}
		if err := syncAIPatches(ctx, ns); err != nil {
			log.Errorf(ctx, "failed to sync AI patches for %v: %v", ns, err)
		}
	}
}

func syncAIPatches(ctx context.Context, ns string) error {
	jobs, reports, err := aidb.LoadPatchJobs(ctx, ns, timeNow(ctx).Add(-aiPatchSyncWindow))
	if err != nil {
		return err
	}
	patches := bugAIPatches(jobs, reports)
	// Datastore limits the number of entities in a single GetMulti call.
	const batch = 1000
	for bugIDs := range slices.Chunk(slices.Collect(maps.Keys(patches)), batch) {
		keys := make([]*db.Key, len(bugIDs))
		for i, bugID := range bugIDs {
			keys[i] = db.NewKey(ctx, "Bug", bugID, 0, nil)
		}
		bugs := make([]*Bug, len(keys))
		if err := db.GetMulti(ctx, keys, bugs); err != nil {
			return err
		}
		// Normally only few bugs change between the runs, so update them one by one.
		for i, bug := range bugs {
			patch := patches[bugIDs[i]]
			if bug.AIPatch.equal(patch) {
				continue
			}
			err := updateSingleBug(ctx, keys[i], func(bug *Bug) error {
				bug.AIPatch = patch
				return nil
			})
			if err != nil {
				log.Errorf(ctx, "failed to update AI patch of bug %v: %v", bugIDs[i], err)
			}
		}
	}
	return nil
}

// aiPatchCandidate returns the AI-generated patch for the bug that waits for a review,
// or nil if there is no such patch.
func (bug *Bug) aiPatchCandidate(ctx context.Context) *dashapi.AIPatch {
	patch := &bug.AIPatch
	if patch.State != AIPatchCandidate || patch.Link == "" || len(bug.Commits) != 0 ||
		timeSince(ctx, patch.Posted) > maxAIPatchMentionAge {
		return nil
	}
	// Bug.AIPatch may lag, make sure that the patch has not been approved or rejected in the meantime.
	job, err := aidb.LoadJob(ctx, patch.JobID)
	if err != nil {
		log.Errorf(ctx, "failed to load AI job %v: %v", patch.JobID, err)
		return nil
	}
	if job.Correct.Valid {
		return nil
	}
	_, desc := extractPatch(job)
	title, _, _ := strings.Cut(desc, "\n")
	return &dashapi.AIPatch{
		Title: strings.TrimSpace(title),
		Link:  patch.Link,
	}
}

// bugAIPatches calculates Bug.AIPatch for the bugs (the map keys are bug IDs) that have the jobs.
// The jobs must be sorted from the newest to the oldest one, and the reports must include
// all reports of the jobs.
func bugAIPatches(jobs []*aidb.PatchJob, reports []*aidb.JobReporting) map[string]BugAIPatch {
	jobReports := make(map[string][]*aidb.JobReporting)
	reportJobs := make(map[string]string)
	for _, report := range reports {
		jobReports[report.JobID] = append(jobReports[report.JobID], report)
		reportJobs[report.ID] = report.JobID
	}
	bugJobs := make(map[string][]*aidb.PatchJob)
	for _, job := range jobs {
		bugJobs[job.BugID] = append(bugJobs[job.BugID], job)
	}
	patches := make(map[string]BugAIPatch)
	for bugID, jobs := range bugJobs {
		patches[bugID] = makeBugAIPatch(jobs, jobReports, reportJobs)
	}
	return patches
}

// If a bug has several patches, Bug.AIPatch describes the one that matters the most for the reporting
// of the bug (and the newest one among equals): e.g. an approved patch has already been sent
// to the public mailing lists, so it does not matter that a newer patching job has failed.
var aiPatchStatePriority = []AIPatchState{
	AIPatchFailed,
	AIPatchRejected,
	AIPatchPending,
	AIPatchCandidate,
	AIPatchApproved,
}

// makeBugAIPatch calculates Bug.AIPatch from all patching and patch iteration jobs of a bug
// (sorted from the newest to the oldest one). The reportJobs map maps report IDs to their job IDs.
func makeBugAIPatch(jobs []*aidb.PatchJob, jobReports map[string][]*aidb.JobReporting,
	reportJobs map[string]string) BugAIPatch {
	// A patching job starts a new patch, patch iteration jobs make new versions of it.
	// Group the jobs by the patch they work on.
	jobByID := make(map[string]*aidb.PatchJob)
	for _, job := range jobs {
		jobByID[job.ID] = job
	}
	var roots []*aidb.PatchJob
	patchJobs := make(map[*aidb.PatchJob][]*aidb.PatchJob)
	for _, job := range jobs {
		root := patchRoot(job, jobByID, reportJobs)
		if root == nil {
			continue
		}
		if job == root {
			roots = append(roots, root)
		}
		patchJobs[root] = append(patchJobs[root], job)
	}
	var ret BugAIPatch
	for _, root := range roots {
		patch := makePatchState(patchJobs[root], jobReports)
		if slices.Index(aiPatchStatePriority, patch.State) > slices.Index(aiPatchStatePriority, ret.State) {
			ret = patch
		}
	}
	// The bug may be held and released via any version of any patch, the last request wins.
	var held, unheld time.Time
	for _, job := range jobs {
		if job.Held.Valid && job.Held.Time.After(held) {
			held = job.Held.Time
		}
		if job.Unheld.Valid && job.Unheld.Time.After(unheld) {
			unheld = job.Unheld.Time
		}
	}
	ret.Held = held.After(unheld)
	// Datastore does not preserve the full precision of timestamps.
	ret.Posted = ret.Posted.Truncate(time.Second)
	ret.LastComment = ret.LastComment.Truncate(time.Second)
	return ret
}

// patchRoot returns the patching job that started the patch the job works on,
// or nil if it's not among the jobs.
func patchRoot(job *aidb.PatchJob, jobByID map[string]*aidb.PatchJob, reportJobs map[string]string) *aidb.PatchJob {
	// Protect against cycles, each step must go to an older job.
	for range len(jobByID) {
		if job == nil || job.Type == ai.WorkflowPatching {
			return job
		}
		job = jobByID[reportJobs[job.ParentReportingID.StringVal]]
	}
	return nil
}

// makePatchState calculates Bug.AIPatch for a single patch from its jobs
// (sorted from the newest to the oldest one, which is the patching job).
func makePatchState(jobs []*aidb.PatchJob, jobReports map[string][]*aidb.JobReporting) BugAIPatch {
	// The versions of the patch from the newest to the oldest one.
	var versions []*aidb.PatchJob
	for _, job := range jobs {
		if job.HasPatch {
			versions = append(versions, job)
		}
	}
	if len(versions) == 0 {
		patching := jobs[len(jobs)-1]
		if patching.Finished.Valid {
			return BugAIPatch{JobID: patching.ID, State: AIPatchFailed}
		}
		return BugAIPatch{JobID: patching.ID, State: AIPatchPending}
	}
	isApproved := func(job *aidb.PatchJob) bool { return job.Correct.Valid && job.Correct.Bool }
	isReported := func(job *aidb.PatchJob) bool {
		return !job.Correct.Valid && patchReportLink(jobReports[job.ID]) != ""
	}
	patch := BugAIPatch{State: AIPatchCandidate}
	version := versions[0]
	if pos := slices.IndexFunc(versions, isApproved); pos != -1 {
		patch.State, version = AIPatchApproved, versions[pos]
	} else if version.Correct.Valid {
		// Older versions may be rejected while the newest one is still under review.
		patch.State = AIPatchRejected
	} else if pos := slices.IndexFunc(versions, isReported); pos != -1 {
		// The newest version may not be reported yet, the latest one that people can see is more useful.
		version = versions[pos]
	}
	patch.JobID = version.ID
	patch.Link = patchReportLink(jobReports[version.ID])
	for _, job := range jobs {
		if job.LastComment.Valid && job.LastComment.Time.After(patch.LastComment) {
			patch.LastComment = job.LastComment.Time
		}
		for _, report := range jobReports[job.ID] {
			if isPatchReport(report) && (patch.Posted.IsZero() || report.ReportedAt.Time.Before(patch.Posted)) {
				patch.Posted = report.ReportedAt.Time
			}
		}
	}
	return patch
}

// patchReportLink returns the link to the latest sent report of the patch among the reports.
func patchReportLink(reports []*aidb.JobReporting) string {
	var link string
	var latest time.Time
	for _, report := range reports {
		if isPatchReport(report) && report.ExternalLink() != "" && report.ReportedAt.Time.After(latest) {
			link, latest = report.ExternalLink(), report.ReportedAt.Time
		}
	}
	return link
}

// isPatchReport says whether the report has sent the patch itself (rather than a reply to a comment).
func isPatchReport(report *aidb.JobReporting) bool {
	return report.InReplyTo == "" && report.ReportedAt.Valid
}
