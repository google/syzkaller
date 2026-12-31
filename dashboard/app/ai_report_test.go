// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"testing"
	"time"

	"cloud.google.com/go/spanner"
	"google.golang.org/appengine/v2"
	aemail "google.golang.org/appengine/v2/mail"

	"github.com/google/syzkaller/dashboard/app/aidb"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/appengine/v2/memcache"
)

func (ctx *Ctx) setupAIPatchJob(t *testing.T) (string, string) {
	t.Helper()
	build := testBuild(1)
	ctx.aiClient.UploadBuild(build)
	crash := testCrashWithRepro(build, 1)
	ctx.aiClient.ReportCrash(crash)
	extID := ctx.aiClient.pollEmailExtID()

	ctx.pollAIWorkflow(t, ai.WorkflowPatching)
	jobID := ctx.createAIJob(extID, string(ai.WorkflowPatching), "")
	return extID, jobID
}

func (ctx *Ctx) finishAIPatchJob(t *testing.T, jobID string, customResults map[string]any) {
	t.Helper()
	results := map[string]any{
		"PatchDescription": "Test Subject\n\nTest Body",
		"PatchDiff":        "diff",
		"KernelRepo":       "repo",
		"KernelCommit":     "commit",
	}
	maps.Copy(results, customResults)
	err := ctx.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      jobID,
		Results: results,
	})
	require.NoError(t, err)
}

func (ctx *Ctx) pollAIJob(t *testing.T, agentName string, workflows ...dashapi.AIWorkflow) *dashapi.AIJobPollResp {
	t.Helper()
	resp, err := ctx.agentClient.AIJobPoll(&dashapi.AIJobPollReq{
		AgentName:    agentName,
		CodeRevision: "test-rev",
		Workflows:    workflows,
	})
	require.NoError(t, err)
	return resp
}

func (ctx *Ctx) pollAIWorkflow(t *testing.T, workflowType ai.WorkflowType) *dashapi.AIJobPollResp {
	t.Helper()
	return ctx.pollAIJob(t, "test-agent", dashapi.AIWorkflow{Type: workflowType, Name: string(workflowType)})
}

func (ctx *Ctx) pollAndConfirmReport(t *testing.T, source dashapi.AIJobSource,
	publishedExtID string) *dashapi.PollExternalReportResp {
	t.Helper()
	pollResp, err := ctx.globalClient.AIPollReport(&dashapi.PollExternalReportReq{Source: source})
	require.NoError(t, err)
	require.NotNil(t, pollResp.Result)
	if publishedExtID != "" {
		err = ctx.globalClient.AIConfirmReport(&dashapi.ConfirmPublishedReq{
			ReportID:       pollResp.Result.ID,
			PublishedExtID: publishedExtID,
		})
		require.NoError(t, err)
	}
	return pollResp
}

func (ctx *Ctx) assertNoPendingReport(t *testing.T, source dashapi.AIJobSource) {
	t.Helper()
	pollResp, err := ctx.globalClient.AIPollReport(&dashapi.PollExternalReportReq{Source: source})
	require.NoError(t, err)
	require.Nil(t, pollResp.Result)
}

func TestAIExternalReporting(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com", MergePatchCc: true},
		},
	})

	extID, jobID := c.setupAIPatchJob(t)

	// Mark job as done with results.
	c.finishAIPatchJob(t, jobID, map[string]any{
		"Fixes": map[string]any{
			"Hash":  "123456789012",
			"Title": "original bug",
		},
		"Recipients": []map[string]any{
			{"Name": "Test User", "Email": "test-user", "To": true},
			{"Name": "Reviewer", "Email": "reviewer@test.com", "To": false},
		},
	})

	// Poll for pending reports and confirm published.
	pollResp := c.pollAndConfirmReport(t, "lore", "moderation-msg-id")
	require.True(t, pollResp.Result.CanUpstream)
	require.True(t, pollResp.Result.AddressComments)
	require.Equal(t, "123456789012", pollResp.Result.Patch.Fixes.Hash)
	require.Equal(t, "original bug", pollResp.Result.Patch.Fixes.Title)

	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "moderation-msg-id",
		MessageExtID: "<comment-1>",
		Author:       "someguy@test.com",
		Cc:           []string{"moderation@test.com", "other@example.com"},
		Comment:      &dashapi.CommentCommand{Body: "Looks good to me!"},
	})
	require.NoError(t, err)

	// Upstream the result.
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "moderation-msg-id",
		Upstream:  &dashapi.UpstreamCommand{},
		Author:    "test-user",
		Cc:        []string{"moderation@test.com", "yetanother@example.com"},
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)
	uiHistory, err := LoadUIJobReviewHistory(c.ctx, jobID)
	require.NoError(t, err)
	require.Equal(t, []*uiJobReviewHistory{
		{
			Date:    c.mockedTime,
			User:    "test-user",
			Correct: aiCorrectnessCorrect,
			Source:  "lore",
			Stage:   "public",
		},
	}, uiHistory)

	// Verify Job.Correct = true.
	job, err := aidb.LoadJob(c.ctx, jobID)
	require.NoError(t, err)
	require.True(t, job.Correct.Valid)
	require.True(t, job.Correct.Bool)

	t0 := c.mockedTime
	c.advanceTime(time.Second)

	// "Report" to the public lists.
	pollResp = c.pollAndConfirmReport(t, "lore", "msg-id-123")
	require.False(t, pollResp.Result.CanUpstream)
	require.False(t, pollResp.Result.AddressComments)
	require.Equal(t, &dashapi.NewReportResult{
		Subject:    "Test Subject",
		Body:       "Test Body",
		Version:    1,
		GitDiff:    "diff",
		BaseCommit: "commit",
		BaseTree:   "repo",
		Authors:    []string{"test-user"},
		To:         []string{"test-user"},
		Cc:         []string{`"Reviewer" <reviewer@test.com>`},
		Closes: []string{
			appURL(c.ctx) + "/bug?extid=" + extID,
		},
		Links: []string{
			appURL(c.ctx) + "/ai_job?id=" + jobID,
		},
		Fixes: ai.FixesTag{
			Hash:  "123456789012",
			Title: "original bug",
		},
		ReportedBy: []string{"syzbot+" + extID + "@" + appengine.AppID(c.ctx) + ".appspotmail.com"},
	}, pollResp.Result.Patch)
	require.Equal(t, []string{"public@test.com", "test-user"}, pollResp.Result.To)
	require.Equal(t, []string{
		`"Reviewer" <reviewer@test.com>`, "other@example.com", "yetanother@example.com",
	}, pollResp.Result.Cc)

	c.assertNoPendingReport(t, "lore")

	tReject := c.mockedTime

	// Reject the patch.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "moderation-msg-id",
		Reject:    &dashapi.RejectCommand{Reason: "Bad patch"},
		Author:    "test-user",
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)
	uiHistory, err = LoadUIJobReviewHistory(c.ctx, jobID)
	require.NoError(t, err)
	require.Equal(t, []*uiJobReviewHistory{
		{
			Date:    tReject,
			User:    "test-user",
			Correct: aiCorrectnessIncorrect,
			Source:  "lore",
			Stage:   "moderation",
		},
		{
			Date:    t0,
			User:    "test-user",
			Correct: aiCorrectnessCorrect,
			Source:  "lore",
			Stage:   "public",
		},
	}, uiHistory)

	// Verify Job.Correct = false.
	job, err = aidb.LoadJob(c.ctx, jobID)
	require.NoError(t, err)
	require.True(t, job.Correct.Valid)
	require.False(t, job.Correct.Bool)

	c.advanceTime(time.Second)

	// Try to reject the patch again - should fail.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "moderation-msg-id",
		Reject:    &dashapi.RejectCommand{Reason: "Bad patch again"},
		Author:    "test-user",
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Equal(t, "Cannot reject a patch that is already rejected.", resp.Error)

	c.advanceTime(time.Second)
	tUnreject := c.mockedTime

	// Unreject the patch.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "moderation-msg-id",
		Unreject:  &dashapi.UnrejectCommand{},
		Author:    "test-user",
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)

	c.advanceTime(time.Second)

	// Unreject the patch again - should fail.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "moderation-msg-id",
		Unreject:  &dashapi.UnrejectCommand{},
		Author:    "test-user",
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Equal(t, "Cannot unreject a patch that is not rejected.", resp.Error)

	uiHistory, err = LoadUIJobReviewHistory(c.ctx, jobID)
	require.NoError(t, err)
	require.Equal(t, []*uiJobReviewHistory{
		{
			Date:    tUnreject,
			User:    "test-user",
			Correct: "?",
			Source:  "lore",
			Stage:   "moderation",
		},
		{
			Date:    tReject,
			User:    "test-user",
			Correct: aiCorrectnessIncorrect,
			Source:  "lore",
			Stage:   "moderation",
		},
		{
			Date:    t0,
			User:    "test-user",
			Correct: aiCorrectnessCorrect,
			Source:  "lore",
			Stage:   "public",
		},
	}, uiHistory)

	// Verify Job.Correct = nil (Valid = false).
	job, err = aidb.LoadJob(c.ctx, jobID)
	require.NoError(t, err)
	require.False(t, job.Correct.Valid)
}

func TestAIReportNotFound(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	req := &dashapi.SendExternalCommandReq{
		RootExtID: "non-existent-id",
		Upstream:  &dashapi.UpstreamCommand{},
	}
	_, err := c.globalClient.AIReportCommand(req)
	require.Error(t, err)
	require.True(t, errors.Is(err, dashapi.ErrReportNotFound), "expected ErrReportNotFound, got %+v", err)
}

func TestAINoFailedJobReported(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com", MergePatchCc: true},
		},
	})

	_, jobID := c.setupAIPatchJob(t)

	// Mark job as failed.
	err := c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    jobID,
		Error: "Something went wrong",
	})
	require.NoError(t, err)

	c.assertNoPendingReport(t, "lore")
}

func TestAINoParallelReports(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	aiCfg := &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "review", ServingIntegration: "lore", MailingList: "review@test.com", NoParallelReports: false},
			{
				Name:               "lkml",
				ServingIntegration: "lore",
				MailingList:        "lkml@test.com",
				NoParallelReports:  true,
				MergePatchCc:       true,
			},
		},
	}
	c.SetAIConfig("ains", aiCfg)

	extID, jobID1 := c.setupAIPatchJob(t)
	// The second job can be queued only after the first one is started.
	require.Equal(t, jobID1, c.pollAIWorkflow(t, ai.WorkflowPatching).ID)
	jobID2 := c.createAIJob(extID, string(ai.WorkflowPatching), "")

	c.finishAIPatchJob(t, jobID1, map[string]any{
		"PatchDescription": "Job 1 Subject\n\nJob 1 Body",
		"PatchDiff":        "diff1",
		"KernelCommit":     "commit1",
	})
	c.finishAIPatchJob(t, jobID2, map[string]any{
		"PatchDescription": "Job 2 Subject\n\nJob 2 Body",
		"PatchDiff":        "diff2",
		"KernelCommit":     "commit2",
	})

	// Poll for pending reports.
	// Stage 0 ("review") allows parallel reports.
	pollResp := c.pollAndConfirmReport(t, "lore", "msg-id-1")
	id1 := pollResp.Result.ID

	// Poll again. Should return the second report.
	pollResp = c.pollAndConfirmReport(t, "lore", "msg-id-2")
	id2 := pollResp.Result.ID
	require.NotEqual(t, id1, id2)

	// Upstream job 1's result.
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-1",
		Upstream:  &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)

	// Second upstream should fail because that stage is exclusive.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-2",
		Upstream:  &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.NotEmpty(t, resp.Error)
	require.Contains(t, resp.Error, "another report for this bug has already been sent")

	// Invalidate the first job using reject command.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-1",
		Reject:    &dashapi.RejectCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)

	// Now we can push the second job to the second stage.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-2",
		Upstream:  &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)
}

func TestAIUpstreamTwice(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com", MergePatchCc: true},
		},
	})

	_, jobID := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID, nil)

	// Poll and confirm report for "moderation" stage.
	pollResp := c.pollAndConfirmReport(t, "lore", "msg-id-moderation")
	require.Equal(t, "moderation@test.com", pollResp.Result.To[0])

	// Upstream the result (moves to "public").
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-moderation",
		Upstream:  &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)

	// Poll and confirm report for "public" stage.
	pollResp = c.pollAndConfirmReport(t, "lore", "msg-id-public")
	require.Equal(t, "public@test.com", pollResp.Result.To[0])

	// Try to upstream again. Should fail at determineNextStage level.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-moderation",
		Upstream:  &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.NotEmpty(t, resp.Error)
	require.Contains(t, resp.Error, "a later stage public was already reported")
}

func TestAIUpstreamIdempotency(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com", MergePatchCc: true},
		},
	})

	_, jobID := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID, nil)

	// Poll and confirm report for "moderation" stage.
	c.pollAndConfirmReport(t, "lore", "msg-id-moderation")

	// Upstream the result.
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID:    "msg-id-moderation",
		MessageExtID: "command-msg-id",
		Source:       "lore",
		Upstream:     &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)

	// Upstream the result again with the same MessageExtID. Should be an idempotent success.
	resp, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID:    "msg-id-moderation",
		MessageExtID: "command-msg-id",
		Source:       "lore",
		Upstream:     &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)
}

func TestAINoStages(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{})

	_, jobID := c.setupAIPatchJob(t)

	err := c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: jobID,
		Results: map[string]any{
			"PatchDescription": "Test Subject\n\nTest Body",
			"PatchDiff":        "diff",
			"KernelRepo":       "repo",
			"KernelCommit":     "commit",
		},
	})
	require.NoError(t, err)

	job, err := aidb.LoadJob(c.ctx, jobID)
	require.NoError(t, err)
	require.False(t, job.Correct.Valid)

	values := url.Values{}
	values.Set("action", "set_correctness")
	values.Set("correct", aiCorrectnessCorrect)
	_, err = c.POSTForm(fmt.Sprintf("/ai_job?id=%v", jobID), values)
	require.NoError(t, err)

	job, err = aidb.LoadJob(c.ctx, jobID)
	require.NoError(t, err)
	require.True(t, job.Correct.Valid)
	require.True(t, job.Correct.Bool)

	journal, err := aidb.LoadJobJournal(c.ctx, jobID)
	require.NoError(t, err)
	require.Len(t, journal, 1)
	require.Equal(t, aidb.ActionApprove, journal[0].Action)

	c.assertNoPendingReport(t, "lore")
}

func TestAIUpstreamConcurrent(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	// 1. Setup bug and job.
	_, jobID1 := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID1, nil)

	c.pollAndConfirmReport(t, "lore", "msg-id-moderation")

	// 2. Simulate comment arrival.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "msg-id-moderation",
		MessageExtID: "<comment-1>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Body: "This is a comment"},
	})
	require.NoError(t, err)

	c.advanceTime(31 * time.Minute)

	// 3. Poll for iteration job.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID) // This is job2 (iteration job)

	// 4. While job2 is "running", someone upstreams the report!
	respCmd, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-moderation",
		Upstream:  &dashapi.UpstreamCommand{},
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Empty(t, respCmd.Error)

	// 5. Iteration job finishes.
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"PatchDescription": "New Subject\n\nNew Body",
			"PatchDiff":        "new diff",
		},
	})
	require.NoError(t, err)

	// 6. Verify results are not reported for the old thread!
	// The active reporting has advanced to "public" stage due to upstream command.
	// The iteration job result (for "moderation" stage) should be aborted.

	// Poll for reports. It should return the report for "public" stage (triggered by upstream)!
	// NOT the iteration result!
	pollResp2 := c.pollAndConfirmReport(t, "lore", "msg-id-public")
	require.Equal(t, "public@test.com", pollResp2.Result.To[0])

	c.assertNoPendingReport(t, "lore")
}

func TestAIPatchIterationSuccess(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	// 1. Setup bug and job.
	extID, jobID := c.setupAIPatchJob(t)

	c.pollAIWorkflow(t, ai.WorkflowPatching)

	c.finishAIPatchJob(t, jobID, map[string]any{
		"KernelRepo":   "exact-repo",
		"KernelBranch": "exact-branch",
		"KernelCommit": "exact-commit",
	})

	reportings, err := aidb.LoadJobReportings(c.ctx, jobID)
	require.NoError(t, err)
	require.Len(t, reportings, 1)
	reporting := reportings[0]

	// Set version to 1 for parent reporting.
	err = aidb.RunInTransaction(c.ctx, func(ctx context.Context, tx *spanner.ReadWriteTransaction) error {
		mut := spanner.Update("JobReporting", []string{"ID", "Version"},
			[]any{reporting.ID, spanner.NullInt64{Int64: 1, Valid: true}})
		return tx.BufferWrite([]*spanner.Mutation{mut})
	})
	require.NoError(t, err)

	err = c.globalClient.AIConfirmReport(&dashapi.ConfirmPublishedReq{
		ReportID:       reporting.ID,
		PublishedExtID: "<message-id-1>",
	})
	require.NoError(t, err)

	// 2. Simulate comment arrival.
	_, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-1>",
		MessageExtID: "<comment-id-1>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Body: "This is a comment"},
	})
	require.NoError(t, err)

	// 3. Poll before debounce should return nothing.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.Equal(t, "", resp.ID)

	// 4. Advance time to pass debounce (30 mins).
	c.advanceTime(31 * time.Minute)

	// Comments are not addressed automatically in decommissioned namespaces.
	transformContext := c.transformContext
	c.transformContext = func(ctx context.Context) context.Context {
		ctx = transformContext(ctx)
		return contextWithConfig(ctx, replaceNamespaceConfig(ctx, "ains", func(cfg *Config) *Config {
			ret := *cfg
			ret.Decommissioned = true
			return &ret
		}))
	}
	resp = c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.Empty(t, resp.ID)
	c.transformContext = transformContext

	// 5. Poll again should return the job.
	resp = c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)
	require.Equal(t, "patch-iteration", resp.Workflow)
	require.Equal(t, "exact-commit", resp.Args["BaseCommit"])
	require.Equal(t, "exact-branch", resp.Args["BaseBranch"])
	require.Equal(t, "exact-repo", resp.Args["BaseRepository"])

	// Verify Args contains PatchHistory!
	var gotPatchHistory []ai.PatchHistoryEntry
	data, err := json.Marshal(resp.Args["PatchHistory"])
	require.NoError(t, err)
	err = json.Unmarshal(data, &gotPatchHistory)
	require.NoError(t, err)

	require.Len(t, gotPatchHistory, 1)
	// Zero out timestamps for comparison.
	for i := range gotPatchHistory {
		for j := range gotPatchHistory[i].Comments {
			gotPatchHistory[i].Comments[j].Timestamp = time.Time{}
		}
	}

	wantPatchHistory := []ai.PatchHistoryEntry{
		{
			Version:     1,
			Diff:        "diff",
			Description: "Test Subject\n\nTest Body",
			Comments: []ai.ExternalComment{
				{
					ExtID:  "<comment-id-1>",
					Author: "reviewer@email.com",
					Body:   "This is a comment",
					New:    true,
				},
			},
		},
	}
	require.Equal(t, wantPatchHistory, gotPatchHistory)

	// 6. Complete the job with a changelog!
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"PatchDescription": "New Subject\n\nNew Body",
			"PatchDiff":        "new diff",
			"NewChangeLog":     "- Fixed ABCD.",
			"KernelRepo":       "repo_url",
			"KernelCommit":     "repo_commit",
			"ReviewedBy":       []string{"Test Reviewer <test@reviewer.com>"},
		},
	})
	require.NoError(t, err)

	// 6.5 Verify AIPollReport returns the new patch including the changelog.
	pollRepResp, err := c.globalClient.AIPollReport(&dashapi.PollExternalReportReq{Source: dashapi.AIJobSourceLore})
	require.NoError(t, err)
	require.NotNil(t, pollRepResp.Result)

	gotResult := pollRepResp.Result
	wantResult := &dashapi.ReportPollResult{
		ID:              gotResult.ID,
		CanUpstream:     true,
		AddressComments: true,
		To:              []string{"moderation@test.com"},
		Patch: &dashapi.NewReportResult{
			Subject:    "New Subject",
			Body:       "New Body",
			Version:    2,
			GitDiff:    "new diff",
			ReportedBy: []string{"syzbot+" + extID + "@" + appengine.AppID(c.ctx) + ".appspotmail.com"},
			Changelog: []dashapi.ChangelogEntry{
				{
					Version: 2,
					Text:    "- Fixed ABCD.",
				},
				{
					Version: 1,
					Link:    "https://lore.kernel.org/all/message-id-1/T/",
				},
			},
			BaseCommit: "repo_commit",
			BaseTree:   "repo_url",
			ReviewedBy: []string{"Test Reviewer <test@reviewer.com>"},
			Closes: []string{
				appURL(c.ctx) + "/bug?extid=" + extID,
			},
			Links: []string{
				appURL(c.ctx) + "/ai_job?id=" + resp.ID,
			},
		},
	}
	require.Equal(t, wantResult, gotResult)

	// 7. Verify comments marked processed.
	loadedComments, err := aidb.LoadJobComments(c.ctx, jobID)
	require.NoError(t, err)
	require.Len(t, loadedComments, 1)
	require.True(t, loadedComments[0].Processed)

	testExtendedPatchIteration(t, c, resp, gotResult)
}

func TestAIPatchIterationInferVMType(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
		},
	})

	build := testBuild(1)
	build.Arch = targets.ARM64
	build.VMArch = targets.ARM64
	build.BuildEnv = dashapi.BuildEnv{VMType: "gce"}
	c.aiClient.UploadBuild(build)
	crash := testCrashWithRepro(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	c.pollAIWorkflow(t, ai.WorkflowPatching)
	jobID := c.createAIJob(extID, string(ai.WorkflowPatching), "")
	c.pollAIWorkflow(t, ai.WorkflowPatching)

	// Simulate an older root patching job whose Args were persisted before VMType existed.
	err := aidb.RunInTransaction(c.ctx, func(ctx context.Context, tx *spanner.ReadWriteTransaction) error {
		stmt := spanner.Statement{
			SQL:    "SELECT Args FROM Jobs WHERE ID = @id",
			Params: map[string]any{"id": jobID},
		}
		iter := tx.Query(ctx, stmt)
		defer iter.Stop()
		row, err := iter.Next()
		if err != nil {
			return err
		}
		var argsJSON spanner.NullJSON
		if err := row.Columns(&argsJSON); err != nil {
			return err
		}
		argsMap := maps.Clone(argsJSON.Value.(map[string]any))
		delete(argsMap, "VMType")
		mut := spanner.Update("Jobs", []string{"ID", "Args"}, []any{
			jobID,
			spanner.NullJSON{Value: argsMap, Valid: true},
		})
		return tx.BufferWrite([]*spanner.Mutation{mut})
	})
	require.NoError(t, err)

	c.finishAIPatchJob(t, jobID, nil)

	reportings, err := aidb.LoadJobReportings(c.ctx, jobID)
	require.NoError(t, err)
	require.Len(t, reportings, 1)
	err = c.globalClient.AIConfirmReport(&dashapi.ConfirmPublishedReq{
		ReportID:       reportings[0].ID,
		PublishedExtID: "<message-id-vmtype>",
	})
	require.NoError(t, err)

	_, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-vmtype>",
		MessageExtID: "<comment-vmtype>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Body: "Please check this"},
	})
	require.NoError(t, err)

	c.advanceTime(31 * time.Minute)

	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)
	assert.Equal(t, "patch-iteration", resp.Workflow)
	assert.Equal(t, targets.ARM64, resp.Args["TargetArch"])
	assert.Equal(t, targets.ARM64, resp.Args["TargetVMArch"])
	assert.Equal(t, "gce", resp.Args["VMType"])

	// Also verify inference via KernelConfigManager when no BugID or VMType is stored.
	manualJobID, err := aidb.CreateJob(c.ctx, &aidb.Job{
		Type:      ai.WorkflowReproC,
		Workflow:  string(ai.WorkflowReproC),
		Namespace: "ains",
		Args: spanner.NullJSON{
			Valid: true,
			Value: map[string]any{
				"KernelConfigManager": build.Manager,
				"TargetOS":            targets.Linux,
				"TargetArch":          targets.ARM64,
				"TargetVMArch":        targets.ARM64,
			},
		},
	})
	require.NoError(t, err)
	require.NotEmpty(t, manualJobID)

	resp2 := c.pollAIWorkflow(t, ai.WorkflowReproC)
	assert.Equal(t, manualJobID, resp2.ID)
	assert.Equal(t, "gce", resp2.Args["VMType"])
}

func TestAIUpstreamAuthorDeduplication(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", MergePatchCc: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com", MergePatchCc: true},
		},
		AllowedCommandAuthors: []string{"upstreamer@example.com"},
	})

	_, jobID := c.setupAIPatchJob(t)
	c.pollAIWorkflow(t, ai.WorkflowPatching)

	c.finishAIPatchJob(t, jobID, map[string]any{
		"Fixes": map[string]any{
			"Hash":  "123456789012",
			"Title": "original bug",
		},
		"Recipients": []map[string]any{
			{"Name": "Upstreamer", "Email": "upstreamer@example.com", "To": true},
		},
	})

	pollResp := c.pollAndConfirmReport(t, "lore", "moderation-msg-id")
	require.Equal(t, []string{"moderation@test.com", "\"Upstreamer\" <upstreamer@example.com>"}, pollResp.Result.To)

	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "moderation-msg-id",
		MessageExtID: "<upstream-cmd>",
		Author:       "\"Upstreamer\" <upstreamer@example.com>",
		DKIM:         true,
		Upstream:     &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)

	pollResp, err = c.globalClient.AIPollReport(&dashapi.PollExternalReportReq{Source: "lore"})
	require.NoError(t, err)
	require.Equal(t, []string{"public@test.com", "\"Upstreamer\" <upstreamer@example.com>"}, pollResp.Result.To)
	require.Empty(t, pollResp.Result.Cc)
}

func testExtendedPatchIteration(t *testing.T, c *Ctx, resp *dashapi.AIJobPollResp,
	gotResult *dashapi.ReportPollResult) {
	// 8. Confirm the V2 patch report.
	err := c.globalClient.AIConfirmReport(&dashapi.ConfirmPublishedReq{
		ReportID:       gotResult.ID,
		PublishedExtID: "<message-id-2>",
	})
	require.NoError(t, err)

	// Verify R2 marked reported.
	reportings2, err := aidb.LoadJobReportings(c.ctx, resp.ID)
	require.NoError(t, err)
	require.Len(t, reportings2, 1)
	require.True(t, reportings2[0].ReportedAt.Valid)

	// 9. Simulate another comment arriving on the V2 thread.
	_, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-2>",
		MessageExtID: "<comment-id-2>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Body: "This is another comment"},
	})
	require.NoError(t, err)

	// 10. Advance time to pass debounce again.
	c.advanceTime(31 * time.Minute)

	// 11. Poll again should return the job with VERSION 3!
	resp = c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)
	require.Equal(t, "patch-iteration", resp.Workflow)

	// Verify Args contains PatchHistory for V2!
	var gotPatchHistory2 []ai.PatchHistoryEntry
	data, err := json.Marshal(resp.Args["PatchHistory"])
	require.NoError(t, err)
	err = json.Unmarshal(data, &gotPatchHistory2)
	require.NoError(t, err)

	require.Len(t, gotPatchHistory2, 2)
	// Zero out timestamps for comparison.
	for i := range gotPatchHistory2 {
		for j := range gotPatchHistory2[i].Comments {
			gotPatchHistory2[i].Comments[j].Timestamp = time.Time{}
		}
	}

	wantPatchHistory := []ai.PatchHistoryEntry{
		{
			Version:     1,
			Diff:        "diff",
			Description: "Test Subject\n\nTest Body",
			Comments: []ai.ExternalComment{
				{
					ExtID:  "<comment-id-1>",
					Author: "reviewer@email.com",
					Body:   "This is a comment",
					New:    false,
				},
			},
		},
		{
			Version:     2,
			Diff:        "new diff",
			Description: "New Subject\n\nNew Body",
			Comments: []ai.ExternalComment{
				{
					ExtID:  "<comment-id-2>",
					Author: "reviewer@email.com",
					Body:   "This is another comment",
					New:    true,
				},
			},
		},
	}
	require.Equal(t, wantPatchHistory, gotPatchHistory2)

	// 12. Complete the job and verify version in report.
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"PatchDescription": "Subject V3\n\nBody V3",
			"PatchDiff":        "diff V3",
			"NewChangeLog":     "- Reverted to standard formatting.",
		},
	})
	require.NoError(t, err)

	pollRepResp, err := c.globalClient.AIPollReport(&dashapi.PollExternalReportReq{Source: dashapi.AIJobSourceLore})
	require.NoError(t, err)
	require.NotNil(t, pollRepResp.Result)

	gotResult = pollRepResp.Result

	reportings, err := aidb.LoadJobReportings(c.ctx, resp.ID)
	require.NoError(t, err)
	require.Len(t, reportings, 1)

	require.Equal(t, 3, gotResult.Patch.Version)
	require.Equal(t, []dashapi.ChangelogEntry{
		{
			Version: 3,
			Text:    "- Reverted to standard formatting.",
		},
		{
			Version: 2,
			Link:    "https://lore.kernel.org/all/message-id-2/T/",
			Text:    "- Fixed ABCD.",
		},
		{
			Version: 1,
			Link:    "https://lore.kernel.org/all/message-id-1/T/",
		},
	}, gotResult.Patch.Changelog)

	// 13. Confirm the V3 patch report.
	err = c.globalClient.AIConfirmReport(&dashapi.ConfirmPublishedReq{
		ReportID:       gotResult.ID,
		PublishedExtID: "<message-id-3>",
	})
	require.NoError(t, err)

	// 14. Upstream the V3 result to public stage.
	respCmd, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "<message-id-3>",
		Upstream:  &dashapi.UpstreamCommand{},
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Empty(t, respCmd.Error)

	// 15. Poll for reports. It should return the report for "public" stage!
	// And it should have VERSION 1!
	pollResp4, err := c.globalClient.AIPollReport(&dashapi.PollExternalReportReq{Source: "lore"})
	require.NoError(t, err)
	require.NotNil(t, pollResp4.Result)
	require.Equal(t, "public@test.com", pollResp4.Result.To[0])
	require.Equal(t, 1, pollResp4.Result.Patch.Version)
	require.Empty(t, pollResp4.Result.Patch.Changelog)
}

// TestAIPatchIterationBackoff verifies that the system respects the backoff period
// after a failed iteration job. It ensures that new jobs are not created too quickly
// even if new comments arrive, to prevent spamming the LLM or agent on persistent failures.
func TestAIPatchIterationBackoff(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
		},
	})

	// 1. Setup bug and initial patching job.
	_, jobID := c.setupAIPatchJob(t)

	c.pollAIWorkflow(t, ai.WorkflowPatching)

	// Complete the initial patching job successfully.
	c.finishAIPatchJob(t, jobID, map[string]any{
		"PatchDescription": "Desc Subject\n\nDesc Body",
		"KernelCommit":     "exact-commit-hash",
		"KernelRepo":       "exact-repo",
		"KernelBranch":     "exact-branch",
	})

	c.pollAndConfirmReport(t, "lore", "<msg-1>")

	// 2. Simulate a comment arriving on the thread.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<msg-1>",
		MessageExtID: "<comment-1>",
		Author:       "rev@email.com",
		Comment:      &dashapi.CommentCommand{Body: "Comment"},
	})
	require.NoError(t, err)

	// Advance time to pass the debounce period (30 mins).
	c.advanceTime(31 * time.Minute)

	// 3. Poll for jobs. A new iteration job should be created.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)

	// Verify that the iteration job accurately copied the BaseCommit overrides from the parent!
	require.Equal(t, "exact-commit-hash", resp.Args["BaseCommit"])
	require.Equal(t, "exact-repo", resp.Args["BaseRepository"])
	require.Equal(t, "exact-branch", resp.Args["BaseBranch"])

	// 4. Simulate the iteration job failing (e.g., LLM error).
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    resp.ID,
		Error: "LLM failed",
	})
	require.NoError(t, err)

	// 5. Simulate another comment arriving after the failure.
	_, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<msg-1>",
		MessageExtID: "<comment-2>",
		Author:       "rev@email.com",
		Comment:      &dashapi.CommentCommand{Body: "Comment 2"},
	})
	require.NoError(t, err)

	// Advance time by some amount less than the backoff period (1 hour).
	c.advanceTime(6 * time.Minute)

	// 6. Poll again. Should NOT get a new job because we are in backoff.
	resp2 := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.Equal(t, "", resp2.ID)

	// 7. Advance time past the backoff period.
	c.advanceTime(1 * time.Hour)

	// 8. Poll again. Now we should get a new job.
	resp3 := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp3.ID)
}

// TestAIPatchIterationAutoTriggerDisabled verifies that the system does not
// autonomously iterate on comments if the stage configuration has AddressComments
// set to false.
func TestAIPatchIterationAutoTriggerDisabled(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			// Explicitly disable auto-triggering.
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: false},
		},
	})

	// 1. Setup bug and patching job.
	_, jobID := c.setupAIPatchJob(t)

	c.pollAIWorkflow(t, ai.WorkflowPatching)

	c.finishAIPatchJob(t, jobID, map[string]any{
		"PatchDescription": "Desc1 Subject\n\nDesc1 Body",
		"PatchDiff":        "diff1",
	})

	c.pollAndConfirmReport(t, "lore", "<msg-1>")

	// 2. Simulate comment arrival.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<msg-1>",
		MessageExtID: "<comment-1>",
		Author:       "rev@email.com",
		Comment:      &dashapi.CommentCommand{Body: "This is a comment"},
	})
	require.NoError(t, err)

	// 3. Advance time to pass the debounce period (30 mins).
	c.advanceTime(31 * time.Minute)

	// 4. Poll for iteration jobs. It should NOT return a job because AddressComments is false.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.Equal(t, "", resp.ID)
}

// TestAIPatchIterationStaleThread verifies that the system stops iterating on
// threads for obsolete patch versions when a newer patch version has been created.
// It ensures that comments on old threads are marked as processed to avoid continuous polling.
func TestAIPatchIterationStaleThread(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
		},
	})

	// 1. Setup bug and V1 patching job.
	extID, jobID1 := c.setupAIPatchJob(t)
	c.pollAIWorkflow(t, ai.WorkflowPatching)

	// Complete V1 job.
	c.finishAIPatchJob(t, jobID1, map[string]any{
		"PatchDescription": "Desc1 Subject\n\nDesc1 Body",
		"PatchDiff":        "diff1",
	})

	c.pollAndConfirmReport(t, "lore", "<msg-1>")

	// 2. Simulate a comment arriving on the V1 thread.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<msg-1>",
		MessageExtID: "<comment-1>",
		Author:       "rev@email.com",
		Comment:      &dashapi.CommentCommand{Body: "Comment on V1"},
	})
	require.NoError(t, err)

	// 3. Now create a V2 patching job using helper.
	jobID2 := c.createAIJob(extID, "patching", "")
	c.pollAIWorkflow(t, ai.WorkflowPatching)

	c.advanceTime(1 * time.Second) // Ensure later CreatedAt.

	// Complete V2 job.
	c.finishAIPatchJob(t, jobID2, map[string]any{
		"PatchDescription": "Desc2 Subject\n\nDesc2 Body",
		"PatchDiff":        "diff2",
	})

	// Advance time past debounce.
	c.advanceTime(31 * time.Minute)

	// 4. Poll for iteration jobs.
	// Should NOT get a job for V1 comments because a newer reporting (V2) exists.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.Equal(t, "", resp.ID)
}

func TestAIPatchIterationReplySuccess(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{
				Name:               "moderation",
				ServingIntegration: "lore",
				MailingList:        "moderation@test.com",
				AddressComments:    true,
				ReplyToComments:    true,
			},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	// 1. Setup bug and job.
	_, jobID := c.setupAIPatchJob(t)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	c.finishAIPatchJob(t, jobID, nil)
	c.pollAndConfirmReport(t, "lore", "<message-id-1>")

	// 2. Simulate comment arrival.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-1>",
		MessageExtID: "<comment-id-1>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Subject: "Re: [PATCH RFC] Test Subject", Body: "This is a comment"},
	})
	require.NoError(t, err)

	// 3. Advance time to pass debounce (30 mins).
	c.advanceTime(31 * time.Minute)

	// 4. Poll should return the job.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)
	require.Equal(t, true, resp.Args["ReplyToComments"])

	// Simulate a second comment arriving WHILE the job is running (or polled).
	// This represents the race condition.
	_, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-1>",
		MessageExtID: "<comment-id-2>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Subject: "Re: [PATCH RFC] Test Subject", Body: "This is a concurrent comment"},
	})
	require.NoError(t, err)

	// 5. Complete the job with REPLIES only.
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"Replies": []map[string]any{
				{"ReplyTo": "<comment-id-1>", "Text": "I will fix it."},
			},
		},
	})
	require.NoError(t, err)

	// 6. Verify AIPollReport returns the reply and confirm it.
	pollRepResp := c.pollAndConfirmReport(t, dashapi.AIJobSourceLore, "<reply-message-id-1>")
	gotResult := pollRepResp.Result
	wantResult := &dashapi.ReportPollResult{
		ID:              gotResult.ID,
		CanUpstream:     false,
		AddressComments: true,
		To:              []string{"moderation@test.com"},
		Replies: []*dashapi.ReplyResult{
			{Body: "I will fix it.", ReplyExtID: "<comment-id-1>", ReplyAuthor: "reviewer@email.com"},
		},
		ThreadSubject: "Re: [PATCH RFC] Test Subject",
	}
	require.Equal(t, wantResult, gotResult)

	// Verify that upstreaming this reply-only job is rejected.
	// By using its specific PublishedExtID as the RootExtID, we force
	// lookupJobByExtReq to load the reply-only job directly.
	upstreamReq := &dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<reply-message-id-1>",
		MessageExtID: "<reply-message-id-1>",
		Author:       "approver@email.com",
		Upstream:     &dashapi.UpstreamCommand{},
	}
	upstreamResp, err := c.globalClient.AIReportCommand(upstreamReq)
	require.NoError(t, err)
	require.Contains(t, upstreamResp.Error, "Cannot upstream a job that did not produce a patch")

	// 7. Advance time again to pass debounce for the second comment.
	c.advanceTime(31 * time.Minute)

	// 8. Poll should return a NEW job for the second comment.
	resp2 := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp2.ID)
	require.NotEqual(t, resp.ID, resp2.ID) // Must be a new job.
}

func TestAIPatchIterationReplyDisabled(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{
				Name:               "moderation",
				ServingIntegration: "lore",
				MailingList:        "moderation@test.com",
				AddressComments:    true,
				ReplyToComments:    false,
			},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	// 1. Setup bug and job.
	_, jobID := c.setupAIPatchJob(t)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	c.finishAIPatchJob(t, jobID, nil)
	c.pollAndConfirmReport(t, "lore", "<message-id-1>")

	// 2. Simulate comment arrival.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-1>",
		MessageExtID: "<comment-id-1>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Subject: "Re: [PATCH RFC] Test Subject", Body: "This is a comment"},
	})
	require.NoError(t, err)

	// 3. Advance time to pass debounce (30 mins).
	c.advanceTime(31 * time.Minute)

	// 4. Poll should return the job.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)
	require.Equal(t, false, resp.Args["ReplyToComments"])

	// 5. Complete the job with REPLIES only.
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"Replies": []map[string]any{
				{"ReplyTo": "<comment-id-1>", "Text": "I will fix it."},
			},
		},
	})
	require.NoError(t, err)

	// 6. Verify AIPollReport returns nil result because ReplyToComments is false.
	c.assertNoPendingReport(t, dashapi.AIJobSourceLore)
}

func TestAIManualPushToReporting(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// 1. Finish a job with no AI stages configured (no reporting generated).
	c.SetAIConfig("ains", &AIConfig{})

	_, jobID := c.setupAIPatchJob(t)
	err := c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: jobID,
		Results: map[string]any{
			"PatchDiff":        "diff",
			"PatchDescription": "Subject\n\nBody",
			"KernelCommit":     "abcd",
			"KernelRepo":       "git://repo",
		},
	})
	require.NoError(t, err)

	reportings, err := aidb.LoadJobReportings(c.ctx, jobID)
	require.NoError(t, err)
	require.Empty(t, reportings)

	// 2. Add an AI stage to the config and push the job.
	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{{Name: "public", ServingIntegration: "lore"}},
	})

	values := url.Values{}
	values.Set("action", "push_to_reporting")
	_, err = c.POSTForm(fmt.Sprintf("/ai_job?id=%v", jobID), values)
	require.NoError(t, err)

	pollResp := c.pollAndConfirmReport(t, "lore", "")
	// Make sure the poll returns our manually pushed job.
	require.Equal(t, "Subject", pollResp.Result.Patch.Subject)
}

func TestAIAssessmentNoReport(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
		SecurityAssessment: func(*Bug, ai.AssessmentSecurityOutputs) SecurityAssessmentLabels {
			return SecurityAssessmentLabels{}
		},
	})

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	crash.Title = "WARNING: any type of bug"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailBug()

	pollResp := c.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity)
	require.NotEmpty(t, pollResp.ID)

	err := c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: pollResp.ID,
		Results: map[string]any{
			"Explanation": "Test",
			"Exploitable": false,
		},
	})
	require.NoError(t, err)

	values := url.Values{}
	values.Set("action", "set_correctness")
	values.Set("correct", aiCorrectnessCorrect)
	_, err = c.POSTForm(fmt.Sprintf("/ai_job?id=%v", pollResp.ID), values)
	require.NoError(t, err)

	c.assertNoPendingReport(t, "lore")
}

func TestAIPatchIterationEmptyResult(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
		},
	})

	// 1. Setup bug and job.
	_, jobID := c.setupAIPatchJob(t)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	c.finishAIPatchJob(t, jobID, nil)
	c.pollAndConfirmReport(t, "lore", "<message-id-1>")

	// 2. Simulate comment arrival.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-1>",
		MessageExtID: "<comment-id-1>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Body: "This is a comment"},
	})
	require.NoError(t, err)

	// 3. Advance time to pass debounce (30 mins).
	c.advanceTime(31 * time.Minute)

	// 4. Poll should return the job.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)

	// 5. Complete the job with no output (empty diff, no replies).
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"PatchDiff": "",
			"Replies":   []any{},
		},
	})
	require.NoError(t, err)

	// 6. Verify AIPollReport returns nothing because the job had no output.
	c.assertNoPendingReport(t, dashapi.AIJobSourceLore)

	// 7. Advance time again to ensure the comment doesn't re-trigger a job (it should be marked as processed).
	c.advanceTime(31 * time.Minute)
	resp2 := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.Empty(t, resp2.ID)
}

func TestAIPatchFilter(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	// 1. Setup bug and job.
	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrashWithRepro(build, 1)
	crash.Title = "test crash title"
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	reply, err := c.AuthGET(AccessAdmin, "/ains")
	c.expectOK(err)
	require.Contains(t, string(reply), crash.Title)

	// Initially, the bug shouldn't be visible in the with_ai_patch filter.
	reply, err = c.AuthGET(AccessAdmin, "/ains?with_ai_patch=true")
	c.expectOK(err)
	require.NotContains(t, string(reply), crash.Title)

	c.pollAIWorkflow(t, ai.WorkflowPatching)

	jobID := c.createAIJob(extID, "patching", "")

	// Poll to mark the job as started.
	c.pollAIWorkflow(t, ai.WorkflowPatching)

	c.finishAIPatchJob(t, jobID, map[string]any{
		"KernelRepo":   "exact-repo",
		"KernelBranch": "exact-branch",
		"KernelCommit": "exact-commit",
	})

	job, err := aidb.LoadJob(c.ctx, jobID)
	require.NoError(t, err)
	bugIDs, err := aidb.LoadBugIDsWithPendingPatch(c.ctx, job.Namespace, []ai.WorkflowType{ai.WorkflowPatching})
	require.NoError(t, err)
	require.Len(t, bugIDs, 1)

	c.advanceTime(6 * time.Minute)

	memcache.Flush(c.ctx)

	// Now it should be visible!
	reply, err = c.AuthGET(AccessAdmin, "/ains?with_ai_patch=true")
	c.expectOK(err)
	require.Contains(t, string(reply), crash.Title)

	// Poll and confirm report for "moderation" stage.
	c.pollAndConfirmReport(t, "lore", "msg-id-moderation")

	// Issue an upstream command.
	respCmd, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID: "msg-id-moderation",
		Upstream:  &dashapi.UpstreamCommand{},
		Source:    "lore",
	})
	require.NoError(t, err)
	require.Empty(t, respCmd.Error)

	memcache.Flush(c.ctx)

	// Now it should no longer be visible!
	reply, err = c.AuthGET(AccessAdmin, "/ains?with_ai_patch=true")
	c.expectOK(err)
	require.NotContains(t, string(reply), crash.Title)
}

func TestAIManualIteration(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{
				Name:               "moderation",
				ServingIntegration: "lore",
				MailingList:        "moderation@test.com",
				AddressComments:    false, // Automatic reaction disabled.
			},
		},
	})

	// Create a bug and AI job.
	extID, jobID := c.setupAIPatchJob(t)

	c.finishAIPatchJob(t, jobID, nil)

	// Confirm report published.
	c.pollAndConfirmReport(t, "lore", "moderation-msg-id")

	// Simulate a comment.
	_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "moderation-msg-id",
		MessageExtID: "<comment-1>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Body: "This is a review comment."},
	})
	require.NoError(t, err)

	// Verify autoCreatePatchIterationJobs does NOT create a job because AddressComments = false.
	created, err := autoCreatePatchIterationJobs(c.ctx, APIClient{AIJobNamespaces: []string{"ains"}})
	require.NoError(t, err)
	assert.False(t, created, "should not create job when AddressComments=false")

	bug, _, err := findBugByReportingID(c.ctx, extID)
	require.NoError(t, err)

	reportings, err := aidb.LoadJobReportings(c.ctx, jobID)
	require.NoError(t, err)
	require.Len(t, reportings, 1)

	// Trigger the manual iteration job.
	values := url.Values{}
	values.Set("ai-job-iteration", reportings[0].ID)
	_, err = c.AuthPOSTForm(AccessAdmin, fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx)), values)
	require.NoError(t, err)

	// Poll the job and verify the comment text is passed in PatchHistory.
	resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, resp.ID)

	var gotPatchHistory []ai.PatchHistoryEntry
	data, err := json.Marshal(resp.Args["PatchHistory"])
	require.NoError(t, err)
	err = json.Unmarshal(data, &gotPatchHistory)
	require.NoError(t, err)

	require.Len(t, gotPatchHistory, 1)
	require.Len(t, gotPatchHistory[0].Comments, 1)
	assert.Contains(t, gotPatchHistory[0].Comments[0].Body, "This is a review comment.")
}

func TestAIActionEmailsAuth(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com"},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
		AllowedCommandAuthors: []string{
			"exact@email.com",
			"domain.com",
		},
	})

	_, jobID := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID, map[string]any{})
	c.pollAndConfirmReport(t, "lore", "msg_ext_id")

	testCases := []struct {
		name   string
		author string
		dkim   bool
		cmd    *dashapi.SendExternalCommandReq
		errMsg string
	}{
		{
			name:   "unauthorized_email",
			author: "fake@email.com",
			dkim:   true,
			cmd:    &dashapi.SendExternalCommandReq{Upstream: &dashapi.UpstreamCommand{}},
			errMsg: "You are not authorized to send this command. Please contact the system administrators.",
		},
		{
			name:   "unauthorized_domain",
			author: "exact@other.com",
			dkim:   true,
			cmd:    &dashapi.SendExternalCommandReq{Upstream: &dashapi.UpstreamCommand{}},
			errMsg: "You are not authorized to send this command. Please contact the system administrators.",
		},
		{
			name:   "authorized_but_no_dkim",
			author: "exact@email.com",
			dkim:   false,
			cmd:    &dashapi.SendExternalCommandReq{Upstream: &dashapi.UpstreamCommand{}},
			errMsg: "Command ignored: sender identity could not be verified (DKIM failed or missing).",
		},
		{
			name:   "authorized_domain_unreject",
			author: "user@domain.com",
			dkim:   true,
			cmd:    &dashapi.SendExternalCommandReq{Unreject: &dashapi.UnrejectCommand{}},
			errMsg: "Cannot unreject a patch that is not rejected.", // Auth passed!
		},
		{
			name:   "authorized_exact_reject",
			author: "exact@email.com",
			dkim:   true,
			cmd:    &dashapi.SendExternalCommandReq{Reject: &dashapi.RejectCommand{Reason: "bad"}},
			errMsg: "", // Auth passed and successfully rejected!
		},
		{
			name:   "authorized_exact_upstream_rejected",
			author: "exact@email.com",
			dkim:   true,
			cmd:    &dashapi.SendExternalCommandReq{Upstream: &dashapi.UpstreamCommand{}},
			errMsg: "Cannot upstream a rejected patch. Unreject it first.", // Auth passed!
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.cmd.Source = dashapi.AIJobSourceLore
			tc.cmd.RootExtID = "msg_ext_id"
			tc.cmd.MessageExtID = "msg_ext_" + tc.name
			tc.cmd.Author = tc.author
			tc.cmd.DKIM = tc.dkim

			// First attempt should return the error (if any) and journal it.
			resp, err := c.globalClient.AIReportCommand(tc.cmd)
			require.NoError(t, err)
			if tc.errMsg != "" {
				assert.Equal(t, tc.errMsg, resp.Error)
			} else {
				assert.Empty(t, resp.Error)
			}

			// Second attempt with the exact same Source and MessageExtID should be treated as
			// an idempotent no-op (because it was already journaled), returning no error.
			resp2, err2 := c.globalClient.AIReportCommand(tc.cmd)
			require.NoError(t, err2)
			assert.Empty(t, resp2.Error, "duplicate command should not return an error")
		})
	}
}

func TestUpstreamCommandWithCommaInName(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com", MergePatchCc: true},
		},
	})

	_, jobID := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID, nil)

	pollResp := c.pollAndConfirmReport(t, "lore", "moderation-msg-id")
	require.True(t, pollResp.Result.CanUpstream)

	// Upstream the result with an author whose name has a comma.
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		RootExtID:  "moderation-msg-id",
		Upstream:   &dashapi.UpstreamCommand{},
		AuthorName: "First, Second",
		Author:     "user@email.com",
		Source:     "lore",
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)

	// Poll the report at the public stage.
	pollResp = c.pollAndConfirmReport(t, "lore", "msg-id-123")
	require.Contains(t, pollResp.Result.Patch.Authors, `First, Second <user@email.com>`)
	require.Contains(t, pollResp.Result.To, `"First, Second" <user@email.com>`)
}

func TestAIPatchIterationPatchAndReplies(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{
				Name:               "moderation",
				ServingIntegration: "lore",
				MailingList:        "moderation@test.com",
				AddressComments:    true,
				ReplyToComments:    true,
			},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	_, jobID := c.setupAIPatchJob(t)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	c.finishAIPatchJob(t, jobID, nil)
	c.pollAndConfirmReport(t, "lore", "<message-id-1>")

	for _, comment := range []struct {
		id, author, subject, body string
	}{
		{"<comment-id-1>", "rev1@email.com", "Re: [PATCH RFC] Subj 1", "Why mutex?"},
		{"<comment-id-2>", "rev2@email.com", "Re: [PATCH RFC] Subj 2", "Please fix typo and explain X."},
	} {
		_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
			Source:       dashapi.AIJobSourceLore,
			RootExtID:    "<message-id-1>",
			MessageExtID: comment.id,
			Author:       comment.author,
			Comment:      &dashapi.CommentCommand{Subject: comment.subject, Body: comment.body},
		})
		require.NoError(t, err)
	}

	c.advanceTime(31 * time.Minute)
	iterJob := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, iterJob.ID)

	// Complete the iteration job with BOTH a V2 patch and replies to both comments.
	c.finishAIPatchJob(t, iterJob.ID, map[string]any{
		"PatchDescription": "V2 Subject\n\nV2 Body",
		"PatchDiff":        "diff v2",
		"NewChangeLog":     "- Fixed typo.",
		"Replies": []map[string]any{
			{"ReplyTo": "<comment-id-1>", "Text": "Mutex is needed because it sleeps."},
			{"ReplyTo": "<comment-id-2>", "Text": "X handles the edge case."},
		},
	})

	var patchReport *dashapi.ReportPollResult
	replyReports := make(map[string]*dashapi.ReportPollResult)
	for range 3 {
		pollResp, err := c.globalClient.AIPollReport(&dashapi.PollExternalReportReq{Source: dashapi.AIJobSourceLore})
		require.NoError(t, err)
		require.NotNil(t, pollResp.Result)
		res := pollResp.Result
		var extID string
		if res.Patch != nil {
			patchReport = res
			extID = "<message-id-v2>"
		} else {
			require.Len(t, res.Replies, 1)
			replyTo := res.Replies[0].ReplyExtID
			replyReports[replyTo] = res
			extID = "<reply-msg-" + replyTo + ">"
		}
		err = c.globalClient.AIConfirmReport(&dashapi.ConfirmPublishedReq{
			ReportID:       res.ID,
			PublishedExtID: extID,
		})
		require.NoError(t, err)
	}
	c.assertNoPendingReport(t, dashapi.AIJobSourceLore)

	require.NotNil(t, patchReport)
	require.True(t, patchReport.CanUpstream)
	require.Equal(t, 2, patchReport.Patch.Version)
	require.Equal(t, "diff v2", patchReport.Patch.GitDiff)
	require.Empty(t, patchReport.Replies)

	require.Len(t, replyReports, 2)
	require.Equal(t, &dashapi.ReportPollResult{
		ID:              replyReports["<comment-id-1>"].ID,
		CanUpstream:     false,
		AddressComments: true,
		To:              []string{"moderation@test.com"},
		Replies: []*dashapi.ReplyResult{
			{Body: "Mutex is needed because it sleeps.", ReplyExtID: "<comment-id-1>", ReplyAuthor: "rev1@email.com"},
		},
		ThreadSubject: "Re: [PATCH RFC] Subj 1",
	}, replyReports["<comment-id-1>"])
	require.Equal(t, &dashapi.ReportPollResult{
		ID:              replyReports["<comment-id-2>"].ID,
		CanUpstream:     false,
		AddressComments: true,
		To:              []string{"moderation@test.com"},
		Replies: []*dashapi.ReplyResult{
			{Body: "X handles the edge case.", ReplyExtID: "<comment-id-2>", ReplyAuthor: "rev2@email.com"},
		},
		ThreadSubject: "Re: [PATCH RFC] Subj 2",
	}, replyReports["<comment-id-2>"])

	// Upstreaming a comment reply reporting must be rejected even though the job produced a patch.
	upstreamReplyResp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<reply-msg-<comment-id-1>>",
		MessageExtID: "<upstream-reply-cmd>",
		Author:       "approver@email.com",
		Upstream:     &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Equal(t, "Cannot upstream a comment reply.", upstreamReplyResp.Error)

	// Verify upstreaming the V2 patch report succeeds.
	upstreamPatchResp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-v2>",
		MessageExtID: "<upstream-patch-cmd>",
		Author:       "approver@email.com",
		Upstream:     &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, upstreamPatchResp.Error)

	publicPoll := c.pollAndConfirmReport(t, dashapi.AIJobSourceLore, "<public-msg-id>")
	require.Equal(t, "public@test.com", publicPoll.Result.To[0])
	require.Equal(t, 1, publicPoll.Result.Patch.Version)
}

func TestAIPatchIterationCcChanges(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{
				Name:               "public",
				ServingIntegration: "lore",
				MailingList:        "public@test.com",
				MergePatchCc:       true,
				AddressComments:    true,
				ReplyToComments:    true,
			},
		},
	})

	extID, jobID := c.setupAIPatchJob(t)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	c.finishAIPatchJob(t, jobID, map[string]any{"Recipients": []ai.Recipient{
		{Email: "m1@kernel.org", To: true},
		{Email: "m2@kernel.org"},
		{Email: "list@vger.kernel.org"},
	}})
	c.pollAndConfirmReport(t, dashapi.AIJobSourceLore, "<message-id-1>")

	// Post a reviewer comment to the thread (cc are the extra addresses on its Cc line).
	comment := func(rootExtID, extID string, cc []string) {
		_, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
			Source:       dashapi.AIJobSourceLore,
			RootExtID:    rootExtID,
			MessageExtID: extID,
			Author:       "reviewer@email.com",
			Cc:           cc,
			Comment:      &dashapi.CommentCommand{Subject: "Re: [PATCH RFC] Test Subject", Body: "Please Cc/drop X"},
		})
		require.NoError(t, err)
	}
	// iterationJob is a polled patch iteration job with the arguments checked by the test.
	type iterationJob struct {
		ID   string
		Args struct {
			BaseRecipients []ai.Recipient
		}
	}
	// pollIteration waits for the comment debounce and returns the next patch iteration job.
	pollIteration := func() iterationJob {
		c.advanceTime(31 * time.Minute)
		resp := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
		require.NotEmpty(t, resp.ID)
		data, err := json.Marshal(resp)
		require.NoError(t, err)
		var job iterationJob
		require.NoError(t, json.Unmarshal(data, &job))
		return job
	}

	// The current recipients include the people who joined the discussion (preserving +tags).
	comment("<message-id-1>", "<comment-1>", []string{"joined+a@email.com", "joined+b@email.com"})
	iterJob := pollIteration()
	assert.Equal(t, []ai.Recipient{
		{Email: "m1@kernel.org", To: true},
		{Email: "m2@kernel.org"},
		{Email: "list@vger.kernel.org"},
		{Email: "joined+a@email.com"},
		{Email: "joined+b@email.com"},
	}, iterJob.Args.BaseRecipients)

	// A reply-only job changes the recipients. Own emails (even with +extid) and stage mailing lists
	// cannot be added, while +tags on regular recipients are preserved and distinguished.
	syzbotPlusAddr := "syzbot+" + extID + "@" + appengine.AppID(c.ctx) + ".appspotmail.com"
	c.finishAIPatchJob(t, iterJob.ID, map[string]any{
		"PatchDescription": "",
		"PatchDiff":        "",
		"AddedCc":          []string{"m2+linux@kernel.org", "new@email.com", "moderation@test.com", syzbotPlusAddr},
		"RemovedCc":        []string{"m2@kernel.org", "joined+a@email.com"},
	})
	c.assertNoPendingReport(t, dashapi.AIJobSourceLore)

	// The next iteration sees the changes and generates a new patch version.
	// get_maintainer.pl reports the removed m2 again, but it must stay removed while m2+linux stays added.
	comment("<message-id-1>", "<comment-2>", nil)
	iterJob = pollIteration()
	assert.Equal(t, []ai.Recipient{
		{Email: "m1@kernel.org", To: true},
		{Email: "list@vger.kernel.org"},
		{Email: "joined+b@email.com"},
		{Email: "m2+linux@kernel.org"},
		{Email: "new@email.com"},
	}, iterJob.Args.BaseRecipients)
	c.finishAIPatchJob(t, iterJob.ID, map[string]any{
		"PatchDescription": "V2 Subject\n\nV2 Body",
		"PatchDiff":        "diff v2",
		"Recipients": []ai.Recipient{
			{Email: "m1@kernel.org", To: true},
			{Email: "m2@kernel.org"},
			{Email: "list@vger.kernel.org"},
		},
		"RemovedCc": []string{"list@vger.kernel.org"},
	})
	v2 := c.pollAndConfirmReport(t, dashapi.AIJobSourceLore, "<message-id-v2>")
	require.NotNil(t, v2.Result.Patch)
	assert.Equal(t, []string{"<m1@kernel.org>"}, v2.Result.Patch.To)
	assert.Equal(t, []string{"<m2+linux@kernel.org>", "<new@email.com>"}, v2.Result.Patch.Cc)
	assert.Equal(t, []string{"moderation@test.com"}, v2.Result.To)
	assert.Equal(t, []string{"joined+b@email.com"}, v2.Result.Cc)

	// A previously removed recipient is added back alongside its +tag variant.
	comment("<message-id-v2>", "<comment-3>", nil)
	iterJob = pollIteration()
	c.finishAIPatchJob(t, iterJob.ID, map[string]any{
		"PatchDescription": "",
		"PatchDiff":        "",
		"AddedCc":          []string{"m2@kernel.org"},
	})

	// The changes are preserved on upstreaming, and addresses in both Patch.Cc and ExtraCcList are not duplicated.
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<message-id-v2>",
		MessageExtID: "<upstream-cmd>",
		Author:       "approver@email.com",
		Cc:           []string{"m2@kernel.org"},
		Upstream:     &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)
	public := c.pollAndConfirmReport(t, dashapi.AIJobSourceLore, "<public-msg-id>")
	require.NotNil(t, public.Result.Patch)
	assert.Equal(t, []string{"approver@email.com", "<m1@kernel.org>"}, public.Result.Patch.To)
	assert.Equal(t, []string{"<m2@kernel.org>", "<m2+linux@kernel.org>", "<new@email.com>"}, public.Result.Patch.Cc)
	assert.Equal(t, []string{"public@test.com", "approver@email.com", "<m1@kernel.org>"}, public.Result.To)
	assert.Equal(t, []string{"<m2@kernel.org>", "<m2+linux@kernel.org>", "<new@email.com>", "joined+b@email.com"},
		public.Result.Cc)

	// Comment replies on a MergePatchCc stage also include AddedCcList in Cc.
	comment("<public-msg-id>", "<comment-4>", nil)
	iterJob = pollIteration()
	c.finishAIPatchJob(t, iterJob.ID, map[string]any{
		"PatchDescription": "",
		"PatchDiff":        "",
		"AddedCc":          []string{"added@email.com"},
		"Replies":          []ai.CommentReply{{ReplyTo: "<comment-4>", Text: "Added added@email.com to Cc."}},
	})
	reply := c.pollAndConfirmReport(t, dashapi.AIJobSourceLore, "<reply-msg-id>")
	assert.Equal(t, []string{"public@test.com"}, reply.Result.To)
	assert.Equal(t, []string{
		"added@email.com", "m2+linux@kernel.org", "m2@kernel.org", "new@email.com", "joined+b@email.com",
	}, reply.Result.Cc)
}

func TestAIReportCommandOwnEmail(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	_, jobID := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID, nil)
	c.pollAndConfirmReport(t, dashapi.AIJobSourceLore, "<root-msg-id>")

	ctx := c.transformContext(c.ctx)
	for _, tc := range []struct {
		name string
		req  *dashapi.SendExternalCommandReq
	}{
		{
			name: "upstream",
			req: &dashapi.SendExternalCommandReq{
				Source:       dashapi.AIJobSourceLore,
				RootExtID:    "<root-msg-id>",
				MessageExtID: "<own-upstream>",
				Author:       "syzbot@testapp.appspotmail.com",
				OwnEmail:     true,
				Upstream:     &dashapi.UpstreamCommand{},
			},
		},
		{
			name: "reject",
			req: &dashapi.SendExternalCommandReq{
				Source:       dashapi.AIJobSourceLore,
				RootExtID:    "<root-msg-id>",
				MessageExtID: "<own-reject>",
				Author:       "syzbot@testapp.appspotmail.com",
				OwnEmail:     true,
				Reject:       &dashapi.RejectCommand{Reason: "reason"},
			},
		},
		{
			name: "unreject",
			req: &dashapi.SendExternalCommandReq{
				Source:       dashapi.AIJobSourceLore,
				RootExtID:    "<root-msg-id>",
				MessageExtID: "<own-unreject>",
				Author:       "syzbot@testapp.appspotmail.com",
				OwnEmail:     true,
				Unreject:     &dashapi.UnrejectCommand{},
			},
		},
		{
			name: "hold",
			req: &dashapi.SendExternalCommandReq{
				Source:       dashapi.AIJobSourceLore,
				RootExtID:    "<root-msg-id>",
				MessageExtID: "<own-hold>",
				Author:       "syzbot@testapp.appspotmail.com",
				OwnEmail:     true,
				Hold:         &dashapi.HoldCommand{},
				Comment:      &dashapi.CommentCommand{Body: "text"},
			},
		},
		{
			name: "unhold",
			req: &dashapi.SendExternalCommandReq{
				Source:       dashapi.AIJobSourceLore,
				RootExtID:    "<root-msg-id>",
				MessageExtID: "<own-unhold>",
				Author:       "syzbot@testapp.appspotmail.com",
				OwnEmail:     true,
				Unhold:       &dashapi.UnholdCommand{},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := apiAIReportCommand(ctx, tc.req)
			require.ErrorIs(t, err, ErrClientBadRequest)
		})
	}

	// Comments from own emails remain allowed and are marked as already processed.
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "<root-msg-id>",
		MessageExtID: "<own-comment>",
		Author:       "syzbot@testapp.appspotmail.com",
		OwnEmail:     true,
		Comment: &dashapi.CommentCommand{
			Subject: "Re: [PATCH]",
			Body:    "#syz upstream\n",
		},
	})
	require.NoError(t, err)
	assert.Empty(t, resp.Error)

	reportings, err := loadJobReportingsWithComments(c.ctx, jobID)
	require.NoError(t, err)
	require.Len(t, reportings, 1)
	require.Len(t, reportings[0].Comments, 1)
	assert.True(t, reportings[0].Comments[0].OwnEmail)
	assert.True(t, reportings[0].Comments[0].Processed)
}

func TestAIPatchNonPublicBug(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	report := c.setupNonPublicBug(t, &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
		AutoPatch: func(*Bug) bool { return true },
	})
	_, extID, err := email.RemoveAddrContext(report.Sender)
	require.NoError(t, err)
	bug, _, _ := c.loadBug(extID)
	ctx := c.transformContext(c.ctx)

	// The patches would disclose the bug, so they are generated neither automatically, nor manually.
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowPatching).ID)
	require.False(t, workflowsForBug(ctx, bug, true)[ai.WorkflowPatching])
	_, err = aiBugJobCreate(ctx, string(ai.WorkflowPatching), bug, nil)
	require.ErrorIs(t, err, ErrClientBadRequest)

	// Even if such a job appears, its patch is not published.
	jobID, err := bugJobCreate(ctx, string(ai.WorkflowPatching), ai.WorkflowPatching, bug, nil)
	require.NoError(t, err)
	c.finishAIPatchJob(t, jobID, nil)
	c.assertNoPendingReport(t, "lore")

	// Once the bug is public, the patch is reported.
	c.incomingEmail(report.Sender, "#syz upstream\n", EmailOptCC(report.To))
	publicReport := c.pollEmailBug()
	require.Equal(t, []string{"test@syzkaller.com"}, publicReport.To)
	_, publicExtID, err := email.RemoveAddrContext(publicReport.Sender)
	require.NoError(t, err)
	resp := c.pollAndConfirmReport(t, "lore", "<public>")
	assert.Equal(t, []string{"public@test.com"}, resp.Result.To)
	require.NotNil(t, resp.Result.Patch)
	assert.Contains(t, resp.Result.Patch.Closes, appURL(c.ctx)+"/bug?extid="+publicExtID)

	// And patching jobs can be created.
	bug, _, _ = c.loadBug(extID)
	require.True(t, workflowsForBug(ctx, bug, true)[ai.WorkflowPatching])
	_, err = aiBugJobCreate(ctx, string(ai.WorkflowPatching), bug, nil)
	require.NoError(t, err)
}

func TestAIPatchUnreportedPublicBug(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	const ns = "ains"
	aiCfg := &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	}
	checkAIConfig(ns, aiCfg)
	c.transformContext = func(ctx context.Context) context.Context {
		return contextWithConfig(ctx, replaceNamespaceConfig(ctx, ns, func(cfg *Config) *Config {
			ret := *cfg
			ret.AI = aiCfg
			return &ret
		}))
	}

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	_, err := c.aiClient.ReportCrash(testCrashWithRepro(build, 1))
	require.NoError(t, err)

	ctx := c.transformContext(c.ctx)
	bug, _ := c.loadSingleBug()
	require.NotEmpty(t, bug.Reporting)
	require.True(t, bug.Reporting[0].Reported.IsZero())
	extID := bug.Reporting[0].ID

	// The bug has not been reported yet, but its first reporting stage is public.
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	jobID, err := aiBugJobCreate(ctx, string(ai.WorkflowPatching), bug, nil)
	require.NoError(t, err)
	c.finishAIPatchJob(t, jobID, nil)

	resp := c.pollAndConfirmReport(t, "lore", "<public>")
	require.NotNil(t, resp.Result.Patch)
	assert.Contains(t, resp.Result.Patch.Closes, appURL(c.ctx)+"/bug?extid="+extID)
	wantReportedBy, err := email.AddAddrContext(ownEmail(ctx), extID)
	require.NoError(t, err)
	assert.Contains(t, resp.Result.Patch.ReportedBy, wantReportedBy)
}

func TestAIPatchNonPublicBugUnpublished(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// If the namespace does not publish AI patches, they can be generated for any bug.
	report := c.setupNonPublicBug(t, &AIConfig{})
	_, extID, err := email.RemoveAddrContext(report.Sender)
	require.NoError(t, err)
	bug, _, _ := c.loadBug(extID)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	_, err = aiBugJobCreate(c.transformContext(c.ctx), string(ai.WorkflowPatching), bug, nil)
	require.NoError(t, err)
}

func TestCheckAIConfigAutoPatch(t *testing.T) {
	require.Panics(t, func() {
		checkAIConfig("test", &AIConfig{AutoPatch: func(*Bug) bool { return true }})
	})
}

// setupNonPublicBug adds a non-public reporting stage in front of the public one, and reports
// a bug with a reproducer to it. It returns the report of the bug.
func (ctx *Ctx) setupNonPublicBug(t *testing.T, aiCfg *AIConfig) *aemail.Message {
	t.Helper()
	const ns = "ains"
	checkAIConfig(ns, aiCfg)
	ctx.transformContext = func(c context.Context) context.Context {
		return contextWithConfig(c, replaceNamespaceConfig(c, ns, func(cfg *Config) *Config {
			ret := *cfg
			ret.AI = aiCfg
			ret.Reporting = append([]Reporting{{
				AccessLevel: AccessUser,
				Name:        "ai-private-reporting",
				DailyLimit:  1000,
				Config:      &EmailConfig{Email: "private@syzkaller.com"},
			}}, cfg.Reporting...)
			checkNamespaceReporting(ns, &ret)
			return &ret
		}))
	}

	build := testBuild(1)
	require.NoError(t, ctx.aiClient.UploadBuild(build))
	_, err := ctx.aiClient.ReportCrash(testCrashWithRepro(build, 1))
	require.NoError(t, err)

	report := ctx.pollEmailBug()
	require.Equal(t, []string{"private@syzkaller.com"}, report.To)
	return report
}
