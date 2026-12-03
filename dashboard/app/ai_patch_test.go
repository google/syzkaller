// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"testing"
	"time"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/email/lore"
	"github.com/stretchr/testify/require"
)

func TestAIPatchSync(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
		},
	})

	// No patch while the job is running.
	extID, jobID := c.setupAIPatchJob(t)
	want := BugAIPatch{JobID: jobID, State: AIPatchPending}
	require.Equal(t, want, c.syncAIPatch(extID))

	// The patch is generated, but not reported yet.
	c.finishAIPatchJob(t, jobID, nil)
	want.State = AIPatchCandidate
	require.Equal(t, want, c.syncAIPatch(extID))

	c.advanceTime(time.Hour)
	c.pollAndConfirmReport(t, "lore", "<v1>")
	posted := c.mockedTime
	want.Posted = posted
	want.Link = lore.LinkToThread("<v1>")
	require.Equal(t, want, c.syncAIPatch(extID))

	// Our own emails don't mean that somebody is reviewing the patch.
	c.advanceTime(time.Hour)
	c.commentOnAIPatch("<v1>", "<own-comment>", true)
	require.Equal(t, want, c.syncAIPatch(extID))
	c.commentOnAIPatch("<v1>", "<comment>", false)
	want.LastComment = c.mockedTime
	require.Equal(t, want, c.syncAIPatch(extID))

	// A new version continues the review of the same patch.
	c.advanceTime(time.Hour)
	v2 := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, v2.ID)
	c.finishAIPatchJob(t, v2.ID, nil)
	// While the new version is not reported, the previous one is more useful.
	require.Equal(t, want, c.syncAIPatch(extID))
	c.pollAndConfirmReport(t, "lore", "<v2>")
	want.JobID = v2.ID
	want.Link = lore.LinkToThread("<v2>")
	require.Equal(t, want, c.syncAIPatch(extID))

	// Rejection of an older version does not decide the fate of the patch.
	c.rejectAIPatch("<v1>")
	require.Equal(t, want, c.syncAIPatch(extID))

	c.rejectAIPatch("<v2>")
	want.State = AIPatchRejected
	require.Equal(t, want, c.syncAIPatch(extID))

	// A new patching job starts a new patch, it matters more than the rejected one.
	c.advanceTime(time.Hour)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	jobID = c.createAIJob(extID, string(ai.WorkflowPatching), "")
	require.Equal(t, BugAIPatch{JobID: jobID, State: AIPatchPending}, c.syncAIPatch(extID))

	// Until it fails.
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: jobID, Error: "failed"}))
	require.Equal(t, want, c.syncAIPatch(extID))
}

func TestAIPatchSyncApproved(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com"},
			{Name: "public", ServingIntegration: "lore", MailingList: "public@test.com"},
		},
	})

	extID, jobID := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID, nil)
	c.pollAndConfirmReport(t, "lore", "<moderation>")
	want := BugAIPatch{
		JobID:  jobID,
		State:  AIPatchCandidate,
		Posted: c.mockedTime,
		Link:   lore.LinkToThread("<moderation>"),
	}
	require.Equal(t, want, c.syncAIPatch(extID))

	// The approved patch is sent to the public mailing lists.
	c.advanceTime(time.Hour)
	resp, err := c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:    dashapi.AIJobSourceLore,
		RootExtID: "<moderation>",
		Author:    "someone@test.com",
		Upstream:  &dashapi.UpstreamCommand{},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)
	want.State = AIPatchApproved
	require.Equal(t, want, c.syncAIPatch(extID))
	c.pollAndConfirmReport(t, "lore", "<public>")
	want.Link = lore.LinkToThread("<public>")
	require.Equal(t, want, c.syncAIPatch(extID))

	// Newer patches don't change the fact that we have already sent one.
	c.advanceTime(time.Hour)
	c.pollAIWorkflow(t, ai.WorkflowPatching)
	newJobID := c.createAIJob(extID, string(ai.WorkflowPatching), "")
	require.Equal(t, want, c.syncAIPatch(extID))
	c.finishAIPatchJob(t, newJobID, nil)
	require.Equal(t, want, c.syncAIPatch(extID))
}

func TestAIPatchSyncOldPatch(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com"},
		},
	})

	extID, jobID := c.setupAIPatchJob(t)
	c.finishAIPatchJob(t, jobID, nil)
	c.pollAndConfirmReport(t, "lore", "<patch>")
	want := c.syncAIPatch(extID)

	// Nothing has happened to the patch for a long time, so nothing has changed.
	c.advanceTime(2 * aiPatchSyncWindow)
	require.Equal(t, want, c.syncAIPatch(extID))

	// The review of an old patch may still go on.
	c.commentOnAIPatch("<patch>", "<comment>", false)
	want.LastComment = c.mockedTime
	require.Equal(t, want, c.syncAIPatch(extID))
}

func TestAIPatchSyncFailedJob(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com"},
		},
	})

	extID, jobID := c.setupAIPatchJob(t)
	// The patch of a failed job does not count.
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      jobID,
		Error:   "failed",
		Results: map[string]any{"PatchDiff": "diff"},
	}))
	require.Equal(t, BugAIPatch{JobID: jobID, State: AIPatchFailed}, c.syncAIPatch(extID))
}
