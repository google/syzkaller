// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func activateTestPatchesManager(c *Ctx, client *apiClient, build *dashapi.Build) {
	c.t.Helper()
	client.UploadBuild(build)
	c.expectOK(client.UploadManagerStats(&dashapi.ManagerStatsReq{Name: build.Manager}))
	resp := c.globalClient.pollSpecificJobs(build.Manager, dashapi.ManagerJobs{TestPatches: true})
	require.Empty(c.t, resp.ID)
}

func TestStandaloneCRepro(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// Unauthenticated user is redirected; AccessUser cannot access AccessAdmin or embargoed access-user.
	checkLoginRedirect(c, AccessPublic, "/access-public-email/c_repro")
	_, err := c.AuthGET(AccessUser, "/access-admin/c_repro")
	expectFailureStatus(t, err, http.StatusForbidden)
	_, err = c.AuthGET(AccessUser, "/access-user/c_repro")
	expectFailureStatus(t, err, http.StatusForbidden)
	_, err = c.AuthGET(AccessAdmin, "/access-user/c_repro")
	require.NoError(t, err)

	// Nav link is hidden for public users and shown for signed-in users.
	pubBody, err := c.AuthGET(AccessPublic, "/access-public-email")
	require.NoError(t, err)
	assert.NotContains(t, string(pubBody), "/access-public-email/c_repro")
	userBody, err := c.AuthGET(AccessUser, "/access-public-email")
	require.NoError(t, err)
	assert.Contains(t, string(userBody), "/access-public-email/c_repro")

	build := testBuild(1)
	build.Manager = "kvm-mgr"
	build.KernelRepo = "git://syzkaller.org/access-public-email.git"
	build.KernelBranch = "access-public-email"
	activateTestPatchesManager(c, c.publicClient, build)

	// Invalid requests return 400.
	for _, form := range []url.Values{
		{"repro_c": {"int main() {}"}},
		{"manager": {build.Manager}, "repro_c": {"  \n"}},
		{"manager": {build.Manager}, "repro_c": {strings.Repeat("a", maxStandaloneCReproSize+1)}},
		{"manager": {"unknown-mgr"}, "repro_c": {"int main() {}"}},
		{"action": {"unknown"}},
	} {
		_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", form)
		expectFailureStatus(t, err, http.StatusBadRequest)
	}

	// Submit C reproducer via POST (PRG redirect to ?queued=1).
	const (
		reproWithCRLF = "int main(void)\r\n{\r\n\treturn 0;\r\n}\r\n"
		reproExpected = "int main(void)\n{\n\treturn 0;\n}\n"
		crashTitle    = "KASAN: slab-out-of-bounds Write in update_intel_pt_cfg"
	)
	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"manager": {build.Manager},
		"repro_c": {reproWithCRLF},
	})
	httpErr, ok := errors.AsType[*HTTPError](err)
	require.True(t, ok)
	assert.Equal(t, http.StatusFound, httpErr.Code)
	assert.Equal(t, "/access-public-email/c_repro?queued=1", httpErr.Headers.Get("Location"))

	// /c_repro and /admin both render cleanly with a pending standalone job.
	page, err := c.AuthGET(AccessUser, "/access-public-email/c_repro?queued=1")
	require.NoError(t, err)
	assert.Contains(t, string(page), "C reproducer test job queued.")
	assert.Contains(t, string(page), `value="kvm-mgr"`)
	_, err = c.AuthGET(AccessAdmin, "/admin")
	require.NoError(t, err)

	// syz-ci polls and receives a JobTestPatch request with the normalized C reproducer.
	pollResp := c.globalClient.pollSpecificJobs(build.Manager, dashapi.ManagerJobs{TestPatches: true})
	require.True(t, strings.HasPrefix(pollResp.ID, "|"), "unexpected job ID %q", pollResp.ID)
	assert.Equal(t, dashapi.JobTestPatch, pollResp.Type)
	assert.Equal(t, build.Manager, pollResp.Manager)
	assert.Equal(t, build.KernelRepo, pollResp.KernelRepo)
	assert.Equal(t, build.KernelBranch, pollResp.KernelBranch)
	assert.Equal(t, build.SyzkallerCommit, pollResp.SyzkallerCommit)
	assert.Equal(t, build.KernelConfig, pollResp.KernelConfig)
	assert.Equal(t, reproExpected, string(pollResp.ReproC))
	assert.Empty(t, pollResp.Patch)

	// syz-ci reports a reproduced crash -> syzbot files a new bug with the C reproducer.
	jobBuild := testBuild(2)
	jobBuild.ID = pollResp.ID
	jobBuild.Manager = build.Manager
	jobBuild.KernelRepo = build.KernelRepo
	jobBuild.KernelBranch = build.KernelBranch
	require.NoError(t, c.globalClient.JobDone(&dashapi.JobDoneReq{
		ID:          pollResp.ID,
		Build:       *jobBuild,
		Log:         []byte("job trace"),
		CrashTitle:  crashTitle,
		CrashLog:    []byte("console log"),
		CrashReport: []byte("BUG: KASAN: slab-out-of-bounds in update_intel_pt_cfg"),
		CrashRecipients: dashapi.Recipients{
			{Address: mail.Address{Address: "kvm-maintainer@kernel.org"}, Type: dashapi.To},
		},
		CrashGuiltyFiles: []string{"arch/x86/kvm/vmx/vmx.c"},
	}))

	bug, err := findExistingBugForCrash(c.ctx, "access-public-email", []string{crashTitle})
	require.NoError(t, err)
	require.NotNil(t, bug)
	assert.True(t, bug.HasCRepro)
	assert.True(t, bug.HeadHasCRepro)

	msg := c.pollEmailBug()
	require.NotNil(t, msg)
	assert.Contains(t, msg.Subject, crashTitle)
	c.expectNoEmail()

	// Filed bug is linked from /c_repro and isolated by namespace; job text blobs remain gated behind AccessUser.
	userEmail := makeUser(AuthorizedUser).Email
	jobs, err := loadStandaloneCReproJobs(c.ctx, "access-public-email", userEmail, false, "")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Empty(t, jobs[0].CancelJobKey)
	otherJobs, err := loadStandaloneCReproJobs(c.ctx, "access-public", userEmail, false, "")
	require.NoError(t, err)
	assert.Empty(t, otherJobs)
	assert.Equal(t, bugLink(bug.keyHash(c.ctx)), jobs[0].BugLink)
	for _, link := range []string{jobs[0].ReproCLink, jobs[0].LogLink, jobs[0].CrashLogLink, jobs[0].CrashReportLink} {
		rec, err := c.httpRequest(http.MethodGet, link, "", "", AccessUser)
		require.NoError(t, err)
		assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
		checkLoginRedirect(c, AccessPublic, link)
	}
}

func TestStandaloneCReproManagers(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// Before any eligible manager exists, the page hides the form.
	page, err := c.AuthGET(AccessUser, "/access-public-email/c_repro")
	require.NoError(t, err)
	assert.Contains(t, string(page), "No active managers are currently accepting test jobs")

	makeBuild := func(id int, name string) *dashapi.Build {
		b := testBuild(id)
		b.Manager = name
		b.KernelRepo = "git://syzkaller.org/access-public-email.git"
		b.KernelBranch = "access-public-email"
		return b
	}

	activeBuild := makeBuild(1, "active-mgr")
	activateTestPatchesManager(c, c.publicClient, activeBuild)

	// Manager that is alive but only polls bisections (no TestPatches).
	noTestBuild := makeBuild(2, "no-test-mgr")
	c.publicClient.UploadBuild(noTestBuild)
	c.expectOK(c.publicClient.UploadManagerStats(&dashapi.ManagerStatsReq{Name: noTestBuild.Manager}))
	c.globalClient.pollSpecificJobs(noTestBuild.Manager, dashapi.ManagerJobs{BisectCause: true})

	// Manager that was alive and accepted test jobs, then stopped.
	stoppedBuild := makeBuild(3, "stopped-mgr")
	activateTestPatchesManager(c, c.publicClient, stoppedBuild)

	c.advanceTime(cReproManagerAlivePeriod + time.Hour)
	c.expectOK(c.publicClient.UploadManagerStats(&dashapi.ManagerStatsReq{Name: activeBuild.Manager}))
	c.expectOK(c.publicClient.UploadManagerStats(&dashapi.ManagerStatsReq{Name: noTestBuild.Manager}))

	page, err = c.AuthGET(AccessUser, "/access-public-email/c_repro")
	require.NoError(t, err)
	assert.Contains(t, string(page), `value="active-mgr"`)
	assert.NotContains(t, string(page), `value="no-test-mgr"`)
	assert.NotContains(t, string(page), `value="stopped-mgr"`)

	for _, mgr := range []string{noTestBuild.Manager, stoppedBuild.Manager} {
		_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
			"manager": {mgr},
			"repro_c": {"int main(void) { return 0; }"},
		})
		expectFailureStatus(t, err, http.StatusBadRequest)
	}

	// If active-mgr stops polling TestPatches for >24h, it becomes ineligible until it polls again.
	c.advanceTime(cReproManagerTestPatchesPeriod + time.Hour)
	c.expectOK(c.publicClient.UploadManagerStats(&dashapi.ManagerStatsReq{Name: activeBuild.Manager}))
	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"manager": {activeBuild.Manager},
		"repro_c": {"int main(void) { return 0; }"},
	})
	expectFailureStatus(t, err, http.StatusBadRequest)

	c.globalClient.pollSpecificJobs(activeBuild.Manager, dashapi.ManagerJobs{TestPatches: true})
	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"manager": {activeBuild.Manager},
		"repro_c": {"int main(void) { return 0; }"},
	})
	expectFailureStatus(t, err, http.StatusFound)
}

func TestStandaloneCReproCancel(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.Manager = "kvm-mgr"
	build.KernelRepo = "git://syzkaller.org/access-public-email.git"
	build.KernelBranch = "access-public-email"
	activateTestPatchesManager(c, c.publicClient, build)

	// 1. Submitter cancels a pending job -> never polled, error text records who cancelled it.
	_, err := c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"manager": {build.Manager},
		"repro_c": {"int main(void) { return 0; }"},
	})
	expectFailureStatus(t, err, http.StatusFound)

	userEmail := makeUser(AuthorizedUser).Email
	adminEmail := makeUser(AuthorizedAdmin).Email
	jobs, err := loadStandaloneCReproJobs(c.ctx, "access-public-email", userEmail, false, "tok")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	require.NotEmpty(t, jobs[0].CancelJobKey)
	cancelKey := jobs[0].CancelJobKey

	// Cross-namespace cancel fails with 400.
	_, err = c.AuthPOSTForm(AccessUser, "/access-public/c_repro", url.Values{
		"action": {"cancel"},
		"key":    {cancelKey},
	})
	expectFailureStatus(t, err, http.StatusBadRequest)

	page, err := c.AuthGET(AccessUser, "/access-public-email/c_repro")
	require.NoError(t, err)
	assert.Contains(t, string(page), `name="action" value="cancel"`)

	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"action": {"cancel"},
		"key":    {cancelKey},
	})
	httpErr, ok := errors.AsType[*HTTPError](err)
	require.True(t, ok)
	assert.Equal(t, http.StatusFound, httpErr.Code)
	assert.Equal(t, "/access-public-email/c_repro?cancelled=1", httpErr.Headers.Get("Location"))

	page, err = c.AuthGET(AccessUser, "/access-public-email/c_repro?cancelled=1")
	require.NoError(t, err)
	assert.Contains(t, string(page), "C reproducer test job cancelled.")
	assert.NotContains(t, string(page), `name="action" value="cancel"`)

	pollResp := c.globalClient.pollSpecificJobs(build.Manager, dashapi.ManagerJobs{TestPatches: true})
	assert.Empty(t, pollResp.ID)

	jobs, err = loadStandaloneCReproJobs(c.ctx, "access-public-email", userEmail, false, "tok")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Empty(t, jobs[0].CancelJobKey)
	assert.Zero(t, jobs[0].Duration)
	rec, err := c.httpRequest(http.MethodGet, jobs[0].ErrorLink, "", "", AccessUser)
	require.NoError(t, err)
	assert.Contains(t, rec.Body.String(), "cancelled by "+userEmail)

	// Re-cancelling a finished job or cancelling with bad keys fails cleanly.
	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"action": {"cancel"},
		"key":    {cancelKey},
	})
	expectFailureStatus(t, err, http.StatusBadRequest)
	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"action": {"cancel"},
		"key":    {"not-a-valid-key"},
	})
	expectFailureStatus(t, err, http.StatusBadRequest)

	// 2. Non-admin cannot cancel another user's job, while admin can cancel a running job.
	c.advanceTime(time.Second)
	_, err = c.AuthPOSTForm(AccessAdmin, "/access-public-email/c_repro", url.Values{
		"manager": {build.Manager},
		"repro_c": {"int main(void) { return 1; }"},
	})
	expectFailureStatus(t, err, http.StatusFound)

	jobsForUser, err := loadStandaloneCReproJobs(c.ctx, "access-public-email", userEmail, false, "tok")
	require.NoError(t, err)
	assert.Empty(t, jobsForUser[0].CancelJobKey)

	jobsForAdmin, err := loadStandaloneCReproJobs(c.ctx, "access-public-email", adminEmail, true, "tok")
	require.NoError(t, err)
	require.NotEmpty(t, jobsForAdmin[0].CancelJobKey)
	adminJobKey := jobsForAdmin[0].CancelJobKey

	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"action": {"cancel"},
		"key":    {adminJobKey},
	})
	expectFailureStatus(t, err, http.StatusForbidden)

	// Poll the job (now running), cancel it as admin, and verify late JobDone does not file a bug.
	runningResp := c.globalClient.pollSpecificJobs(build.Manager, dashapi.ManagerJobs{TestPatches: true})
	require.NotEmpty(t, runningResp.ID)
	_, err = c.AuthPOSTForm(AccessAdmin, "/access-public-email/c_repro", url.Values{
		"action": {"cancel"},
		"key":    {adminJobKey},
	})
	expectFailureStatus(t, err, http.StatusFound)

	jobBuild := testBuild(2)
	jobBuild.ID = runningResp.ID
	jobBuild.Manager = build.Manager
	jobBuild.KernelRepo = build.KernelRepo
	jobBuild.KernelBranch = build.KernelBranch
	nonFailingClient := c.makeClient(reportingClient, reportingKey, false)
	err = nonFailingClient.JobDone(&dashapi.JobDoneReq{
		ID:          runningResp.ID,
		Build:       *jobBuild,
		CrashTitle:  "KASAN: cancelled job should not file bug",
		CrashReport: []byte("report"),
	})
	require.ErrorContains(t, err, "already finished")
	bug, err := findExistingBugForCrash(c.ctx, "access-public-email",
		[]string{"KASAN: cancelled job should not file bug"})
	require.NoError(t, err)
	assert.Nil(t, bug)
	c.expectNoEmail()
}

func TestStandaloneCReproThrottling(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.Manager = "kvm-mgr"
	build.KernelRepo = "git://syzkaller.org/access-public-email.git"
	build.KernelBranch = "access-public-email"
	activateTestPatchesManager(c, c.publicClient, build)

	submit := func(access AccessLevel, i int) error {
		_, err := c.AuthPOSTForm(access, "/access-public-email/c_repro", url.Values{
			"manager": {build.Manager},
			"repro_c": {fmt.Sprintf("int main(void) { return %d; }", i)},
		})
		return err
	}

	// Per-user pending limit: 5 succeed, 6th gets 429.
	for i := range maxStandaloneCReproPendingPerUser {
		expectFailureStatus(t, submit(AccessUser, i), http.StatusFound)
	}
	expectFailureStatus(t, submit(AccessUser, 99), http.StatusTooManyRequests)

	// Per-namespace pending limit: admin fills remaining 5 slots -> 10 total pending in namespace.
	for i := range maxStandaloneCReproPendingPerUser {
		expectFailureStatus(t, submit(AccessAdmin, 100+i), http.StatusFound)
	}
	err := checkStandaloneCReproQuota(c.ctx, "access-public-email", "other@syzkaller.com", timeNow(c.ctx))
	require.ErrorIs(t, err, ErrClientTooManyRequests)

	// Cancelling one pending job immediately frees a slot for that user.
	userEmail := makeUser(AuthorizedUser).Email
	jobs, err := loadStandaloneCReproJobs(c.ctx, "access-public-email", userEmail, false, "tok")
	require.NoError(t, err)
	var userCancelKey string
	for _, j := range jobs {
		if j.CancelJobKey != "" {
			userCancelKey = j.CancelJobKey
			break
		}
	}
	require.NotEmpty(t, userCancelKey)
	_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
		"action": {"cancel"},
		"key":    {userCancelKey},
	})
	expectFailureStatus(t, err, http.StatusFound)
	expectFailureStatus(t, submit(AccessUser, 200), http.StatusFound)

	// Drain remaining submissions up to the per-user 24h limit (we already submitted 6 as AccessUser).
	for i := maxStandaloneCReproPendingPerUser + 1; i < maxStandaloneCReproPerUserPerDay; i++ {
		jobs, err := loadStandaloneCReproJobs(c.ctx, "access-public-email", userEmail, false, "tok")
		require.NoError(t, err)
		for _, j := range jobs {
			if j.CancelJobKey != "" {
				_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
					"action": {"cancel"},
					"key":    {j.CancelJobKey},
				})
				expectFailureStatus(t, err, http.StatusFound)
				break
			}
		}
		expectFailureStatus(t, submit(AccessUser, 300+i), http.StatusFound)
	}
	// Cancel all remaining AccessUser pending jobs so only the daily cap blocks the 21st submission.
	jobs, err = loadStandaloneCReproJobs(c.ctx, "access-public-email", userEmail, false, "tok")
	require.NoError(t, err)
	for _, j := range jobs {
		if j.CancelJobKey != "" {
			_, err = c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
				"action": {"cancel"},
				"key":    {j.CancelJobKey},
			})
			expectFailureStatus(t, err, http.StatusFound)
		}
	}
	expectFailureStatus(t, submit(AccessUser, 999), http.StatusTooManyRequests)

	// After 24h, the rolling daily limit resets and AccessUser can submit again.
	c.advanceTime(25 * time.Hour)
	c.expectOK(c.publicClient.UploadManagerStats(&dashapi.ManagerStatsReq{Name: build.Manager}))
	c.globalClient.pollSpecificJobs(build.Manager, dashapi.ManagerJobs{TestPatches: true})
	// Cancel AccessAdmin's 5 old pending jobs? No, 5 < maxStandaloneCReproPendingPerNS (10).
	expectFailureStatus(t, submit(AccessUser, 1000), http.StatusFound)
}

func TestStandaloneCReproFiltering(t *testing.T) {
	tests := []struct {
		name      string
		transform func(*Build, *dashapi.Crash) bool
		req       dashapi.JobDoneReq
	}{
		{
			name: "corrupted",
			req:  dashapi.JobDoneReq{CrashTitle: "KASAN: bad", CrashReport: []byte("rep"), CrashCorrupted: true},
		},
		{
			name: "suppressed",
			req:  dashapi.JobDoneReq{CrashTitle: "KASAN: sup", CrashReport: []byte("rep"), CrashSuppressed: true},
		},
		{
			name: "empty report",
			req:  dashapi.JobDoneReq{CrashTitle: "KASAN: empty", CrashReport: []byte(" ")},
		},
		{
			name: "infra crash",
			req:  dashapi.JobDoneReq{CrashTitle: "lost connection to test machine", CrashReport: []byte("lost")},
		},
		{
			name:      "TransformCrash rejects",
			transform: func(*Build, *dashapi.Crash) bool { return false },
			req:       dashapi.JobDoneReq{CrashTitle: "KASAN: filtered", CrashReport: []byte("rep")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewSpannerCtx(t)
			defer c.Close()

			build := testBuild(1)
			build.Manager = "mgr"
			build.KernelRepo = "git://syzkaller.org/access-public-email.git"
			build.KernelBranch = "access-public-email"
			activateTestPatchesManager(c, c.publicClient, build)

			if tt.transform != nil {
				c.transformContext = func(ctx context.Context) context.Context {
					cfg := replaceNamespaceConfig(ctx, "access-public-email", func(nsCfg *Config) *Config {
						cp := *nsCfg
						cp.TransformCrash = tt.transform
						return &cp
					})
					return contextWithConfig(ctx, cfg)
				}
			}

			_, err := c.AuthPOSTForm(AccessUser, "/access-public-email/c_repro", url.Values{
				"manager": {build.Manager},
				"repro_c": {"int main(void) { return 0; }"},
			})
			expectFailureStatus(t, err, http.StatusFound)

			pollResp := c.globalClient.pollSpecificJobs(build.Manager, dashapi.ManagerJobs{TestPatches: true})
			jobBuild := testBuild(2)
			jobBuild.ID = pollResp.ID
			jobBuild.Manager = build.Manager
			jobBuild.KernelRepo = build.KernelRepo
			jobBuild.KernelBranch = build.KernelBranch
			req := tt.req
			req.ID = pollResp.ID
			req.Build = *jobBuild
			require.NoError(t, c.globalClient.JobDone(&req))

			bug, err := findExistingBugForCrash(c.ctx, "access-public-email", []string{tt.req.CrashTitle})
			require.NoError(t, err)
			assert.Nil(t, bug)
			c.expectNoEmail()
		})
	}
}
