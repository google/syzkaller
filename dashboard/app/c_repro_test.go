// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"testing"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStandaloneCRepro(t *testing.T) {
	c := NewCtx(t)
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
	c.publicClient.UploadBuild(build)

	// Invalid requests return 400.
	for _, form := range []url.Values{
		{"repro_c": {"int main() {}"}},
		{"manager": {build.Manager}, "repro_c": {"  \n"}},
		{"manager": {build.Manager}, "repro_c": {strings.Repeat("a", maxStandaloneCReproSize+1)}},
		{"manager": {"unknown-mgr"}, "repro_c": {"int main() {}"}},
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
	jobs, err := loadStandaloneCReproJobs(c.ctx, "access-public-email")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	otherJobs, err := loadStandaloneCReproJobs(c.ctx, "access-public")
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
			c := NewCtx(t)
			defer c.Close()

			build := testBuild(1)
			build.Manager = "mgr"
			build.KernelRepo = "git://syzkaller.org/access-public-email.git"
			build.KernelBranch = "access-public-email"
			c.publicClient.UploadBuild(build)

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
