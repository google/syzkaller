// Copyright 2019 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/instance"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAggregateTestResults(t *testing.T) {
	tests := []struct {
		results []instance.EnvTestResult
		title   string
		err     error
		rawOut  []byte
	}{
		{
			results: []instance.EnvTestResult{{}, {}, {RawOutput: []byte{1, 2, 3}}},
			title:   "",
			err:     nil,
			rawOut:  []byte{1, 2, 3},
		},
		{
			results: []instance.EnvTestResult{
				{Error: &instance.CrashError{Report: &report.Report{Title: "title1"}}},
				{Error: &instance.CrashError{Report: &report.Report{Title: "title2"}}},
				{Error: &instance.CrashError{Report: &report.Report{Title: "title3"}}},
			},
			title: "title1",
			err:   nil,
		},
		{
			results: []instance.EnvTestResult{
				{},
				{Error: &instance.CrashError{Report: &report.Report{Title: "title2"}}},
				{},
			},
			title: "title2",
			err:   nil,
		},
		{
			results: []instance.EnvTestResult{
				{Error: &instance.TestError{Title: "test error1"}},
				{Error: &instance.CrashError{Report: &report.Report{Title: "title2"}}},
				{Error: &instance.TestError{Title: "test error2"}},
			},
			title: "title2",
			err:   nil,
		},
		{
			results: []instance.EnvTestResult{
				{Error: &instance.TestError{Title: "test error1"}},
				{Error: &instance.TestError{Title: "test error2"}},
				{},
			},
			title: "",
			err:   nil,
		},
		{
			results: []instance.EnvTestResult{
				{Error: &instance.TestError{Title: "test error1"}},
				{Error: &instance.TestError{Title: "test error2"}},
				{Error: &instance.TestError{Title: "test error3", Output: []byte("output")}},
			},
			title: "",
			err:   errors.New("test error3\n\noutput"),
		},
		{
			results: []instance.EnvTestResult{
				{Error: errors.New("infra error1")},
				{Error: errors.New("infra error2")},
				{
					Error: &instance.TestError{
						Title: "test error",
						Report: &report.Report{
							Title:  "report title",
							Report: []byte("report body"),
							Output: []byte("output"),
						},
					},
				},
			},
			title: "",
			err:   errors.New("report title\n\nreport body\n\noutput"),
		},
		{
			results: []instance.EnvTestResult{
				{Error: errors.New("infra error1")},
				{Error: errors.New("infra error2")},
				{Error: errors.New("infra error3")},
			},
			title: "",
			err:   errors.New("infra error3"),
		},
		{
			results: []instance.EnvTestResult{
				{Error: &instance.CrashError{Report: &report.Report{Title: "title1"}}},
				{Error: &instance.CrashError{
					Report: &report.Report{
						Title:  "title2",
						Report: []byte("report"),
					}},
					RawOutput: []byte{2, 3, 4},
				},
				{Error: &instance.CrashError{Report: &report.Report{Title: "title3"}}},
			},
			title:  "title2",
			err:    nil,
			rawOut: []byte{2, 3, 4},
		},
	}
	for i, test := range tests {
		rep, err := aggregateTestResults(test.results)
		if fmt.Sprint(err) != fmt.Sprint(test.err) {
			t.Errorf("test #%v: got err: %q, want: %q", i, err, test.err)
		}
		got := ""
		if rep != nil && rep.report != nil {
			got = rep.report.Title
		}
		if got != test.title {
			t.Errorf("test #%v: got title: %q, want: %q", i, got, test.title)
		}
		var gotOutput []byte
		if rep != nil {
			gotOutput = rep.rawOutput
		}
		if !bytes.Equal(test.rawOut, gotOutput) {
			t.Errorf("test #%v: got raw out: %q, want: %q", i, gotOutput, test.rawOut)
		}
	}
}

func TestFillJobDoneCrash(t *testing.T) {
	rep := &report.Report{
		Title:      "KASAN: slab-use-after-free in foo",
		AltTitles:  []string{"alt1"},
		Report:     []byte("report body"),
		GuiltyFile: "net/core/dev.c",
		Recipients: vcs.Recipients{
			{Address: mail.Address{Address: "dev@kernel.org"}, Type: vcs.To},
			{Address: mail.Address{Address: "list@vger.kernel.org"}, Type: vcs.Cc},
		},
		Corrupted:  true,
		Suppressed: true,
	}
	resp := &dashapi.JobDoneReq{}
	fillJobDoneCrash(resp, rep)

	assert.Equal(t, rep.Title, resp.CrashTitle)
	assert.Equal(t, rep.AltTitles, resp.CrashAltTitles)
	assert.Equal(t, rep.Report, resp.CrashReport)
	assert.Equal(t, rep.Recipients.ToDash(), resp.CrashRecipients)
	assert.Equal(t, []string{"net/core/dev.c"}, resp.CrashGuiltyFiles)
	assert.True(t, resp.CrashCorrupted)
	assert.True(t, resp.CrashSuppressed)

	emptyResp := &dashapi.JobDoneReq{}
	fillJobDoneCrash(emptyResp, &report.Report{Title: "BUG: test"})
	assert.Nil(t, emptyResp.CrashGuiltyFiles)
	assert.False(t, emptyResp.CrashCorrupted)
	assert.False(t, emptyResp.CrashSuppressed)
}

type pollDashMock struct {
	resp     *dashapi.CommitPollResp
	uploaded []dashapi.Commit
}

func (m *pollDashMock) ReportBuildError(req *dashapi.BuildErrorReq) error { return nil }
func (m *pollDashMock) UploadBuild(build *dashapi.Build) error            { return nil }

func (m *pollDashMock) BuilderPoll(manager string) (*dashapi.BuilderPollResp, error) {
	return nil, nil
}

func (m *pollDashMock) ClientInfo() (*dashapi.ClientInfoResp, error) { return nil, nil }
func (m *pollDashMock) LogError(name, msg string, args ...any)       {}
func (m *pollDashMock) CommitPoll() (*dashapi.CommitPollResp, error) { return m.resp, nil }

func (m *pollDashMock) UploadCommits(commits []dashapi.Commit) error {
	m.uploaded = append(m.uploaded, commits...)
	return nil
}

func TestPollManagerCommitsInitJobRepo(t *testing.T) {
	tmp := osutil.SandboxTempDir(t)
	remoteDir := filepath.Join(tmp, "remote")
	remote := vcs.MakeTestRepo(t, remoteDir)
	remote.Git("checkout", "-b", "master")
	c1 := remote.CommitChange("first commit\n\nReported-by: bot+tag123@example.com")

	// Prepare a manager checkout so initJobRepo also exercises the --reference clone path.
	mgrKernelDir := filepath.Join(tmp, "manager", "kernel")
	mgrRepo, err := vcs.NewRepo(targets.Linux, "qemu", mgrKernelDir)
	require.NoError(t, err)
	_, err = mgrRepo.Poll(remoteDir, "master")
	require.NoError(t, err)
	// Add a newer commit on remote after mgrKernelDir was cloned.
	c2 := remote.CommitChange("second commit")

	baseDir := filepath.Join(tmp, "jobs")
	jobKernelDir := filepath.Join(baseDir, targets.Linux, "kernel")
	require.NoError(t, osutil.MkdirAll(filepath.Join(jobKernelDir, ".git")))
	staleFile := filepath.Join(jobKernelDir, "untrusted-job-artifact")
	require.NoError(t, os.WriteFile(staleFile, []byte("from-job"), 0644))
	tamperedGitConfig := filepath.Join(jobKernelDir, ".git", "config")
	require.NoError(t, os.WriteFile(tamperedGitConfig, []byte("[core]\n\tbare = true\n"), 0644))

	dash := &pollDashMock{
		resp: &dashapi.CommitPollResp{
			ReportEmail: "bot@example.com",
			Repos: []dashapi.Repo{
				{URL: remoteDir, Branch: "master"},
			},
			Commits: []string{"second commit"},
		},
	}
	jp := &JobProcessor{
		baseDir:      baseDir,
		knownCommits: make(map[string]bool),
	}
	mgr := &Manager{
		name:           "test-mgr",
		dash:           dash,
		kernelBuildDir: mgrKernelDir,
		managercfg: &mgrconfig.Config{
			Type: "qemu",
			Derived: mgrconfig.Derived{
				TargetOS: targets.Linux,
			},
		},
	}

	require.NoError(t, jp.pollManagerCommits(mgr))
	assert.NoFileExists(t, staleFile)
	assert.NoDirExists(t, filepath.Join(baseDir, targets.Linux, "poll-kernel"))
	assert.FileExists(t, filepath.Join(jobKernelDir, ".git", "objects", "info", "alternates"))

	byTitle := make(map[string]dashapi.Commit, len(dash.uploaded))
	for _, c := range dash.uploaded {
		byTitle[c.Title] = c
	}
	require.Contains(t, byTitle, c1.Title)
	assert.Equal(t, []string{"tag123"}, byTitle[c1.Title].BugIDs)
	require.Contains(t, byTitle, c2.Title)
	assert.Equal(t, c2.Hash, byTitle[c2.Title].Hash)
}

func TestBisectMissingManagerKernelDir(t *testing.T) {
	osutil.RequireSandbox(t)
	tmp := osutil.SandboxTempDir(t)
	remote := vcs.MakeTestRepo(t, filepath.Join(tmp, "remote"))
	remote.Git("checkout", "-b", "master")
	c1 := remote.CommitChange("first")
	mergeBaseRemote := vcs.MakeTestRepo(t, filepath.Join(tmp, "merge-base"))
	mergeBaseRemote.Git("checkout", "-b", "next")
	mergeBaseRemote.CommitChange("next-first")
	image := filepath.Join(tmp, "image")
	require.NoError(t, osutil.WriteFile(image, nil))
	binDir := osutil.SandboxTempDir(t)

	cfg := &Config{
		SyzkallerRepo: remote.Dir,
		BisectBinDir:  binDir,
	}
	mgr, err := createManager(filepath.Join(tmp, "manager"), cfg, &ManagerConfig{
		Name:      "test",
		Repo:      remote.Dir,
		Branch:    "master",
		Userspace: image,
		managercfg: &mgrconfig.Config{
			Name:    "test",
			Type:    targets.GVisor,
			VM:      []byte("{}"),
			Derived: mgrconfig.Derived{TargetOS: targets.Linux, TargetArch: targets.AMD64, TargetVMArch: targets.AMD64},
		},
	}, false)
	require.NoError(t, err)
	require.NoDirExists(t, mgr.kernelBuildDir)

	jp := &JobProcessor{
		JobManager: &JobManager{cfg: cfg},
		baseDir:    filepath.Join(tmp, "jobs"),
	}
	resp := jp.process(&Job{
		mgr: mgr,
		req: &dashapi.JobPollResp{
			ID:              "bisect-job",
			Type:            dashapi.JobBisectCause,
			Manager:         mgr.name,
			KernelRepo:      remote.Dir,
			KernelBranch:    "master",
			KernelCommit:    c1.Hash,
			KernelConfig:    []byte("CONFIG_FOO=y\n"),
			SyzkallerCommit: c1.Hash,
		},
	})
	// VCS setup and bisect.Run's CheckoutBranch must succeed without mgr.kernelBuildDir;
	// execution reaches BuildSyzkaller on the synthetic repo instead of failing in bwrap.
	require.Zero(t, resp.Flags&dashapi.BisectResultInfraError)
	require.NotContains(t, string(resp.Error), "no such file or directory")
	require.Contains(t, string(resp.Error), "syzkaller")

	// prepareBisectionRepo must also succeed when MergeBaseRepo is set and mgr.kernelBuildDir is missing.
	jobRepoDir := filepath.Join(tmp, "merge-base-job-kernel")
	mgrcfg := mgr.jobConfig()
	mgrcfg.KernelBuildSrc = jobRepoDir
	require.NoError(t, jp.prepareBisectionRepo(mgrcfg, &dashapi.JobPollResp{
		MergeBaseRepo:   mergeBaseRemote.Dir,
		MergeBaseBranch: "next",
	}, nil))
	require.DirExists(t, filepath.Join(jobRepoDir, ".git"))
}

func TestJobProcessRejectsInvalidRepoAndBranch(t *testing.T) {
	tmp := t.TempDir()
	image := filepath.Join(tmp, "image")
	require.NoError(t, osutil.WriteFile(image, nil))

	cfg := &Config{SyzkallerRepo: "https://github.com/google/syzkaller"}
	mgr, err := createManager(filepath.Join(tmp, "manager"), cfg, &ManagerConfig{
		Name:      "test",
		Repo:      "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
		Branch:    "master",
		Userspace: image,
		managercfg: &mgrconfig.Config{
			Name:    "test",
			Type:    targets.GVisor,
			VM:      []byte("{}"),
			Derived: mgrconfig.Derived{TargetOS: targets.Linux, TargetArch: targets.AMD64, TargetVMArch: targets.AMD64},
		},
	}, false)
	require.NoError(t, err)

	jp := &JobProcessor{
		JobManager: &JobManager{cfg: cfg},
		baseDir:    filepath.Join(tmp, "jobs"),
	}
	// Sentinel inside the job repo dir must survive rejected jobs (initJobRepo runs after validation).
	sentinel := filepath.Join(jp.baseDir, targets.Linux, "kernel", "sentinel")
	require.NoError(t, osutil.MkdirAll(filepath.Dir(sentinel)))
	require.NoError(t, osutil.WriteFile(sentinel, []byte("keep")))

	const validRepo = "https://github.com/torvalds/linux.git"
	tests := []struct {
		name      string
		mutate    func(*dashapi.JobPollResp)
		wantError string
	}{
		{
			name:      "local-file-repo",
			mutate:    func(r *dashapi.JobPollResp) { r.KernelRepo = "file:///tmp/evil" },
			wantError: "kernel repository is invalid",
		},
		{
			name:      "option-like-repo",
			mutate:    func(r *dashapi.JobPollResp) { r.KernelRepo = "--upload-pack=sh" },
			wantError: "kernel repository is invalid",
		},
		{
			name:      "option-like-branch",
			mutate:    func(r *dashapi.JobPollResp) { r.KernelBranch = "--upload-pack=sh" },
			wantError: "kernel branch is invalid",
		},
		{
			name: "invalid-merge-base-repo",
			mutate: func(r *dashapi.JobPollResp) {
				r.MergeBaseRepo = "file:///tmp/evil"
				r.MergeBaseBranch = "master"
			},
			wantError: "merge base repository is invalid",
		},
		{
			name: "empty-merge-base-branch",
			mutate: func(r *dashapi.JobPollResp) {
				r.MergeBaseRepo = validRepo
				r.MergeBaseBranch = ""
			},
			wantError: "merge base branch is invalid",
		},
		{
			name: "option-like-merge-base-branch",
			mutate: func(r *dashapi.JobPollResp) {
				r.MergeBaseRepo = validRepo
				r.MergeBaseBranch = "-bad-branch"
			},
			wantError: "merge base branch is invalid",
		},
		{
			name: "bisect-invalid-repo",
			mutate: func(r *dashapi.JobPollResp) {
				r.Type = dashapi.JobBisectFix
				r.KernelRepo = "file:///tmp/evil"
			},
			wantError: "kernel repository is invalid",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := dashapi.JobPollResp{
				ID:              "job-" + tc.name,
				Type:            dashapi.JobTestPatch,
				KernelRepo:      validRepo,
				KernelBranch:    "master",
				KernelConfig:    []byte("CONFIG_FOO=y\n"),
				SyzkallerCommit: "0123456789abcdef0123456789abcdef01234567",
			}
			tc.mutate(&req)
			resp := jp.process(&Job{mgr: mgr, req: &req})
			require.Equal(t, tc.wantError, string(resp.Error))
			assert.FileExists(t, sentinel)
		})
	}
}

func TestEnforceTestPatchSandboxPolicy(t *testing.T) {
	makeMgr := func(name, osName, arch, vmType, makeBin string) *ManagerConfig {
		return &ManagerConfig{
			Name: name,
			Make: makeBin,
			Jobs: ManagerJobs{TestPatches: true},
			managercfg: &mgrconfig.Config{
				Name: name,
				Type: vmType,
				Derived: mgrconfig.Derived{
					TargetOS:   osName,
					TargetArch: arch,
				},
			},
		}
	}

	cfg := &Config{
		Managers: []*ManagerConfig{
			makeMgr("linux-gce", targets.Linux, targets.AMD64, "gce", ""),
			makeMgr("cuttlefish", targets.Linux, targets.AMD64, "cuttlefish", ""),
			makeMgr("freebsd-gce", targets.FreeBSD, targets.AMD64, "gce", ""),
			makeMgr("netbsd-gce", targets.NetBSD, targets.AMD64, "gce", ""),
			makeMgr("gvisor", targets.Linux, targets.AMD64, targets.GVisor, ""),
			makeMgr("starnix", targets.Linux, targets.AMD64, targets.Starnix, ""),
			makeMgr("shell", targets.Linux, targets.AMD64, "qemu", "SHELL: ./build.sh"),
		},
	}

	enforceTestPatchSandboxPolicy(cfg, true)
	assert.True(t, cfg.Managers[0].Jobs.TestPatches)
	assert.True(t, cfg.Managers[1].Jobs.TestPatches)
	assert.True(t, cfg.Managers[2].Jobs.TestPatches)
	assert.False(t, cfg.Managers[3].Jobs.TestPatches)
	assert.False(t, cfg.Managers[4].Jobs.TestPatches)
	assert.False(t, cfg.Managers[5].Jobs.TestPatches)
	assert.False(t, cfg.Managers[6].Jobs.TestPatches)

	// When sandboxing is disabled, all managers must have TestPatches disabled.
	cfgDisabled := &Config{
		Managers: []*ManagerConfig{
			makeMgr("linux-gce", targets.Linux, targets.AMD64, "gce", ""),
		},
	}
	enforceTestPatchSandboxPolicy(cfgDisabled, false)
	assert.False(t, cfgDisabled.Managers[0].Jobs.TestPatches)
}
