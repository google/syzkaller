// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vcs

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitRepo(t *testing.T) {
	osutil.RequireSandbox(t)
	baseDir := osutil.SandboxTempDir(t)
	repo1 := CreateTestRepo(t, baseDir, "repo1")
	repo2 := CreateTestRepo(t, baseDir, "repo2")
	repo := newGitRepo(filepath.Join(baseDir, "repo"), nil, nil)
	{
		com, err := repo.Poll(repo1.Dir, "master")
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, repo1.Commits["master"]["1"], com)
	}
	{
		com, err := repo.CheckoutBranch(repo1.Dir, "branch1")
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, repo1.Commits["branch1"]["1"], com)
	}
	{
		want := repo1.Commits["branch1"]["0"]
		com, err := repo.CheckoutCommit(repo1.Dir, want.Hash)
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, want, com)
	}
	{
		want := repo2.Commits["branch1"]["0"]
		com, err := repo.CheckoutCommit(repo2.Dir, want.Hash)
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, want, com)
	}
	{
		want := repo2.Commits["branch1"]["1"]
		com, err := repo.CheckoutCommit(repo2.Dir, want.Hash)
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, want, com)
	}
	{
		com, err := repo.CheckoutBranch(repo2.Dir, "branch2")
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, repo2.Commits["branch2"]["1"], com)
	}
	{
		want := repo2.Commits["branch2"]["0"]
		com, err := repo.SwitchCommit(want.Hash)
		if err != nil {
			t.Fatal(err)
		}
		require.Equal(t, want, com)
	}
	{
		type Test struct {
			head     *Commit
			commit   *Commit
			contains bool
		}
		tests := []Test{
			{repo2.Commits["branch2"]["1"], repo2.Commits["branch2"]["1"], true},
			{repo2.Commits["branch2"]["1"], repo2.Commits["branch2"]["0"], true},
			{repo2.Commits["branch2"]["1"], repo2.Commits["master"]["0"], true},
			{repo2.Commits["branch2"]["1"], repo2.Commits["master"]["1"], false},
			{repo2.Commits["branch2"]["1"], repo2.Commits["branch1"]["0"], false},
			{repo2.Commits["branch2"]["1"], repo2.Commits["branch1"]["1"], false},
			{repo2.Commits["branch2"]["0"], repo2.Commits["branch2"]["0"], true},
			{repo2.Commits["branch2"]["0"], repo2.Commits["branch2"]["1"], false},
			{repo2.Commits["branch2"]["0"], repo2.Commits["master"]["0"], true},
			{repo2.Commits["branch2"]["0"], repo2.Commits["master"]["1"], false},
		}
		for i, test := range tests {
			if _, err := repo.SwitchCommit(test.head.Hash); err != nil {
				t.Fatal(err)
			}
			if contains, err := repo.Contains(test.commit.Hash); err != nil {
				t.Fatal(err)
			} else if contains != test.contains {
				t.Errorf("test %v: got %v, want %v", i, contains, test.contains)
			}
		}
	}
}

func TestCheckoutCommitLocal(t *testing.T) {
	osutil.RequireSandbox(t)
	baseDir := osutil.SandboxTempDir(t)

	// Create a remote repo and a local checkout.
	remote := CreateTestRepo(t, baseDir, "remote")
	local := newGitRepo(filepath.Join(baseDir, "local"), nil, nil)

	// Initial poll to populate local repo.
	com0, err := local.Poll(remote.Dir, "master")
	require.NoError(t, err)
	require.Equal(t, remote.Commits["master"]["1"], com0)

	// Get a commit that exists in both.
	want := remote.Commits["master"]["0"]

	// Now try to fetch the same commit but from a DIFFERENT remote that doesn't have it.
	otherRemote := CreateTestRepo(t, baseDir, "otherRemote")

	// This should fail if it tries to fetch from otherRemote,
	// but succeed because it finds the commit locally.
	com, err := local.CheckoutCommit(otherRemote.Dir, want.Hash)
	require.NoError(t, err)
	require.Equal(t, want.Hash, com.Hash)
}

func TestGitPushCommit(t *testing.T) {
	osutil.RequireSandbox(t)
	baseDir := osutil.SandboxTempDir(t)
	src := CreateTestRepo(t, baseDir, "src")
	local := newGitRepo(filepath.Join(baseDir, "local"), nil, nil)
	com, err := local.Poll(src.Dir, "master")
	require.NoError(t, err)

	remoteDir := filepath.Join(baseDir, "remote.git")
	_, err = osutil.RunCmd(time.Minute, "", "git", "init", "--bare", remoteDir)
	require.NoError(t, err)

	require.NoError(t, local.PushCommit(remoteDir, com.Hash))

	out, err := osutil.RunCmd(time.Minute, remoteDir, "git", "-c", "safe.directory=*",
		"rev-parse", "refs/tags/tag-"+com.Hash)
	require.NoError(t, err)
	assert.Equal(t, com.Hash+"\n", string(out))
}

func TestObjectReaderSandboxed(t *testing.T) {
	osutil.RequireSandbox(t)
	baseDir := osutil.SandboxTempDir(t)
	remote := CreateTestRepo(t, baseDir, "remote")
	local := newGitRepo(filepath.Join(baseDir, "local"), nil, nil)
	_, err := local.Poll(remote.Dir, "master")
	require.NoError(t, err)

	reader, err := local.NewObjectReader()
	require.NoError(t, err)
	defer reader.Close()

	data, err := reader.Object("file", remote.Commits["master"]["0"].Hash)
	require.NoError(t, err)
	require.Equal(t, []byte("remote-master-0"), data)

	data, err = reader.Object("file", remote.Commits["master"]["1"].Hash)
	require.NoError(t, err)
	require.Equal(t, []byte("remote-master-1"), data)

	_, err = reader.Object("nonexistent", remote.Commits["master"]["1"].Hash)
	require.ErrorIs(t, err, ErrObjectNotFound)

	require.NoError(t, reader.Close())
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	repoDir := t.TempDir()
	repo := MakeTestRepo(t, repoDir)
	prevHash := ""
	for i, test := range metadataTests {
		repo.CommitChange(test.description)
		com, err := repo.repo.Commit(HEAD)
		if err != nil {
			t.Fatal(err)
		}
		checkCommit(t, i, test, com, false)
		if len(com.Parents) != 1 || com.Parents[0] != prevHash {
			t.Fatalf("bad parents: %+q, expect %q", com.Parents, prevHash)
		}
		prevHash = com.Hash
	}
	commits, err := repo.repo.ExtractFixTagsFromCommits("HEAD", extractFixTagsEmail)
	if err != nil {
		t.Fatal(err)
	}
	if len(metadataTests) != len(commits) {
		t.Fatalf("want %v commits, got %v", len(metadataTests), len(commits))
	}
	for i, test := range metadataTests {
		checkCommit(t, i, test, commits[len(commits)-i-1], true)
		for _, title := range []string{test.title, test.title2} {
			if title == "" {
				continue
			}
			com, err := repo.repo.GetCommitByTitle(title, time.Time{})
			if err != nil {
				t.Error(err)
			} else if com == nil {
				t.Errorf("no commits found by title %q", title)
			} else if com.Title != title {
				t.Errorf("wrong commit %q found by title %q", com.Title, title)
			}
		}
	}
}

func checkCommit(t *testing.T, idx int, test testCommit, com *Commit, checkTags bool) {
	if !checkTags {
		return
	}
	if test.title != com.Title {
		t.Errorf("#%v: want title %q, got %q", idx, test.title, com.Title)
	}
	if test.author != com.Author {
		t.Errorf("#%v: want author %q, got %q", idx, test.author, com.Author)
	}
	if userName != com.AuthorName {
		t.Errorf("#%v: want author name %q, got %q", idx, userName, com.Author)
	}
	if !assert.Equal(t, test.cc, com.Recipients.GetEmails(To)) {
		t.Logf("%#v", com.Recipients)
	}
	if checkTags {
		assert.Equal(t, test.tags, com.Tags)
	}
}

type testCommit struct {
	description string
	title       string
	title2      string
	author      string
	cc          []string
	tags        []string
}

// nolint: lll
var metadataTests = []testCommit{
	{
		description: `dashboard/app: bump max repros per bug to 10

Reported-by: syzbot+8e4090902540da8c6e8f@my.mail.com
`,
		title:  "dashboard/app: bump max repros per bug to 10",
		author: userEmail,
		cc:     []string{userEmail},
		tags:   []string{"8e4090902540da8c6e8f"},
	},
	{
		description: `executor: remove dead code

Reported-by: syzbot+8e4090902540da8c6e8f@my.mail.com
Reported-by: syzbot <syzbot+a640a0fc325c29c3efcb@my.mail.com>
`,
		title:  "executor: remove dead code",
		author: userEmail,
		cc:     []string{userEmail},
		tags:   []string{"8e4090902540da8c6e8f", "a640a0fc325c29c3efcb"},
	},
	{
		description: `pkg/csource: fix string escaping bug

Reported-and-tested-by: syzbot+8e4090902540da8c6e8fa640a0fc325c29c3efcb@my.mail.com
Tested-by: syzbot+4234987263748623784623758235@my.mail.com
`,
		title:  "pkg/csource: fix string escaping bug",
		author: userEmail,
		cc:     []string{"syzbot+4234987263748623784623758235@my.mail.com", "syzbot+8e4090902540da8c6e8fa640a0fc325c29c3efcb@my.mail.com", userEmail},
		tags:   []string{"8e4090902540da8c6e8fa640a0fc325c29c3efcb", "4234987263748623784623758235"},
	},
	{
		description: `When freeing a lockf struct that already is part of a linked list, make sure to update the next pointer for the preceding lock. Prevents a double free panic.

ok millert@
Reported-by: syzbot+6dd701dc797b23b8c761@my.mail.com
`,
		title:  "When freeing a lockf struct that already is part of a linked list, make sure to update the next pointer for the preceding lock. Prevents a double free panic.",
		author: userEmail,
		cc:     []string{userEmail},
		tags:   []string{"6dd701dc797b23b8c761"},
	},
	{
		description: `ipmr: properly check rhltable_init() return value

commit 8fb472c09b9d ("ipmr: improve hash scalability")
added a call to rhltable_init() without checking its return value.
 
This problem was then later copied to IPv6 and factorized in commit
0bbbf0e7d0e7 ("ipmr, ip6mr: Unite creation of new mr_table")
 
Fixes: 8fb472c09b9d ("ipmr: improve hash scalability")
Fixes: 0bbbf0e7d0e7 ("ipmr, ip6mr: Unite creation of new mr_table")
Reported-by: syzbot+6dd701dc797b23b8c761@my.mail.com
`,
		title:  "ipmr: properly check rhltable_init() return value",
		title2: "net-backports: ipmr: properly check rhltable_init() return value",
		author: userEmail,
		cc:     []string{userEmail},
		tags:   []string{"6dd701dc797b23b8c761"},
	},
	{
		description: `f2fs: sanity check for total valid node blocks

Reported-by: syzbot+bf9253040425feb155ad@my.mail.com
Reported-by: syzbot+bf9253040425feb155ad@my.mail.com
`,
		title:  "f2fs: sanity check for total valid node blocks",
		author: userEmail,
		cc:     []string{userEmail},
		tags:   []string{"bf9253040425feb155ad"},
	},
	{
		description: `USB: fix usbmon BUG trigger

Automated tests triggered this by opening usbmon and accessing the
mmap while simultaneously resizing the buffers. This bug was with
us since 2006, because typically applications only size the buffers
once and thus avoid racing. Reported by Kirill A. Shutemov.

Reported-by: <syzbot+f9831b881b3e849829fc@my.mail.com>
Signed-off-by: Pete Zaitcev <zaitcev@redhat.com>
Cc: stable <stable@vger.kernel.org>
Signed-off-by: Greg Kroah-Hartman <gregkh@linuxfoundation.org>
`,
		title:  "USB: fix usbmon BUG trigger",
		author: userEmail,
		cc:     []string{"gregkh@linuxfoundation.org", userEmail, "zaitcev@redhat.com"},
		tags:   []string{"f9831b881b3e849829fc"},
	},
	{
		description: `Do more sanity checks when accepting socket addresses in routing messages from user land. Reported-by: syzbot+638dbf7851da8e255af5@my.mail.com`,
		title:       "Do more sanity checks when accepting socket addresses in routing messages from user land. Reported-by: syzbot+638dbf7851da8e255af5@my.mail.com",
		author:      userEmail,
		cc:          []string{userEmail},
		tags:        []string{"638dbf7851da8e255af5"},
	},
	{
		description: `Reported-by: syzbot+3e3c7cfa8093f8de047e@my.mail.com

Comment out an assertion that's now bogus and add a comment.
`,
		title:  "Reported-by: syzbot+3e3c7cfa8093f8de047e@my.mail.com",
		author: userEmail,
		cc:     []string{userEmail},
		tags:   []string{"3e3c7cfa8093f8de047e"},
	},
}

func TestBisect(t *testing.T) {
	t.Parallel()
	repoDir := t.TempDir()
	repo := MakeTestRepo(t, repoDir)
	var commits []string
	for i := range 5 {
		repo.CommitChange(fmt.Sprintf("commit %v", i))
		com, err := repo.repo.Commit(HEAD)
		if err != nil {
			t.Fatal(err)
		}
		commits = append(commits, com.Hash)
		t.Logf("%v %v", com.Hash, com.Title)
	}
	type predFunc func() (BisectResult, error)
	type Test struct {
		pred   predFunc
		result []string
	}
	makePred := func(res1, res2, res3 BisectResult) predFunc {
		return func() (BisectResult, error) {
			current, err := repo.repo.Commit(HEAD)
			if err != nil {
				t.Fatal(err)
			}
			switch current.Hash {
			case commits[1]:
				return res1, nil
			case commits[2]:
				return res2, nil
			case commits[3]:
				return res3, nil
			default:
				return 0, fmt.Errorf("unknown commit %v", current.Hash)
			}
		}
	}
	tests := []Test{
		{
			// All are bad.
			func() (BisectResult, error) {
				return BisectBad, nil
			},
			[]string{commits[1]},
		},
		{
			// All are good.
			func() (BisectResult, error) {
				return BisectGood, nil
			},
			[]string{commits[4]},
		},
		{
			// All are skipped.
			func() (BisectResult, error) {
				return BisectSkip, nil
			},
			[]string{commits[1], commits[2], commits[3], commits[4]},
		},
		{
			// Some are skipped.
			makePred(BisectSkip, BisectSkip, BisectGood),
			[]string{commits[4]},
		},
		{
			// Some are skipped.
			makePred(BisectGood, BisectSkip, BisectBad),
			[]string{commits[2], commits[3]},
		},
		{
			// Some are skipped.
			makePred(BisectSkip, BisectSkip, BisectGood),
			[]string{commits[4]},
		},
	}
	for i, test := range tests {
		t.Logf("TEST %v", i)
		result, err := repo.repo.Bisect(commits[4], commits[0], &debugtracer.TestTracer{T: t}, test.pred)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, com := range result {
			got = append(got, com.Hash)
		}
		slices.Sort(got) // git result order is non-deterministic (wat)
		slices.Sort(test.result)
		if !assert.Equal(t, test.result, got) {
			t.Logf("result: %+v", got)
			t.FailNow()
		}
	}
}

func TestAddLocalRepo(t *testing.T) {
	baseDir := t.TempDir()
	self := filepath.Join(baseDir, "self")
	local := filepath.Join(baseDir, "local")
	bare := filepath.Join(baseDir, "bare.git")
	notRepo := filepath.Join(baseDir, "dir")
	for _, dir := range []string{
		filepath.Join(self, ".git"),
		filepath.Join(local, ".git"),
		filepath.Join(bare, "objects"),
		notRepo,
	} {
		require.NoError(t, osutil.MkdirAll(dir))
	}
	require.NoError(t, osutil.WriteFile(filepath.Join(bare, "HEAD"), []byte("ref: refs/heads/master\n")))

	git := newGitRepo(self, nil, nil)
	for _, repo := range []string{
		"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
		"git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
		"relative/path",
		"/",
		"file:///",
		"file:///.",
		"file://" + baseDir + "/..",
		notRepo,
		"file://" + notRepo,
		filepath.Join(baseDir, "missing"),
		self,
		"file://" + self + "/",
	} {
		git.addLocalRepo(repo)
		assert.Empty(t, git.ReadOnlyDirs, "repo %q", repo)
	}
	for _, repo := range []string{
		local,
		"file://" + local + "/",
		" " + bare + "\n",
		bare,
	} {
		git.addLocalRepo(repo)
	}
	assert.Equal(t, []string{local, bare}, git.ReadOnlyDirs)
}

func TestPollReuseRepoOnURLAndBranchChange(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote1 := CreateTestRepo(t, baseDir, "remote1")
	remote2 := CreateTestRepo(t, baseDir, "remote2")
	local := newGitRepo(filepath.Join(baseDir, "local"), nil, nil)

	com, err := local.Poll(remote1.Dir, "master")
	require.NoError(t, err)
	require.Equal(t, remote1.Commits["master"]["1"], com)

	marker := filepath.Join(local.Dir, ".git", "syz-test-marker")
	osutil.WriteSandboxFile(t, marker, []byte("keep"))

	// Changing URL form (e.g. git:// -> https:// or path -> file://path) must update origin in place.
	fileURL := "file://" + remote1.Dir
	com, err = local.Poll(fileURL, "master")
	require.NoError(t, err)
	require.Equal(t, remote1.Commits["master"]["1"], com)
	require.FileExists(t, marker)
	origin, err := local.getURL("origin")
	require.NoError(t, err)
	assert.Equal(t, fileURL, strings.TrimSpace(origin))

	// Switching to a different repository URL must not wipe existing objects.
	com, err = local.Poll(remote2.Dir, "master")
	require.NoError(t, err)
	require.Equal(t, remote2.Commits["master"]["1"], com)
	require.FileExists(t, marker)
	exists, err := local.CommitExists(remote1.Commits["master"]["1"].Hash)
	require.NoError(t, err)
	assert.True(t, exists)

	// Switching branches must fetch incrementally without wiping existing objects.
	com, err = local.Poll(remote2.Dir, "branch1")
	require.NoError(t, err)
	require.Equal(t, remote2.Commits["branch1"]["1"], com)
	require.FileExists(t, marker)
	exists, err = local.CommitExists(remote2.Commits["master"]["1"].Hash)
	require.NoError(t, err)
	assert.True(t, exists)

	// Missing origin remote on a valid repository must add origin instead of wiping.
	_, err = local.Run("remote", "rm", "origin")
	require.NoError(t, err)
	com, err = local.Poll(remote2.Dir, "branch2")
	require.NoError(t, err)
	require.Equal(t, remote2.Commits["branch2"]["1"], com)
	require.FileExists(t, marker)
}

func TestPollPreservesRepoOnNetworkError(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote := CreateTestRepo(t, baseDir, "remote")
	local := newGitRepo(filepath.Join(baseDir, "local"), nil, nil)

	want := remote.Commits["master"]["1"]
	com, err := local.Poll(remote.Dir, "master")
	require.NoError(t, err)
	require.Equal(t, want, com)

	marker := filepath.Join(local.Dir, ".git", "syz-test-marker")
	osutil.WriteSandboxFile(t, marker, []byte("keep"))

	// Bind and immediately close a localhost port so connection attempts fail.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	// HTTP server returning 503 (or blocked by bwrap proxy when sandboxed).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name   string
		repo   string
		branch string
	}{
		{
			name:   "connection_refused",
			repo:   fmt.Sprintf("http://127.0.0.1:%d/repo.git", port),
			branch: "master",
		},
		{
			name:   "http_503",
			repo:   srv.URL + "/repo.git",
			branch: "master",
		},
		{
			name:   "missing_remote_branch",
			repo:   remote.Dir,
			branch: "no-such-branch",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := local.Poll(tc.repo, tc.branch)
			require.Error(t, err)
			require.FileExists(t, marker)
			head, err := local.Commit(HEAD)
			require.NoError(t, err)
			assert.Equal(t, want, head)
		})
	}

	// Subsequent poll against the healthy remote succeeds without wiping.
	com, err = local.Poll(remote.Dir, "master")
	require.NoError(t, err)
	require.Equal(t, want, com)
	require.FileExists(t, marker)
}

func TestPollForcePush(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote := CreateTestRepo(t, baseDir, "remote")
	local := newGitRepo(filepath.Join(baseDir, "local"), nil, nil)

	oldCom, err := local.Poll(remote.Dir, "master")
	require.NoError(t, err)
	require.Equal(t, remote.Commits["master"]["1"], oldCom)

	marker := filepath.Join(local.Dir, ".git", "syz-test-marker")
	osutil.WriteSandboxFile(t, marker, []byte("keep"))

	// Force-rewrite master on remote to a divergent commit.
	remote.Git("checkout", "master")
	remote.Git("reset", "--hard", "HEAD~1")
	remote.CommitFileChange("master", "force")
	newWant := remote.Commits["master"]["force"]
	require.NotEqual(t, oldCom.Hash, newWant.Hash)

	com, err := local.Poll(remote.Dir, "master")
	require.NoError(t, err)
	require.Equal(t, newWant, com)
	require.FileExists(t, marker)
}

func TestPollCorruptRepoRecovers(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote := CreateTestRepo(t, baseDir, "remote")

	for _, tc := range []struct {
		name    string
		corrupt func(t *testing.T, local *gitRepo)
		branch  string
		want    *Commit
	}{
		{
			name: "corrupt_HEAD",
			corrupt: func(t *testing.T, local *gitRepo) {
				osutil.WriteSandboxFile(t, filepath.Join(local.Dir, ".git", "HEAD"), []byte("corrupt\n"))
			},
			branch: "master",
			want:   remote.Commits["master"]["1"],
		},
		{
			name: "corrupt_index",
			corrupt: func(t *testing.T, local *gitRepo) {
				osutil.WriteSandboxFile(t, filepath.Join(local.Dir, ".git", "index"), []byte("corrupt"))
			},
			branch: "master",
			want:   remote.Commits["master"]["1"],
		},
		{
			name: "corrupt_config",
			corrupt: func(t *testing.T, local *gitRepo) {
				osutil.WriteSandboxFile(t, filepath.Join(local.Dir, ".git", "config"), []byte("[core\nbroken\n"))
			},
			branch: "master",
			want:   remote.Commits["master"]["1"],
		},
		{
			name: "corrupt_non_HEAD_object",
			corrupt: func(t *testing.T, local *gitRepo) {
				// Fetch branch1 so its commit object is present locally, then switch HEAD back to master.
				_, err := local.Poll(remote.Dir, "branch1")
				require.NoError(t, err)
				_, err = local.Poll(remote.Dir, "master")
				require.NoError(t, err)
				require.FileExists(t, filepath.Join(local.Dir, ".git", "syz-test-marker"))
				h := remote.Commits["branch1"]["1"].Hash
				objPath := filepath.Join(local.Dir, ".git", "objects", h[:2], h[2:])
				require.NoError(t, os.Remove(objPath))
				osutil.WriteSandboxFile(t, objPath, []byte("corrupt"))
			},
			branch: "branch1",
			want:   remote.Commits["branch1"]["1"],
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := newGitRepo(filepath.Join(baseDir, tc.name), nil, nil)
			_, err := local.Poll(remote.Dir, "master")
			require.NoError(t, err)

			marker := filepath.Join(local.Dir, ".git", "syz-test-marker")
			osutil.WriteSandboxFile(t, marker, []byte("wipe-me"))

			tc.corrupt(t, local)

			com, err := local.Poll(remote.Dir, tc.branch)
			require.NoError(t, err)
			require.Equal(t, tc.want, com)
			assert.NoFileExists(t, marker)
		})
	}
}

func TestIsLocalRepoError(t *testing.T) {
	tests := []struct {
		output string
		want   bool
	}{
		// Network, proxy, HTTP, TLS, DNS, and remote errors must not trigger re-clone.
		{output: "", want: false},
		{output: "fatal: read error: Connection reset by peer", want: false},
		{output: "fatal: unable to access 'https://git.kernel.org/': Failed to connect: Connection refused", want: false},
		{output: "fatal: unable to access 'https://git.kernel.org/': Can't complete SOCKS5 connection (2)", want: false},
		{output: "fatal: unable to access 'https://git.kernel.org/': SOCKS5: connection not allowed", want: false},
		{output: "fatal: unable to access 'https://git.kernel.org/': Could not resolve host: git.kernel.org", want: false},
		{output: "fatal: unable to access 'https://git.kernel.org/': The requested URL returned error: 429", want: false},
		{output: "fatal: unable to access 'https://git.kernel.org/': The requested URL returned error: 503", want: false},
		{output: "fatal: unable to access 'https://git.kernel.org/': Recv failure: Connection reset by peer", want: false},
		{output: "fatal: unable to connect to git.kernel.org:\ngit.kernel.org: errno=Connection refused", want: false},
		{output: "fatal: couldn't find remote ref refs/heads/missing", want: false},
		{output: "fatal: 'https://example.com/repo' does not appear to be a git repository", want: false},
		{output: "error: RPC failed; curl 56 GnuTLS recv error (-110)\nfatal: expected flush after ref listing", want: false},
		{output: "fatal: early EOF\nfatal: index-pack failed", want: false},
		{output: "remote: error: cannot lock ref 'refs/heads/master'", want: false},
		{output: "remote: fatal: loose object deadbeef is corrupt", want: false},

		// Local repository / ref corruption errors should trigger recovery.
		{output: "fatal: not a git repository (or any of the parent directories): .git", want: true},
		{output: "fatal: bad config line 1 in file .git/config", want: true},
		{output: "fatal: bad object refs/remotes/origin/master", want: true},
		{output: "fatal: loose object 17f695e2 (stored in .git/objects/17/f695e2) is corrupt", want: true},
		{output: "fatal: packed object 17f695e2 (stored in .git/objects/pack/pack-1.pack) is corrupt", want: true},
		{output: "error: file .git/objects/pack/pack-1.pack is far too short to be a packfile", want: true},
		{output: "error: file .git/objects/pack/pack-1.pack is not a GIT packfile", want: true},
		{output: "error: packfile .git/objects/pack/pack-1.pack does not match index", want: true},
		{output: "error: cannot open index for .git/objects/pack/pack-1.pack", want: true},
		{output: "error: non-monotonic index .git/objects/pack/pack-1.idx", want: true},
		{output: "fatal: .git/index: index file smaller than expected", want: true},
		{output: "error: object file .git/objects/17/f695e2 is empty", want: true},
		{output: "error: cannot lock ref 'refs/remotes/origin/master': File exists", want: true},
		{output: "error: some local refs could not be updated; try running\n 'git remote prune origin'", want: true},
		{output: "fatal: Unable to create '/repo/.git/refs/remotes/origin/master.lock': File exists.", want: true},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, isLocalRepoError([]byte(tc.output)), "output: %q", tc.output)
	}
}
