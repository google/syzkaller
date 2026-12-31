// Copyright 2018 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vcs

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPatch(t *testing.T) {
	osutil.RequireSandbox(t)
	for _, repo := range []bool{false, true} {
		t.Run(fmt.Sprintf("repo=%v", repo), func(t *testing.T) {
			dir := osutil.SandboxTempDir(t)
			if repo {
				MakeTestRepo(t, dir)
			}
			file := filepath.Join(dir, "file.txt")
			osutil.WriteSandboxFile(t, file, []byte("line1\nline2\n"))
			require.NoError(t, osutil.SandboxChown(dir))

			patch := []byte("--- a/file.txt\n+++ b/file.txt\n@@ -1,2 +1,3 @@\n line1\n+injected\n line2\n")
			err := Patch(dir, patch)
			require.NoError(t, err)

			content, err := os.ReadFile(file)
			require.NoError(t, err)
			require.Equal(t, "line1\ninjected\nline2\n", string(content))

			err = Patch(dir, patch)
			require.ErrorContains(t, err, "patch is already applied")

			badPatch := []byte("--- a/missing.txt\n+++ b/missing.txt\n@@ -1 +1 @@\n-foo\n+bar\n")
			err = Patch(dir, badPatch)
			require.ErrorContains(t, err, "failed to apply patch:")
			require.ErrorContains(t, err, "missing.txt")
		})
	}
}

func TestPatchForbidden(t *testing.T) {
	osutil.RequireSandbox(t)
	dir := osutil.SandboxTempDir(t)
	MakeTestRepo(t, dir)

	// Modification of .git/ directory must be blocked.
	patch1 := []byte("--- /dev/null\n+++ b/.git/file.txt\n@@ -0,0 +1 @@\n+injected\n")
	require.Error(t, Patch(dir, patch1))

	patchConfig := []byte("--- /dev/null\n+++ b/.git/config\n@@ -0,0 +1 @@\n+injected\n")
	require.Error(t, Patch(dir, patchConfig))

	// Path traversal must be blocked.
	patch2 := []byte("--- a/../file.txt\n+++ b/../file.txt\n@@ -0,0 +1 @@\n+injected\n")
	require.Error(t, Patch(dir, patch2))
}

func TestPatchErrorPropagation(t *testing.T) {
	patch := []byte("--- a/file.txt\n+++ b/file.txt\n@@ -1 +1 @@\n-a\n+b\n")
	err := Patch(filepath.Join(t.TempDir(), "missing"), patch)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NotContains(t, err.Error(), "failed to apply patch")

	osutil.RequireSandbox(t)
	err = Patch("/tmp", patch)
	require.ErrorContains(t, err, "refusing to mount")
	require.NotContains(t, err.Error(), "failed to apply patch")
}

func TestGitIgnoreFsmonitor(t *testing.T) {
	osutil.RequireSandbox(t)
	dir := osutil.SandboxTempDir(t)
	repo := MakeTestRepo(t, dir)
	repo.CommitChange("init")

	marker := filepath.Join(dir, "fsmonitor-ran")
	helper := filepath.Join(dir, "fsmonitor.sh")
	require.NoError(t, osutil.WriteExecFile(helper, []byte("#!/bin/sh\ntouch "+marker+"\n")))
	require.NoError(t, osutil.SandboxChown(helper))
	repo.Git("config", "core.fsmonitor", helper)
	// Git forbids ext:: by default, but the repo config may re-enable it.
	repo.Git("config", "protocol.ext.allow", "always")

	_, err := SandboxedGit(dir).Run("status")
	require.NoError(t, err)
	require.NoFileExists(t, marker)

	_, err = SandboxedGit(dir).Run("fetch", "ext::sh -c touch% "+marker)
	require.Error(t, err)
	require.NoFileExists(t, marker)

	// ssh/sso can't work inside the sandbox, so they are not allowed either.
	for _, remote := range []string{"ssh://example.com/repo", "sso://example/repo"} {
		_, err = SandboxedGit(dir).runWithNet("ls-remote", remote)
		require.Error(t, err, remote)
		require.Contains(t, osutil.VerboseMessage(err), "not allowed", remote)
	}
}

func TestGitHardeningConfig(t *testing.T) {
	osutil.RequireSandbox(t)
	dir := osutil.SandboxTempDir(t)
	repo := MakeTestRepo(t, dir)
	c1 := repo.CommitChangeset("first",
		FileContent{File: ".gitattributes", Content: "*.txt diff=evil\n"},
		FileContent{File: "a.txt", Content: "1\n"},
	)
	c2 := repo.CommitChangeset("second", FileContent{File: "a.txt", Content: "2\n"})

	marker := filepath.Join(dir, "helper-ran")
	helper := filepath.Join(dir, "helper.sh")
	require.NoError(t, osutil.WriteExecFile(helper, []byte("#!/bin/sh\ntouch "+marker+"\n")))
	require.NoError(t, osutil.SandboxChown(helper))

	repo.Git("config", "diff.external", helper)
	repo.Git("config", "diff.evil.command", helper)
	repo.Git("config", "diff.evil.textconv", helper)
	repo.Git("config", "commit.gpgSign", "true")
	repo.Git("config", "tag.gpgSign", "true")
	repo.Git("config", "log.showSignature", "true")
	repo.Git("config", "gpg.program", helper)
	repo.Git("config", "core.askPass", helper)
	repo.Git("config", "core.gitProxy", helper)
	repo.Git("config", "credential.helper", helper)
	repo.Git("config", "credential.https://example.com.helper", helper)

	g := SandboxedGit(dir)

	// Git.buildCommand injects --no-ext-diff / --no-textconv for diff/show/log/blame,
	// ignoring repo-local diff.external, diff.<driver>.command, and diff.<driver>.textconv.
	_, err := g.Diff(c1.Hash, c2.Hash)
	require.NoError(t, err)
	_, err = g.Run("diff", c1.Hash, c2.Hash)
	require.NoError(t, err)
	_, err = g.Run("show", c2.Hash)
	require.NoError(t, err)
	_, err = g.Run("-c", "color.ui=false", "log", "-p", "-n", "1", c2.Hash)
	require.NoError(t, err)
	_, err = g.Run("blame", "a.txt")
	require.NoError(t, err)
	require.NoFileExists(t, marker)

	// commit.gpgSign=false and tag.gpgSign=false block repo-local gpg.program.
	_, err = g.Run("-c", "user.name=test", "-c", "user.email=test@example.com",
		"commit", "--allow-empty", "-m", "unsigned")
	require.NoError(t, err)
	_, err = g.Run("tag", "v-unsigned")
	require.NoError(t, err)
	require.NoFileExists(t, marker)

	// GIT_PROXY_COMMAND= blocks repo-local core.gitProxy (both directly and in child git processes).
	_, err = g.Run("ls-remote", "git://127.0.0.1:1/repo")
	require.Error(t, err)
	require.NoFileExists(t, marker)

	_, err = g.Run("-c", "alias.sub=!git ls-remote git://127.0.0.1:1/repo", "sub")
	require.Error(t, err)
	require.NoFileExists(t, marker)

	// credential.helper= and GIT_ASKPASS= block repo-local (including URL-scoped) credential/askPass helpers.
	_, err = g.Run("-c", "alias.cred=!printf 'protocol=https\\nhost=example.com\\n\\n' | git credential fill", "cred")
	require.Error(t, err)
	require.NoFileExists(t, marker)

	// Caller-supplied Git.Env must not shadow hardening environment variables.
	gWithExtra := SandboxedGit(dir)
	gWithExtra.Env = []string{
		"GIT_ALLOW_PROTOCOL=ext:file:git:http:https",
		"GIT_PROXY_COMMAND=" + helper,
		"GIT_TERMINAL_PROMPT=1",
		"GIT_CONFIG_COUNT=0",
		"GIT_CONFIG_PARAMETERS='core.hooksPath=/tmp/evil'",
	}
	out, err := gWithExtra.Run("-c", `alias.env=!printf '%s\n' "$GIT_TERMINAL_PROMPT"`, "env")
	require.NoError(t, err)
	assert.Equal(t, "0", strings.TrimSpace(string(out)))

	// Child git relies on GIT_CONFIG_* (not parent -c flags), so this checks GIT_CONFIG_COUNT=0 didn't win.
	out, err = gWithExtra.Run("-c", `alias.sub=!git config --get core.hooksPath`, "sub")
	require.NoError(t, err)
	assert.Equal(t, "/dev/null", strings.TrimSpace(string(out)))

	_, err = gWithExtra.Run("ls-remote", "git://127.0.0.1:1/repo")
	require.Error(t, err)
	require.NoFileExists(t, marker)

	_, err = gWithExtra.Run("fetch", "ext::sh -c touch% "+marker)
	require.Error(t, err)
	require.NoFileExists(t, marker)
}

func TestGitPositionalOptionInjection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	require.NoError(t, osutil.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[safe]\n\tdirectory = *\n")))

	dir := t.TempDir()
	repo := MakeTestRepo(t, dir)
	c1 := repo.CommitChange("first")
	git := newGitRepo(dir, nil, []RepoOpt{OptDontSandbox})

	// gitFullHashRe must be anchored so option-like strings containing a 40-char hash don't match.
	assert.True(t, gitFullHashRe.MatchString(c1.Hash))
	assert.False(t, gitFullHashRe.MatchString("--upload-pack=sh "+c1.Hash))
	assert.False(t, gitFullHashRe.MatchString(c1.Hash+"-extra"))

	// bisectInconclusive must still extract hashes from multi-line git bisect output.
	commits, err := git.bisectInconclusive([]byte(
		"The first bad commit could be any of:\n" + c1.Hash + "\nWe cannot bisect more!\n",
	))
	require.NoError(t, err)
	require.Len(t, commits, 1)
	assert.Equal(t, c1.Hash, commits[0].Hash)

	marker := filepath.Join(t.TempDir(), "injected")

	// Without '--', git fetch parses --upload-pack=... as an option and executes it.
	_, err = git.CheckoutBranch(dir, "--upload-pack=touch "+marker)
	require.Error(t, err)
	require.NoFileExists(t, marker)

	// Without '--end-of-options', git diff parses --output=<marker>..<hash> as a flag and creates the file.
	_, err = git.Diff("--output="+marker, c1.Hash)
	require.Error(t, err)
	require.NoFileExists(t, marker+".."+c1.Hash)

	// Without '--end-of-options', git log parses --output=<marker> as a flag and creates the file.
	_, err = git.Commit("--output=" + marker)
	require.Error(t, err)
	require.NoFileExists(t, marker)

	// Two-arg --grep would let -q eat --end-of-options and expose --output=<marker>.
	commits, err = git.fetchCommits("01-01-2000", "--output="+marker, "", "", []string{"-q"}, true)
	require.NoError(t, err)
	assert.Empty(t, commits)
	require.NoFileExists(t, marker)

	_, err = git.SwitchCommit("--help")
	require.ErrorContains(t, err, "invalid commit")

	err = git.cherryPick("--help")
	require.ErrorContains(t, err, "invalid commit")

	_, err = git.Bisect("--help", c1.Hash, nil, nil)
	require.ErrorContains(t, err, "invalid bisect revisions")
	require.ErrorContains(t, err, "--help")
	_, err = git.Bisect(c1.Hash, "--help", nil, nil)
	require.ErrorContains(t, err, "invalid bisect revisions")
	require.ErrorContains(t, err, "--help")

	// Without '--', git push parses --exec=... as an option and executes it.
	err = git.PushCommit("--exec=touch "+marker, c1.Hash)
	require.Error(t, err)
	require.NoFileExists(t, marker)

	_, err = git.MergeBases("--help", c1.Hash)
	require.Error(t, err)
	assert.NotContains(t, osutil.VerboseMessage(err), "usage: git merge-base")
	_, err = git.MergeBases(c1.Hash, "--help")
	require.Error(t, err)
	assert.NotContains(t, osutil.VerboseMessage(err), "usage: git merge-base")

	_, err = git.ContainedIn(c1.Hash, "--help")
	require.Error(t, err)
	assert.NotContains(t, osutil.VerboseMessage(err), "usage: git merge-base")
	_, err = git.ContainedIn("--help", c1.Hash)
	require.Error(t, err)
	assert.NotContains(t, osutil.VerboseMessage(err), "usage: git merge-base")

	exists, err := git.CommitExists("--help")
	assert.False(t, exists)
	require.Error(t, err)
	assert.NotContains(t, osutil.VerboseMessage(err), "usage: git cat-file")
}

func TestGitKernelOrgHTTPSRewrite(t *testing.T) {
	const (
		gitURL   = "git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git"
		httpsURL = "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git"
		evilURL  = "git://git.kernel.org.evil.com/repo.git"
		otherURL = "git://git.kernel.dk/linux-block"
	)

	cases := []struct {
		in   string
		want string
	}{
		{
			in:   gitURL,
			want: httpsURL,
		},
		{
			in:   httpsURL,
			want: httpsURL,
		},
		{
			in:   evilURL,
			want: evilURL,
		},
		{
			in:   otherURL,
			want: otherURL,
		},
		{
			in:   "/tmp/local/repo",
			want: "/tmp/local/repo",
		},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, CanonicalRepoURL(tc.in), "input %q", tc.in)
	}

	checkRewrite := func(t *testing.T, g Git) {
		t.Helper()
		origin, err := g.getURL("origin")
		require.NoError(t, err)
		assert.Equal(t, httpsURL, strings.TrimSpace(origin))
		assert.Equal(t, CanonicalRepoURL(gitURL), strings.TrimSpace(origin))
		assert.Equal(t, CanonicalRepoURL(httpsURL), strings.TrimSpace(origin))

		for _, tc := range cases[:4] {
			out, err := g.Run("ls-remote", "--get-url", tc.in)
			require.NoError(t, err, "url %q", tc.in)
			assert.Equal(t, tc.want, strings.TrimSpace(string(out)), "url %q", tc.in)
		}

		// Child git invocations (e.g. submodules) inherit GIT_CONFIG_* from gitHardeningConfig.
		out, err := g.Run("-c", "alias.sub=!git ls-remote --get-url "+gitURL, "sub")
		require.NoError(t, err)
		assert.Equal(t, httpsURL, strings.TrimSpace(string(out)))
	}

	t.Run("unsandboxed", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		// Isolate from host ~/.gitconfig while permitting the sandbox-owned test repo when running as root.
		const safeCfg = "[safe]\n\tdirectory = *\n"
		gitConfig := filepath.Join(home, ".gitconfig")
		require.NoError(t, osutil.WriteFile(gitConfig, []byte(safeCfg)))
		dir := t.TempDir()
		repo := MakeTestRepo(t, dir)
		repo.Git("remote", "add", "origin", gitURL)
		checkRewrite(t, Git{Dir: dir})

		// A more specific host mirror rewrite must still take precedence (longest prefix wins).
		const mirrorPrefix = "https://kernel.googlesource.com/pub/scm/"
		cfg := safeCfg + `[url "` + mirrorPrefix + `"]` + "\n\tinsteadOf = git://git.kernel.org/pub/scm/\n"
		require.NoError(t, osutil.WriteFile(gitConfig, []byte(cfg)))
		out, err := (Git{Dir: dir}).Run("ls-remote", "--get-url", gitURL)
		require.NoError(t, err)
		assert.Equal(t, mirrorPrefix+"linux/kernel/git/torvalds/linux.git", strings.TrimSpace(string(out)))
	})

	t.Run("sandboxed", func(t *testing.T) {
		osutil.RequireSandbox(t)
		dir := osutil.SandboxTempDir(t)
		repo := MakeTestRepo(t, dir)
		repo.Git("remote", "add", "origin", gitURL)
		checkRewrite(t, SandboxedGit(dir))
	})
}

func TestGitLocalNetworkIsolated(t *testing.T) {
	osutil.RequireSandbox(t)
	dir := osutil.SandboxTempDir(t)
	MakeTestRepo(t, dir)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var connected atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := ln.Accept(); err == nil {
			connected.Store(true)
			assert.NoError(t, conn.Close())
		}
	}()
	t.Cleanup(func() {
		require.NoError(t, ln.Close())
		<-done
	})

	port := ln.Addr().(*net.TCPAddr).Port
	probe := filepath.Join(dir, "probe.sh")
	require.NoError(t, osutil.WriteExecFile(probe, []byte(
		fmt.Sprintf("#!/usr/bin/env bash\nexec 3<>/dev/tcp/127.0.0.1/%d\n", port),
	)))
	require.NoError(t, osutil.SandboxChown(probe))

	_, err = SandboxedGit(dir).Run("-c", "alias.probe=!"+probe, "probe")
	require.Error(t, err)
	assert.False(t, connected.Load())

	remoteURL := fmt.Sprintf("git://127.0.0.1:%d/repo", port)
	_, err = SandboxedGit(dir).Run("fetch", remoteURL)
	require.Error(t, err)
	assert.False(t, connected.Load())

	// Even with network enabled, the bwrap proxy blocks loopback destinations.
	_, err = SandboxedGit(dir).runWithNet("fetch", remoteURL)
	require.Error(t, err)
	assert.False(t, connected.Load())
}

func TestGitCookieSandbox(t *testing.T) {
	osutil.RequireSandbox(t)
	repoDir := osutil.SandboxTempDir(t)
	repo := MakeTestRepo(t, repoDir)

	homeDir := osutil.SandboxTempDir(t)
	cacheDir := filepath.Join(homeDir, ".git-credential-cache")
	require.NoError(t, osutil.MkdirAll(cacheDir))
	const cookieData = ".example.com\tTRUE\t/\tTRUE\t0\to\ttoken1\n"
	cacheCookie := filepath.Join(cacheDir, "cookie")
	require.NoError(t, osutil.WriteFile(cacheCookie, []byte(cookieData)))
	require.NoError(t, osutil.WriteFile(filepath.Join(cacheDir, "cookie.lock"), []byte("lock\n")))
	resolvedCacheCookie, err := filepath.EvalSymlinks(cacheCookie)
	require.NoError(t, err)

	globalCfg := filepath.Join(homeDir, ".gitconfig")
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	setGlobalCookie := func(path string) {
		var cfg string
		if path != "" {
			cfg = fmt.Sprintf("[http]\n\tcookiefile = %s\n", path)
		}
		require.NoError(t, osutil.WriteFile(globalCfg, []byte(cfg)))
	}
	setGlobalCookie(cacheCookie)

	// .git-credential-cache stages only the cookie copy (not the host dir) for networked git.
	cookieFile, cleanup, err := gitCookieMount()
	require.NoError(t, err)
	require.NotNil(t, cleanup)
	assert.NotEqual(t, resolvedCacheCookie, cookieFile)
	assert.True(t, osutil.IsSandboxOwned(t, cookieFile))
	assert.True(t, osutil.IsSandboxOwned(t, filepath.Dir(cookieFile)))
	cleanup()
	_, statErr := os.Stat(filepath.Dir(cookieFile))
	assert.ErrorIs(t, statErr, os.ErrNotExist)

	out, err := SandboxedGit(repoDir).runWithNet("config", "--get", "http.cookiefile")
	require.NoError(t, err)
	stagedPath := strings.TrimSpace(string(out))
	assert.NotEqual(t, resolvedCacheCookie, stagedPath)
	_, statErr = os.Stat(filepath.Dir(stagedPath))
	assert.ErrorIs(t, statErr, os.ErrNotExist)
	content, err := SandboxedGit(repoDir).runWithNet(
		"-c", `alias.readcookie=!cat "$(git config --get http.cookiefile)"`,
		"readcookie",
	)
	require.NoError(t, err)
	assert.Equal(t, cookieData, string(content))
	_, err = SandboxedGit(repoDir).runWithNet("hash-object", resolvedCacheCookie)
	require.Error(t, err)
	cookieLock := filepath.Join(filepath.Dir(resolvedCacheCookie), "cookie.lock")
	_, err = SandboxedGit(repoDir).runWithNet("hash-object", cookieLock)
	require.Error(t, err)
	_, err = SandboxedGit(repoDir).Run("config", "--get", "http.cookiefile")
	require.Error(t, err)

	// Custom cookie file (via symlink) stages only the file, never exposing $HOME or sibling files.
	customCookie := filepath.Join(homeDir, ".gitcookies")
	siblingSecret := filepath.Join(homeDir, "sibling-secret")
	cookieLink := filepath.Join(homeDir, "cookies-link")
	require.NoError(t, osutil.WriteFile(customCookie, []byte(cookieData)))
	require.NoError(t, osutil.WriteFile(siblingSecret, []byte("secret\n")))
	require.NoError(t, os.Symlink(customCookie, cookieLink))
	resolvedCustom, err := filepath.EvalSymlinks(customCookie)
	require.NoError(t, err)
	setGlobalCookie(cookieLink)

	content, err = SandboxedGit(repoDir).runWithNet(
		"-c", `alias.readcookie=!cat "$(git config --get http.cookiefile)"`,
		"readcookie",
	)
	require.NoError(t, err)
	assert.Equal(t, cookieData, string(content))
	_, err = SandboxedGit(repoDir).runWithNet("hash-object", resolvedCustom)
	require.Error(t, err)
	_, err = SandboxedGit(repoDir).runWithNet("hash-object", siblingSecret)
	require.Error(t, err)

	// Sandbox-disabled runs skip staging completely.
	t.Run("disabled", func(t *testing.T) {
		t.Setenv("SYZ_DISABLE_SANDBOXING", "yes")
		c, cl, err := gitCookieMount()
		require.NoError(t, err)
		assert.Nil(t, cl)
		assert.Empty(t, c)
	})

	// Missing cookie file and repo-local .git/config entries are ignored.
	require.NoError(t, os.Remove(customCookie))
	c, cleanup, err := gitCookieMount()
	require.NoError(t, err)
	assert.Nil(t, cleanup)
	assert.Empty(t, c)

	setGlobalCookie("")
	repo.Git("config", "http.cookiefile", cacheCookie)
	c, cleanup, err = gitCookieMount()
	require.NoError(t, err)
	assert.Nil(t, cleanup)
	assert.Empty(t, c)
}

func TestGitCookieSandboxStaging(t *testing.T) {
	osutil.RequireSandbox(t)
	repoDir := osutil.SandboxTempDir(t)
	MakeTestRepo(t, repoDir)
	homeDir := osutil.SandboxTempDir(t)
	const cookieData = ".example.com\tTRUE\t/\tTRUE\t0\to\ttoken1\n"

	globalCfg := filepath.Join(homeDir, ".gitconfig")
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	setGlobalCookie := func(path string) {
		cfg := fmt.Sprintf("[http]\n\tcookiefile = %s\n", path)
		require.NoError(t, osutil.WriteFile(globalCfg, []byte(cfg)))
	}

	sandboxOwnedDir := filepath.Join(homeDir, "sandbox-owned", ".git-credential-cache")
	require.NoError(t, osutil.MkdirAll(filepath.Dir(sandboxOwnedDir)))
	require.NoError(t, os.Mkdir(sandboxOwnedDir, 0700))
	sandboxOwnedCookie := filepath.Join(sandboxOwnedDir, "cookie")
	require.NoError(t, os.WriteFile(sandboxOwnedCookie, []byte(cookieData), 0600))
	require.NoError(t, osutil.SandboxChown(sandboxOwnedCookie, sandboxOwnedDir))

	rootDir := filepath.Join(homeDir, "root-dir", ".git-credential-cache")
	require.NoError(t, osutil.MkdirAll(filepath.Dir(rootDir)))
	require.NoError(t, os.Mkdir(rootDir, 0700))
	rootDirCookie := filepath.Join(rootDir, "cookie")
	require.NoError(t, os.WriteFile(rootDirCookie, []byte(cookieData), 0644))

	rootFileDir := filepath.Join(homeDir, "root-file", ".git-credential-cache")
	require.NoError(t, osutil.MkdirAll(filepath.Dir(rootFileDir)))
	require.NoError(t, os.Mkdir(rootFileDir, 0700))
	require.NoError(t, osutil.SandboxChown(rootFileDir))
	rootFileCookie := filepath.Join(rootFileDir, "cookie")
	require.NoError(t, os.WriteFile(rootFileCookie, []byte(cookieData), 0600))

	rootAncestorHome := filepath.Join(homeDir, "root-home")
	require.NoError(t, os.Mkdir(rootAncestorHome, 0700))
	rootAncestorDir := filepath.Join(rootAncestorHome, ".git-credential-cache")
	require.NoError(t, osutil.MkdirAll(rootAncestorDir))
	rootAncestorCookie := filepath.Join(rootAncestorDir, "cookie")
	require.NoError(t, os.WriteFile(rootAncestorCookie, []byte(cookieData), 0644))

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "0700-sandbox-owned", path: sandboxOwnedCookie},
		{name: "0700-root-dir", path: rootDirCookie},
		{name: "0600-root-file", path: rootFileCookie},
		{name: "0700-root-ancestor", path: rootAncestorCookie},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolvedOrig, err := filepath.EvalSymlinks(tc.path)
			require.NoError(t, err)
			setGlobalCookie(tc.path)

			cookieFile, cleanup, err := gitCookieMount()
			require.NoError(t, err)
			require.NotNil(t, cleanup)
			assert.NotEqual(t, resolvedOrig, cookieFile)
			assert.True(t, osutil.IsSandboxOwned(t, cookieFile))
			assert.True(t, osutil.IsSandboxOwned(t, filepath.Dir(cookieFile)))
			cleanup()
			_, statErr := os.Stat(filepath.Dir(cookieFile))
			assert.ErrorIs(t, statErr, os.ErrNotExist)

			out, err := SandboxedGit(repoDir).runWithNet(
				"-c", `alias.readcookie=!cat "$(git config --get http.cookiefile)"`,
				"readcookie",
			)
			require.NoError(t, err)
			assert.Equal(t, cookieData, string(out))

			stagedPathOut, err := SandboxedGit(repoDir).runWithNet("config", "--get", "http.cookiefile")
			require.NoError(t, err)
			stagedPath := strings.TrimSpace(string(stagedPathOut))
			assert.NotEqual(t, resolvedOrig, stagedPath)
			_, statErr = os.Stat(filepath.Dir(stagedPath))
			assert.ErrorIs(t, statErr, os.ErrNotExist)

			_, err = SandboxedGit(repoDir).runWithNet("hash-object", resolvedOrig)
			require.Error(t, err)
		})
	}
}

func TestCanonicalizeCommit(t *testing.T) {
	tests := map[string]string{
		"foo bar":                     "foo bar",
		" foo ":                       "foo",
		"UPSTREAM: foo bar":           "foo bar",
		"BACKPORT: UPSTREAM: foo bar": "UPSTREAM: foo bar",
	}
	for in, want := range tests {
		got := CanonicalizeCommit(in)
		if got != want {
			t.Errorf("input %q: got %q, want %q", in, got, want)
		}
	}
}

func TestSameRepo(t *testing.T) {
	const (
		gitURL   = "git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git"
		httpsURL = "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git"
	)
	tests := []struct {
		repo1 string
		repo2 string
		same  bool
	}{
		{gitURL, gitURL, true},
		{httpsURL, httpsURL, true},
		{gitURL, httpsURL, true},
		{httpsURL, gitURL, true},
		{"", "", true},
		{gitURL, "", false},
		{gitURL, "https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git", false},
		{gitURL, "https://git.kernel.org.evil.com/pub/scm/linux/kernel/git/torvalds/linux.git", false},
		// Only git.kernel.org addresses are known to be interchangeable.
		{"git://git.kernel.dk/linux-block", "https://git.kernel.dk/linux-block", false},
		{"git://github.com/google/syzkaller", "https://github.com/google/syzkaller", false},
	}
	for _, test := range tests {
		assert.Equal(t, test.same, SameRepo(test.repo1, test.repo2), "%q vs %q", test.repo1, test.repo2)
	}
}

func TestCheckRepoAddress(t *testing.T) {
	testPredicate(t, CheckRepoAddress, map[string]bool{
		"git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git":      true,
		"https://github.com/torvalds/linux.git":                                 true,
		"git://git.kernel.org/pub/scm/linux/kernel/git/stable/linux-stable.git": true,
		"git://git.cmpxchg.org/linux-mmots.git":                                 true,
		"https://anonscm.debian.org/git/kernel/linux.git":                       true,
		"git://kernel.ubuntu.com/ubuntu/ubuntu-zesty.git":                       true,
		"git://git.armlinux.org.uk/~rmk/linux-arm.git":                          true,
		"http://host.xz:123/path/to/repo.git/":                                  true,
		"https://chromium.googlesource.com/chromiumos/third_party/kernel":       true,
		"https://fuchsia.googlesource.com":                                      true,
		"git@my-github.com:my/fd.git":                                           true,
		"file:///repo/linux.git":                                                true,
		"git://kernel/ubuntu.git":                                               true,
		"git@my-github/fd.git":                                                  true,
		"sso://server/repo":                                                     true,
		"git@my-github.com:/fd.git":                                             false,
		"gitgit@my-github:/fd.git":                                              false,
		"":                                                                      false,
		"foobar":                                                                false,
		"linux-next":                                                            false,
		"foo://kernel.ubuntu.com/ubuntu/ubuntu-zesty.git":                       false,
		"gitgit://kernel.ubuntu.com/ubuntu/ubuntu-zesty.git":                    false,
	})
	assert.False(t, CheckRemoteRepoAddress("file:///repo/linux.git"))
	assert.True(t, CheckRemoteRepoAddress("https://github.com/torvalds/linux.git"))
}

func TestCheckBranch(t *testing.T) {
	testPredicate(t, CheckBranch, map[string]bool{
		"master":                  true,
		"core/core":               true,
		"irq-irqdomain-for-linus": true,
		"timers/2038":             true,
		"ubuntu-zesty/v4.9.4":     true,
		"WIP.locking/atomics":     true,
		"linux-4.9.y":             true,
		"abi_spec":                true,
		"@":                       false,
		"":                        false,
	})
	// A leading '-' must be rejected: such a value would be passed to git as a
	// positional argument and interpreted as a command-line option.
	for _, branch := range []string{"-oProxyCommand", "--dry-run", "--upload-pack", "-fkv"} {
		if CheckBranch(branch) {
			t.Errorf("%v: got true, want false", branch)
		}
	}
}

func TestCheckCommitHash(t *testing.T) {
	testPredicate(t, CheckCommitHash, map[string]bool{
		"ff12bea91c22bba93d3ffc3034d813d686bc7eeb": true, // 40
		"eae05cb0aaeae05cb0aa":                     true, // 20
		"449dd6984d0eaabbc":                        true, // 17
		"449dd6984d0eaabb":                         true, // 16
		"a4983672f9ca4c":                           true, // 14
		"449dd6984d0e":                             true, // 12
		"eae05cb0aab":                              true, // 11
		"eae05cb0aa":                               true, // 10
		"eae05cb0":                                 true, // 8
		"":                                         false,
		"aa":                                       false,
		"eae05cb":                                  false,
		"ff12bea91c22bba93d3ffc3034d813d686bc7eebb": false,
		"xxxxxxxx": false,
	})
}

func testPredicate(t *testing.T, fn func(string) bool, tests map[string]bool) {
	for input, want := range tests {
		res := fn(input)
		if res != want {
			t.Errorf("%v: got %v, want %v", input, res, want)
		}
	}
}

func TestCommitLink(t *testing.T) {
	type Test struct {
		URL        string
		Hash       string
		CommitLink string
	}
	tests := []Test{
		{
			"https://github.com/google/syzkaller",
			"76dd003f1b102b791d8b342a1f92a6486ff56a1e",
			"https://github.com/google/syzkaller/commit/76dd003f1b102b791d8b342a1f92a6486ff56a1e",
		},
		{
			"https://github.com/google/syzkaller",
			"master",
			"https://github.com/google/syzkaller/commit/master",
		},
		{
			"https://github.com/google/syzkaller.git",
			"76dd003f1b",
			"https://github.com/google/syzkaller/commit/76dd003f1b",
		},
		{
			"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
			"8fe28cb58bcb",
			"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=8fe28cb58bcb",
		},
		{
			"git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
			"8fe28cb58b",
			"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=8fe28cb58b",
		},

		{
			"https://android.googlesource.com/kernel/common",
			"d0c3914ffbe4c00f0a131bae83f811d5606699bc",
			"https://android.googlesource.com/kernel/common/+/d0c3914ffbe4c00f0a131bae83f811d5606699bc^!",
		},
		{
			"https://gvisor.googlesource.com/gvisor",
			"5301cbf8430e5436211bc142c0886d8c11cc71ab",
			"https://gvisor.googlesource.com/gvisor/+/5301cbf8430e5436211bc142c0886d8c11cc71ab^!",
		},
		{
			"https://fuchsia.googlesource.com",
			"13ee3dc5e4c46bf127977ad28645c47442ec517d",
			"https://fuchsia.googlesource.com/fuchsia/+/13ee3dc5e4c46bf127977ad28645c47442ec517d^!",
		},
		{
			"git://git.cmpxchg.org/linux-mmots.git",
			"8fe28cb58b",
			"",
		},
		{
			"",
			"8fe28cb58b",
			"",
		},
		{
			"https://android.googlesource.com/kernel/common",
			"",
			"",
		},
		{
			"https://linux.googlesource.com/linux/kernel/git/torvalds/linux",
			"a40f7c63275979a11b7c146a83aa08d91c7d3ae8",
			"https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/a40f7c63275979a11b7c146a83aa08d91c7d3ae8^!",
		},
		{
			"https://linux.googlesource.com/linux/kernel/git/torvalds/linux",
			"refs/changes/36/8736/3",
			"https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/refs/changes/36/8736/3^!",
		},
		{
			"git://git.kernel.dk/linux-block",
			"c9387501192c24c14e5a97f97bc1f60cdd071a29",
			"https://git.kernel.dk/cgit/linux-block/commit/?id=c9387501192c24c14e5a97f97bc1f60cdd071a29",
		},
		{
			"git://git.kernel.dk/linux-block",
			"syzbot-test",
			"https://git.kernel.dk/cgit/linux-block/commit/?id=syzbot-test",
		},
		{
			"git://git.breakpoint.cc/fw/net-next.git",
			"06690d5c6466b604f674477b522a809673c17eff",
			"https://git.breakpoint.cc/cgit/fw/net-next.git/commit/?id=06690d5c6466b604f674477b522a809673c17eff",
		},
		{
			"git@github.com:torvalds/linux.git",
			"ccd1cdca5cd433c8a5dff78b69a79b31d9b77ee1",
			"https://github.com/torvalds/linux/commit/ccd1cdca5cd433c8a5dff78b69a79b31d9b77ee1",
		},
	}
	for _, test := range tests {
		link := CommitLink(test.URL, test.Hash)
		if link != test.CommitLink {
			t.Errorf("URL: %v\nhash: %v\nwant: %v\ngot:  %v", test.URL, test.Hash, test.CommitLink, link)
		}
	}
}

func TestFileLink(t *testing.T) {
	type Test struct {
		URL      string
		Hash     string
		File     string
		Line     int
		FileLink string
	}
	tests := []Test{
		{
			"https://github.com/google/syzkaller",
			"76dd003f1b102b791d8b342a1f92a6486ff56a1e",
			"Makefile",
			42,
			"https://github.com/google/syzkaller/blob/76dd003f1b102b791d8b342a1f92a6486ff56a1e/Makefile#L42",
		},
		{
			"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git",
			"8fe28cb58bcb",
			"Makefile",
			42,
			"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Makefile?id=8fe28cb58bcb#n42",
		},
		{
			"https://android.googlesource.com/kernel/common",
			"d0c3914ffbe4c00f0a131bae83f811d5606699bc",
			"Makefile",
			42,
			"https://android.googlesource.com/kernel/common/+/d0c3914ffbe4c00f0a131bae83f811d5606699bc/Makefile#42",
		},
		{
			"git@github.com:torvalds/linux.git",
			"ccd1cdca5cd433c8a5dff78b69a79b31d9b77ee1",
			"Makefile",
			42,
			"https://github.com/torvalds/linux/blob/ccd1cdca5cd433c8a5dff78b69a79b31d9b77ee1/Makefile#L42",
		},
	}
	for _, test := range tests {
		link := FileLink(test.URL, test.Hash, test.File, test.Line)
		if link != test.FileLink {
			t.Errorf("test: %+v\ngot:  %v", test, link)
		}
	}
}

func TestParseMaintainersLinux(t *testing.T) {
	type Test struct {
		Input string
		Want  Recipients
	}
	tests := []Test{
		{
			"",
			Recipients(nil),
		},
		{
			`
Foo Bar <a@email.com> (maintainer:KERNEL)
Foo Bar<b@email.com> (reviewer:KERNEL)
<somelist@list.com> (open list:FOO)
"Supporter Foo (Company)" <c@email.com> (supporter:KERNEL)
linux-kernel@vger.kernel.org (open list)
linux-input@vger.kernel.org (open list:INPUT (KEYBOARD, MOUSE, JOYSTICK, TOUCHSCREEN)...)
		`,
			Recipients{
				{mail.Address{Name: "Foo Bar", Address: "a@email.com"}, To},
				{mail.Address{Name: "Foo Bar", Address: "b@email.com"}, Cc},
				{mail.Address{Name: "Supporter Foo (Company)", Address: "c@email.com"}, To},
				{mail.Address{Name: "", Address: "linux-input@vger.kernel.org"}, To},
				{mail.Address{Name: "", Address: "linux-kernel@vger.kernel.org"}, Cc},
				{mail.Address{Name: "", Address: "somelist@list.com"}, To},
			},
		},
		{
			`
Foo Bar <a@email.com> (maintainer:KERNEL)
Foo Bar<b@email.com> (reviewer:KERNEL)
"Supporter Foo" <c@email.com> (supporter:KERNEL)
linux-kernel@vger.kernel.org (open list)
			`,
			Recipients{
				{mail.Address{Name: "Foo Bar", Address: "a@email.com"}, To},
				{mail.Address{Name: "Foo Bar", Address: "b@email.com"}, Cc},
				{mail.Address{Name: "Supporter Foo", Address: "c@email.com"}, To},
				{mail.Address{Name: "", Address: "linux-kernel@vger.kernel.org"}, To},
			},
		},
		{
			`
scripts/get_maintainer.pl: file 'mm/shmem.c' not found in version control
Hugh Dickins <hughd@google.com> (maintainer:MEMORY MANAGEMENT - SHARED MEMORY (SHMEM/TMPFS/...)
David Hildenbrand <david@kernel.org> (maintainer:MEMORY MANAGEMENT - SHARED MEMORY (SHMEM/TMPFS/...,commits:1/2=50%)
Baolin Wang <baolin.wang@linux.alibaba.com> (reviewer:MEMORY MANAGEMENT - SHARED MEMORY (SHMEM/TMPFS/...)
Andrew Morton <akpm@linux-foundation.org> (maintainer:MEMORY MANAGEMENT)
"Supporter Foo (Company)" <c@email.com> (supporter:SOME LONG SUBSYSTEM (WITH UNCLOSED...)
linux-mm@kvack.org (open list:MEMORY MANAGEMENT - SHARED MEMORY (SHMEM/TMPFS/...)
linux-kernel@vger.kernel.org (open list)
No Role <d@email.com>
bare@email.com
			`,
			Recipients{
				{mail.Address{Name: "Andrew Morton", Address: "akpm@linux-foundation.org"}, To},
				{mail.Address{Name: "Baolin Wang", Address: "baolin.wang@linux.alibaba.com"}, Cc},
				{mail.Address{Name: "", Address: "bare@email.com"}, Cc},
				{mail.Address{Name: "Supporter Foo (Company)", Address: "c@email.com"}, To},
				{mail.Address{Name: "No Role", Address: "d@email.com"}, Cc},
				{mail.Address{Name: "David Hildenbrand", Address: "david@kernel.org"}, To},
				{mail.Address{Name: "Hugh Dickins", Address: "hughd@google.com"}, To},
				{mail.Address{Name: "", Address: "linux-kernel@vger.kernel.org"}, Cc},
				{mail.Address{Name: "", Address: "linux-mm@kvack.org"}, To},
			},
		},
	}
	for i, test := range tests {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			require.Equal(t, test.Want, ParseMaintainersLinux([]byte(test.Input)), test.Input)
		})
	}
}

func TestRunFuchsiaHTTPProxy(t *testing.T) {
	osutil.RequireSandbox(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, "host-loopback")
	}))
	defer srv.Close()

	workDir := osutil.SandboxTempDir(t)
	hiddenDir := osutil.SandboxTempDir(t)
	hiddenFile := filepath.Join(hiddenDir, "secret")
	osutil.WriteSandboxFile(t, hiddenFile, []byte("secret"))
	require.NoError(t, osutil.SandboxChown(workDir, hiddenDir))

	// runFuchsia must run in an isolated network namespace with HTTP_PROXY/HTTPS_PROXY set,
	// hide host paths outside workDir, and allow writing inside workDir.
	out, err := runFuchsia(workDir, "sh", "-c", fmt.Sprintf(
		`test -n "$HTTP_PROXY" && test -n "$HTTPS_PROXY" && ! test -e %q && touch %q/ok && printf '%%s' "$HTTP_PROXY"`,
		hiddenFile, workDir))
	require.NoError(t, err, "output: %s", out)
	assert.True(t, strings.HasPrefix(string(out), "http://127.0.0.1:"), "HTTP_PROXY=%q", string(out))
	assert.FileExists(t, filepath.Join(workDir, "ok"))

	// Host loopback endpoints must be rejected by the filtered HTTP proxy.
	out, err = runFuchsia(workDir, "curl", "-fsS", srv.URL)
	require.Error(t, err, "loopback access unexpectedly succeeded: %s", out)
	assert.Zero(t, hits.Load())
}
