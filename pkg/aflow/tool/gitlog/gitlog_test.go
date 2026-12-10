// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package gitlog

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitShow(t *testing.T) {
	t.Parallel()
	tmpDir := osutil.SandboxTempDir(t)
	repoDir := filepath.Join(tmpDir, "repo", "linux")
	repo := vcs.MakeTestRepo(t, repoDir)
	c1 := repo.CommitChangeset("initial commit", vcs.FileContent{
		File: "foo.c",
		Content: `
void foo() {
	// BUG HERE
}
`,
	})

	// Test git-show.
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: c1.Hash},
		func(res showResult) {
			expected := fmt.Sprintf(`(?s)^commit %s
Author: Test Syzkaller <test@syzkaller\.com>
Date:   .*

    initial commit

diff --git a/foo\.c b/foo\.c
.*
\+void foo\(\) {
\+	// BUG HERE
\+}`, c1.Hash)
			assert.Regexp(t, expected, res.Output)
		},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-show with non-existing commit.
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: "0123456789abcdef0123456789abcdef01234567"},
		showResult{},
		`git show failed: commit 0123456789abcdef0123456789abcdef01234567 does not exist`,
		aflow.TestWorkdir(tmpDir))

	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: "0123456789abcdef0123456789abcdef01234567:missing.c"},
		showResult{},
		`git show failed: commit 0123456789abcdef0123456789abcdef01234567 does not exist`,
		aflow.TestWorkdir(tmpDir))

	// Test git-show with non-existing file.
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: c1.Hash + ":missing.c"},
		showResult{},
		fmt.Sprintf(`file "missing.c" is not present on commit "%s"`, c1.Hash),
		aflow.TestWorkdir(tmpDir))

	// Test git-show defaults to HEAD.
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{},
		func(res showResult) {
			assert.Contains(t, res.Output, "initial commit")
			assert.Contains(t, res.Output, "+void foo() {")
		},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-show with Stat=true.
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Stat: true},
		func(res showResult) {
			assert.Contains(t, res.Output, "initial commit")
			assert.Contains(t, res.Output, "foo.c | 4 ++++")
		},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-show with File filter.
	c2 := repo.CommitChangeset("second commit",
		vcs.FileContent{File: "foo.c", Content: "void foo() { int x = 1; }\n"},
		vcs.FileContent{File: "bar.c", Content: "void bar() {}\n"},
	)
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: c2.Hash, File: "bar.c"},
		func(res showResult) {
			assert.Contains(t, res.Output, "second commit")
			assert.Contains(t, res.Output, "+void bar() {}")
			assert.NotContains(t, res.Output, "int x = 1;")
		},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-show with :file syntax (defaults commit to HEAD).
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: ":foo.c"},
		func(res showResult) {
			assert.Contains(t, res.Output, "void foo() { int x = 1; }")
		},
		"", aflow.TestWorkdir(tmpDir))

	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: ":missing.c"},
		showResult{},
		`file "missing.c" is not present on commit "HEAD"`,
		aflow.TestWorkdir(tmpDir))

	// Test git-show with invalid file path causing ls-tree to fail.
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: c1.Hash + "::(invalid"},
		showResult{},
		`git show failed: fatal: Invalid pathspec magic 'invalid' in ':(invalid'`,
		aflow.TestWorkdir(tmpDir))

	// Test git-show rejects attempts to smuggle command line options into Commit.
	// Such values both abort the flow with a git usage error and can write arbitrary files.
	outFile := filepath.Join(tmpDir, "must-not-exist")
	for _, commit := range []string{
		"--git-dir=/app/workdir/repo/linux/.git HEAD",
		"--output=" + outFile,
		" --output=" + outFile,
		"HEAD --output=" + outFile,
	} {
		aflow.TestTool(t, ToolShow,
			state{KernelSrc: repoDir},
			showArgs{Commit: commit},
			showResult{},
			fmt.Sprintf("invalid Commit %q: it must be a git revision"+
				" (e.g. 'HEAD', 'v6.12' or a commit hash), not a command line option", commit),
			aflow.TestWorkdir(tmpDir))
	}
	require.NoFileExists(t, outFile)

	// A revision with an interior dash is allowed by the format check and fails cleanly in git.
	aflow.TestTool(t, ToolShow,
		state{KernelSrc: repoDir},
		showArgs{Commit: "v6.12-rc1"},
		showResult{},
		"git show failed: commit v6.12-rc1 does not exist",
		aflow.TestWorkdir(tmpDir))

	// Valid revisions must keep working.
	for _, commit := range []string{"HEAD", "HEAD^", "HEAD~1", "HEAD^{commit}"} {
		aflow.TestTool(t, ToolShow,
			state{KernelSrc: repoDir},
			showArgs{Commit: commit},
			func(res showResult) {
				assert.Contains(t, res.Output, "commit")
			},
			"", aflow.TestWorkdir(tmpDir))
	}
}

func TestGitBlame(t *testing.T) {
	t.Parallel()
	tmpDir := osutil.SandboxTempDir(t)
	repoDir := filepath.Join(tmpDir, "repo", "linux")
	repo := vcs.MakeTestRepo(t, repoDir)
	c1 := repo.CommitChangeset("initial commit", vcs.FileContent{
		File: "foo.c",
		Content: `
void foo() {
	// BUG HERE
}
`,
	})
	c2 := repo.CommitChangeset("third commit", vcs.FileContent{
		File: "foo.c",
		Content: `
void foo() {
	// BUG HERE
	// fixed!
}
`,
	})

	// Test git-blame.
	aflow.TestTool(t, ToolBlame,
		state{KernelSrc: repoDir},
		blameArgs{File: "foo.c", Start: 3, End: 4},
		func(res blameResult) {
			expected := fmt.Sprintf(`(?m)^\^%s.* 3\) 	// BUG HERE
%s.* 4\) 	// fixed!
$`, c1.Hash[:12], c2.Hash[:12])
			assert.Regexp(t, expected, res.Output)
		},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-blame with non-existent file.
	aflow.TestTool(t, ToolBlame,
		state{KernelSrc: repoDir},
		blameArgs{File: "non_existing.c", Start: 1, End: 1},
		blameResult{},
		"git blame failed: fatal: no such path non_existing.c in HEAD",
		aflow.TestWorkdir(tmpDir))

	// Test git-blame out of bounds line range.
	aflow.TestTool(t, ToolBlame,
		state{KernelSrc: repoDir},
		blameArgs{File: "foo.c", Start: 1000, End: 1001},
		blameResult{},
		"git blame failed: fatal: file foo.c has only 5 lines",
		aflow.TestWorkdir(tmpDir))
}

func TestGitLog(t *testing.T) {
	t.Parallel()
	tmpDir := osutil.SandboxTempDir(t)
	repoDir := filepath.Join(tmpDir, "repo", "linux")
	repo := vcs.MakeTestRepo(t, repoDir)
	c1 := repo.CommitChangeset("initial commit", vcs.FileContent{
		File: "foo.c",
		Content: `
void foo() {
	// BUG HERE
}
`,
	})
	c2 := repo.CommitChangeset("second commit", vcs.FileContent{
		File: "bar.c",
		Content: `
void bar() {
	foo();
}
`,
	})
	c3 := repo.CommitChangeset("third commit", vcs.FileContent{
		File: "foo.c",
		Content: `
void foo() {
	// BUG HERE
	// fixed!
}
`,
	})

	// Test git-log message search.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"commit"}},
		logResult{Output: fmt.Sprintf("%s third commit\n%s second commit\n%s initial commit\n",
			c3.Hash[:12], c2.Hash[:12], c1.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log multiple message regexps.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"third", "commit"}},
		logResult{Output: fmt.Sprintf("%s third commit\n", c3.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log message search case-insensitive.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"COMMIT"}},
		logResult{Output: fmt.Sprintf("%s third commit\n%s second commit\n%s initial commit\n",
			c3.Hash[:12], c2.Hash[:12], c1.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log code search (-G).
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{CodeRegexp: "fixed"},
		logResult{Output: fmt.Sprintf("%s third commit\n", c3.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log symbol search (-L).
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{SymbolName: "foo", SourcePath: "foo.c"},
		logResult{Output: fmt.Sprintf("%s third commit\n%s initial commit\n", c3.Hash[:12], c1.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log path prefix.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{PathPrefix: "foo.c"},
		logResult{Output: fmt.Sprintf("%s third commit\n%s initial commit\n", c3.Hash[:12], c1.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log no matches.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"non-existing"}},
		logResult{},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log code search (-G) no matches.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{CodeRegexp: "non-existing"},
		logResult{},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log error: missing SourcePath for symbol search.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{SymbolName: "foo"},
		logResult{},
		"SourcePath is required when SymbolName is set", aflow.TestWorkdir(tmpDir))

	// Test git-log error: SymbolName and PathPrefix conflict.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{SymbolName: "foo", SourcePath: "foo.c", PathPrefix: "foo.c"},
		logResult{},
		"SymbolName and PathPrefix cannot be used together", aflow.TestWorkdir(tmpDir))

	// Test git-log error: no filters provided.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{},
		logResult{},
		"at least one of CodeRegexp, SymbolName, MessageRegexps, or PathPrefix must be set",
		aflow.TestWorkdir(tmpDir))

	// Test git-log error: symbol not found.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{SymbolName: "non_existing_symbol", SourcePath: "foo.c"},
		logResult{},
		"git log failed: fatal: -L parameter 'non_existing_symbol' starting at line 1: no match",
		aflow.TestWorkdir(tmpDir))

	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{CodeRegexp: `foo\(`, SourcePath: "foo.c"},
		logResult{Output: fmt.Sprintf("%s second commit\n%s initial commit\n",
			c2.Hash[:12], c1.Hash[:12])},
		``,
		aflow.TestWorkdir(tmpDir))

	// Bad grep expression.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{CodeRegexp: `foo(`, SourcePath: "foo.c"},
		logResult{},
		`git log failed: fatal: invalid regex: `,
		aflow.TestErrorPrefix(), aflow.TestWorkdir(tmpDir))

	// Test git-log with valid Since parameter.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"commit"}, Since: "3 years"},
		logResult{Output: fmt.Sprintf("%s third commit\n%s second commit\n%s initial commit\n",
			c3.Hash[:12], c2.Hash[:12], c1.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"commit"}, Since: "1 day"},
		logResult{Output: fmt.Sprintf("%s third commit\n%s second commit\n%s initial commit\n",
			c3.Hash[:12], c2.Hash[:12], c1.Hash[:12])},
		"", aflow.TestWorkdir(tmpDir))

	// Test git-log with invalid Since parameter.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"commit"}, Since: "yesterday"},
		logResult{},
		"invalid Since parameter format, must be like '3 years', '1 month', '5 days'",
		aflow.TestWorkdir(tmpDir))

	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"commit"}, Since: "3 decades"},
		logResult{},
		"invalid Since parameter format, must be like '3 years', '1 month', '5 days'",
		aflow.TestWorkdir(tmpDir))

	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"commit"}, Since: "some years"},
		logResult{},
		"invalid Since parameter format, must be like '3 years', '1 month', '5 days'",
		aflow.TestWorkdir(tmpDir))

	// Option-like CodeRegexp and MessageRegexps must be treated as patterns, not git options.
	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{CodeRegexp: "--help"},
		logResult{Output: ""},
		"", aflow.TestWorkdir(tmpDir))

	aflow.TestTool(t, ToolLog,
		state{KernelSrc: repoDir},
		logArgs{MessageRegexps: []string{"--help"}},
		logResult{Output: ""},
		"", aflow.TestWorkdir(tmpDir))
}

func TestGitSandbox(t *testing.T) {
	osutil.RequireSandbox(t)
	repo := vcs.MakeTestRepo(t, osutil.SandboxTempDir(t))
	cfg := filepath.Join(repo.Dir, ".git", "config")
	require.NoError(t, os.Chown(cfg, 0, 0))
	require.NoError(t, os.Chmod(cfg, 0600))
	for _, tc := range []struct {
		tool aflow.Tool
		args map[string]any
	}{
		{ToolShow, map[string]any{}},
		{ToolBlame, map[string]any{"File": "foo.c", "Start": 1, "End": 1}},
		{ToolLog, map[string]any{"MessageRegexps": []any{"commit"}}},
	} {
		_, err := aflow.TestToolRun(tc.tool, map[string]any{"KernelSrc": repo.Dir}, tc.args)
		require.Error(t, err)
		assert.Contains(t, osutil.VerboseMessage(err), "Permission denied")
	}
}
