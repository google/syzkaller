// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package covermerger

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

func TestMonoRepoGetFileVersions(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote1 := vcs.MakeTestRepo(t, filepath.Join(baseDir, "remote1"))
	c1 := remote1.CommitChangeset("first",
		vcs.FileContent{File: "a.c", Content: "int a = 1;\n"},
	)
	c2 := remote1.CommitChangeset("second",
		vcs.FileContent{File: "a.c", Content: "int a = 2;\n"},
		vcs.FileContent{File: "only_c2.c", Content: "int b = 2;\n"},
	)

	remote2 := vcs.MakeTestRepo(t, filepath.Join(baseDir, "remote2"))
	c3 := remote2.CommitChangeset("other repo",
		vcs.FileContent{File: "a.c", Content: "int a = 3;\n"},
	)

	workdir := osutil.SandboxTempDir(t)
	provider := MakeMonoRepo(workdir)
	closer, ok := provider.(io.Closer)
	require.True(t, ok)
	defer closer.Close()

	rc1 := RepoCommit{Repo: remote1.Dir, Commit: c1.Hash}
	rc2 := RepoCommit{Repo: remote1.Dir, Commit: c2.Hash}
	rc3 := RepoCommit{Repo: remote2.Dir, Commit: c3.Hash}

	fvs, err := provider.GetFileVersions("a.c", rc1, rc2)
	require.NoError(t, err)
	require.Equal(t, FileVersions{
		rc1: "int a = 1;\n",
		rc2: "int a = 2;\n",
	}, fvs)

	// Missing file in one commit is skipped while existing versions are returned.
	fvs, err = provider.GetFileVersions("only_c2.c", rc1, rc2)
	require.NoError(t, err)
	require.Equal(t, FileVersions{
		rc2: "int b = 2;\n",
	}, fvs)

	// Escaping relative paths are treated as missing without breaking pooled readers.
	fvs, err = provider.GetFileVersions("../out_of_tree.c", rc1, rc2)
	require.NoError(t, err)
	require.Empty(t, fvs)

	// Exercise the reader pool concurrently.
	var eg errgroup.Group
	for range 8 {
		eg.Go(func() error {
			for range 10 {
				got, err := provider.GetFileVersions("a.c", rc1, rc2)
				if err != nil {
					return err
				}
				if got[rc1] != "int a = 1;\n" || got[rc2] != "int a = 2;\n" {
					return fmt.Errorf("unexpected file versions: %+v", got)
				}
			}
			return nil
		})
	}
	require.NoError(t, eg.Wait())

	// Fetching a commit from a second remote resets pooled readers and sees the new object.
	fvs, err = provider.GetFileVersions("a.c", rc2, rc3)
	require.NoError(t, err)
	require.Equal(t, FileVersions{
		rc2: "int a = 2;\n",
		rc3: "int a = 3;\n",
	}, fvs)

	require.NoError(t, closer.Close())

	// Calling GetFileVersions after Close returns an error.
	_, err = provider.GetFileVersions("a.c", rc1)
	require.Error(t, err)
}

func TestMonoRepoGetFileVersionsError(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote := vcs.MakeTestRepo(t, filepath.Join(baseDir, "remote"))
	c1 := remote.CommitChangeset("first",
		vcs.FileContent{File: "a.c", Content: "int a = 1;\n"},
	)

	workdir := osutil.SandboxTempDir(t)
	provider := MakeMonoRepo(workdir)
	mr := provider.(*monoRepo)
	defer mr.Close()

	rc1 := RepoCommit{Repo: remote.Dir, Commit: c1.Hash}
	fvs, err := provider.GetFileVersions("a.c", rc1)
	require.NoError(t, err)
	require.Equal(t, FileVersions{rc1: "int a = 1;\n"}, fvs)

	// Invalid file spec must return an error rather than being swallowed as missing.
	_, err = provider.GetFileVersions("bad\npath.c", rc1)
	require.Error(t, err)

	// Corrupt the local repo so git cat-file fails; the error must be propagated.
	mr.mu.Lock()
	require.NoError(t, mr.closeReaders())
	mr.mu.Unlock()
	require.NoError(t, os.RemoveAll(filepath.Join(workdir, "repos", "linux_kernels", ".git")))

	_, err = provider.GetFileVersions("a.c", rc1)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a git repository")
}

func TestMonoRepoUnreachableBaseFails(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote := vcs.MakeTestRepo(t, filepath.Join(baseDir, "remote"))
	c1 := remote.CommitChangeset("first",
		vcs.FileContent{File: "a.c", Content: "int a = 1;\n"},
	)

	workdir := osutil.SandboxTempDir(t)
	provider := MakeMonoRepo(workdir)
	defer provider.(io.Closer).Close()

	csvData := fmt.Sprintf("%ssamp_time,1,360,arch,b1,ci-mock,%s,master,%s,a.c,func1,1,0,1,-1,1,true,1\n",
		testCSVHeader, remote.Dir, c1.Hash)
	cfg := &Config{
		Jobs: 1,
		Base: RepoCommit{
			Repo:   filepath.Join(baseDir, "nonexistent-repo"),
			Commit: "0000000000000000000000000000000000000000",
		},
		FileVersProvider: provider,
	}
	results := make(chan *FileMergeResult, 1)
	err := MergeCSVData(context.Background(), cfg, strings.NewReader(csvData), results)
	require.Error(t, err)
	require.Contains(t, err.Error(), "ensure base commit")
}

func TestMonoRepoReinitClearsCache(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote1 := vcs.MakeTestRepo(t, filepath.Join(baseDir, "remote1"))
	c1 := remote1.CommitChangeset("first",
		vcs.FileContent{File: "a.c", Content: "int a = 1;\n"},
	)

	remote2 := vcs.MakeTestRepo(t, filepath.Join(baseDir, "remote2"))
	c2 := remote2.CommitChangeset("second",
		vcs.FileContent{File: "a.c", Content: "int a = 2;\n"},
	)

	workdir := osutil.SandboxTempDir(t)
	provider := MakeMonoRepo(workdir)
	defer provider.(io.Closer).Close()

	rc1 := RepoCommit{Repo: remote1.Dir, Commit: c1.Hash}
	rc2 := RepoCommit{Repo: remote2.Dir, Commit: c2.Hash}

	// Populate local repo and cache with rc1.
	fvs, err := provider.GetFileVersions("a.c", rc1)
	require.NoError(t, err)
	require.Equal(t, FileVersions{rc1: "int a = 1;\n"}, fvs)

	// Force git.repair() -> git.initRepo() on the next fetch via a stale index.lock.
	lockFile := filepath.Join(workdir, "repos", "linux_kernels", ".git", "index.lock")
	osutil.WriteSandboxFile(t, lockFile, []byte("locked"))

	// Fetching rc2 wipes rc1 during initRepo; monoRepo must detect this, clear its stale cache,
	// and re-fetch rc1 instead of silently dropping it.
	fvs, err = provider.GetFileVersions("a.c", rc1, rc2)
	require.NoError(t, err)
	require.Equal(t, FileVersions{
		rc1: "int a = 1;\n",
		rc2: "int a = 2;\n",
	}, fvs)
}

func TestMonoRepoMissingHistoricalCommitSkipped(t *testing.T) {
	baseDir := osutil.SandboxTempDir(t)
	remote := vcs.MakeTestRepo(t, filepath.Join(baseDir, "remote"))
	c1 := remote.CommitChangeset("first",
		vcs.FileContent{File: "a.c", Content: "int a = 1;\n"},
	)

	workdir := osutil.SandboxTempDir(t)
	provider := MakeMonoRepo(workdir)
	defer provider.(io.Closer).Close()

	csvData := fmt.Sprintf("%s"+
		"samp_time,1,360,arch,b1,ci-mock,%s,master,%s,a.c,func1,1,0,1,-1,2,true,1\n"+
		"samp_time,1,360,arch,b2,ci-mock,%s,master,0000000000000000000000000000000000000000,a.c,func1,1,0,1,-1,5,true,1\n",
		testCSVHeader, remote.Dir, c1.Hash, filepath.Join(baseDir, "dead-remote"))
	cfg := &Config{
		Jobs:             1,
		Base:             RepoCommit{Repo: remote.Dir, Commit: c1.Hash},
		FileVersProvider: provider,
	}
	results := make(chan *FileMergeResult, 2)
	err := MergeCSVData(context.Background(), cfg, strings.NewReader(csvData), results)
	require.NoError(t, err)
	res := <-results
	require.True(t, res.FileExists)
	require.Equal(t, map[int]int64{1: 2}, res.HitCounts)
}
