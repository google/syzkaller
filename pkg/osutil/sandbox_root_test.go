// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package osutil

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// makeSandboxRoot creates a test dir with a secret file, and a SandboxRoot dir inside of it
// with symlinks escaping to the secret file and the outer dir.
func makeSandboxRoot(t *testing.T) (root *SandboxRoot, rootDir, secretFile string) {
	outerDir := t.TempDir()
	secretFile = filepath.Join(outerDir, "secret.txt")
	require.NoError(t, WriteFile(secretFile, []byte("secret")))
	rootDir = filepath.Join(outerDir, "root")
	require.NoError(t, MkdirAll(rootDir))
	require.NoError(t, os.Symlink(secretFile, filepath.Join(rootDir, "escape.txt")))
	require.NoError(t, os.Symlink(outerDir, filepath.Join(rootDir, "escapedir")))
	root, err := OpenSandboxRoot(rootDir)
	require.NoError(t, err)
	t.Cleanup(func() { root.Close() })
	return root, rootDir, secretFile
}

func TestSandboxRootCopyFileTo(t *testing.T) {
	root, rootDir, _ := makeSandboxRoot(t)
	okFile := filepath.Join(rootDir, "ok.txt")
	require.NoError(t, WriteFile(okFile, []byte("ok")))
	require.NoError(t, os.Chmod(okFile, 0755))
	require.NoError(t, os.Symlink("ok.txt", filepath.Join(rootDir, "link.txt")))

	dst := filepath.Join(t.TempDir(), "dst")
	for _, p := range []string{"ok.txt", "link.txt"} {
		require.NoError(t, os.RemoveAll(dst))
		require.NoError(t, root.CopyFileTo(p, dst), p)
		data, err := os.ReadFile(dst)
		require.NoError(t, err)
		assert.Equal(t, []byte("ok"), data, p)
		stat, err := os.Lstat(dst)
		require.NoError(t, err)
		assert.Zero(t, stat.Mode()&0111, p)
	}

	require.NoError(t, os.RemoveAll(dst))
	for _, p := range []string{"../secret.txt", "escape.txt", "escapedir/secret.txt", "."} {
		require.Error(t, root.CopyFileTo(p, dst), p)
		assert.NoFileExists(t, dst, p)
	}
}

func TestSandboxRootWriteFile(t *testing.T) {
	root, rootDir, secretFile := makeSandboxRoot(t)
	require.NoError(t, WriteFile(filepath.Join(rootDir, "existing.txt"), []byte("old")))
	require.NoError(t, os.Symlink(secretFile, filepath.Join(rootDir, "symlink.txt")))
	require.NoError(t, os.Link(secretFile, filepath.Join(rootDir, "hardlink.txt")))

	// Links must be replaced with regular files rather than written through.
	files := []string{"new.txt", "existing.txt", "symlink.txt", "hardlink.txt", "escape.txt"}
	for _, p := range files {
		require.NoError(t, root.WriteFile(p, []byte("new")), p)
		stat, err := os.Lstat(filepath.Join(rootDir, p))
		require.NoError(t, err)
		assert.True(t, stat.Mode().IsRegular(), p)
		data, err := os.ReadFile(filepath.Join(rootDir, p))
		require.NoError(t, err)
		assert.Equal(t, []byte("new"), data, p)
	}

	for _, p := range []string{"../escape.txt", "escapedir/escape.txt"} {
		require.Error(t, root.WriteFile(p, []byte("new")), p)
	}
	assert.NoFileExists(t, filepath.Join(filepath.Dir(rootDir), "escape.txt"))

	data, err := os.ReadFile(secretFile)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret"), data)

	// No temporary files must be left behind.
	entries, err := os.ReadDir(rootDir)
	require.NoError(t, err)
	assert.Len(t, entries, len(files)+1)
}

func TestSandboxRootWriteFileRejectsIntermediateSymlinks(t *testing.T) {
	root, rootDir, _ := makeSandboxRoot(t)
	protectedDir := filepath.Join(rootDir, "protected")
	require.NoError(t, MkdirAll(protectedDir))
	require.NoError(t, os.Symlink("protected", filepath.Join(rootDir, "alias")))

	err := root.WriteFile(filepath.Join("alias", "target.txt"), []byte("data"))
	require.Error(t, err)
	assert.ErrorIs(t, err, syscall.ELOOP)
	assert.NotErrorIs(t, err, fs.ErrNotExist)
	assert.NoFileExists(t, filepath.Join(protectedDir, "target.txt"))

	// Reject interior ".." and directory-like paths instead of lexically cleaning them away.
	for _, p := range []string{"alias/../target.txt", "dir/", "dir/.", "."} {
		err = root.WriteFile(p, []byte("data"))
		require.ErrorIs(t, err, fs.ErrInvalid, p)
	}
	assert.NoFileExists(t, filepath.Join(rootDir, "target.txt"))
	assert.NoFileExists(t, filepath.Join(rootDir, "dir"))

	// Missing intermediate directory must still return fs.ErrNotExist.
	err = root.WriteFile(filepath.Join("missing", "target.txt"), []byte("data"))
	require.ErrorIs(t, err, fs.ErrNotExist)

	// Regular intermediate directories must succeed.
	realDir := filepath.Join(rootDir, "real", "nested")
	require.NoError(t, MkdirAll(realDir))
	require.NoError(t, root.WriteFile(filepath.Join("real", "nested", "ok.txt"), []byte("ok")))
	data, err := os.ReadFile(filepath.Join(realDir, "ok.txt"))
	require.NoError(t, err)
	assert.Equal(t, []byte("ok"), data)
}

func TestSandboxRootSizeLimits(t *testing.T) {
	root, rootDir, _ := makeSandboxRoot(t)
	require.NoError(t, WriteFile(filepath.Join(rootDir, "small.txt"), []byte("12345")))
	require.NoError(t, WriteFile(filepath.Join(rootDir, "large.txt"), []byte("1234567890")))

	data, err := root.readFile("small.txt", 6)
	require.NoError(t, err)
	assert.Equal(t, []byte("12345"), data)

	_, err = root.readFile("large.txt", 6)
	require.Error(t, err)

	dst := filepath.Join(t.TempDir(), "dst")
	require.NoError(t, root.copyFileTo("small.txt", dst, 6))
	require.NoError(t, os.Remove(dst))
	require.Error(t, root.copyFileTo("large.txt", dst, 6))
	assert.NoFileExists(t, dst)
}

func TestSandboxRootOpen(t *testing.T) {
	root, rootDir, _ := makeSandboxRoot(t)
	require.NoError(t, WriteFile(filepath.Join(rootDir, "ok.txt"), []byte("hello")))

	f, err := root.Open("ok.txt")
	require.NoError(t, err)
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	assert.Equal(t, []byte("hello"), data)

	for _, p := range []string{"../secret.txt", "escape.txt", "escapedir/secret.txt", "."} {
		_, err := root.Open(p)
		require.Error(t, err, p)
	}
}

func TestSandboxRootMkdirAll(t *testing.T) {
	root, rootDir, _ := makeSandboxRoot(t)
	protectedDir := filepath.Join(rootDir, "protected")
	require.NoError(t, MkdirAll(protectedDir))
	require.NoError(t, os.Symlink("protected", filepath.Join(rootDir, "alias")))

	require.NoError(t, root.MkdirAll(filepath.Join("a", "b", "c")))
	info, err := os.Lstat(filepath.Join(rootDir, "a", "b", "c"))
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	// Calling MkdirAll on "." or an existing directory is a no-op.
	require.NoError(t, root.MkdirAll("."))
	require.NoError(t, root.MkdirAll(filepath.Join("a", "b", "c")))

	// Reject interior ".." rather than cleaning it away.
	require.ErrorIs(t, root.MkdirAll("alias/../sub"), fs.ErrInvalid)
	assert.NoDirExists(t, filepath.Join(rootDir, "sub"))

	// Symlink components inside or escaping the root must be rejected.
	for _, p := range []string{"alias", filepath.Join("alias", "sub"), "escapedir", filepath.Join("escapedir", "sub")} {
		err := root.MkdirAll(p)
		require.Error(t, err, p)
		assert.ErrorIs(t, err, syscall.ELOOP, p)
	}
	assert.NoDirExists(t, filepath.Join(protectedDir, "sub"))
}
