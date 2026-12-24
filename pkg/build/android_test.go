// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

//go:build linux

package build

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCopyModuleFiles(t *testing.T) {
	outerDir := t.TempDir()
	secretFile := filepath.Join(outerDir, "secret.ko")
	require.NoError(t, osutil.WriteFile(secretFile, []byte("secret")))
	rootDir := filepath.Join(outerDir, "root")
	outDir := filepath.Join(rootDir, "out", "sub")
	require.NoError(t, osutil.MkdirAll(outDir))
	require.NoError(t, osutil.WriteFile(filepath.Join(outDir, "real.ko"), []byte("module")))
	root, err := osutil.OpenSandboxRoot(rootDir)
	require.NoError(t, err)
	defer root.Close()

	dstDir := t.TempDir()
	require.NoError(t, copyModuleFiles(root, "out", dstDir))
	data, err := os.ReadFile(filepath.Join(dstDir, "real.ko"))
	require.NoError(t, err)
	assert.Equal(t, []byte("module"), data)

	// A module symlinked out of the build dir must not be copied out of it.
	require.NoError(t, os.Symlink(secretFile, filepath.Join(outDir, "escape.ko")))
	dstDir = t.TempDir()
	assert.Error(t, copyModuleFiles(root, "out", dstDir))
	assert.NoFileExists(t, filepath.Join(dstDir, "escape.ko"))
}
