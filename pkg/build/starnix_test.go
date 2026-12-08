// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStarnixBuildConfinesPaths(t *testing.T) {
	outer := t.TempDir()
	outsideDir := filepath.Join(outer, "outside")
	require.NoError(t, osutil.MkdirAll(outsideDir))

	// Case 1: symlinked local/ directory must be rejected before writing BUILD.gn.
	kernelDir := filepath.Join(outer, "kernel")
	outputDir := filepath.Join(outer, "out")
	require.NoError(t, osutil.MkdirAll(kernelDir))
	require.NoError(t, osutil.MkdirAll(filepath.Join(outputDir, "obj")))
	require.NoError(t, os.Symlink(outsideDir, filepath.Join(kernelDir, "local")))

	var st starnix
	_, err := st.build(Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		VMType:     targets.Starnix,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, syscall.ELOOP)
	assert.NoFileExists(t, filepath.Join(outsideDir, "BUILD.gn"))
}

func TestStarnixRelPathInKernelDir(t *testing.T) {
	outer := t.TempDir()
	kernelDir := filepath.Join(outer, "kernel")
	require.NoError(t, osutil.MkdirAll(kernelDir))

	rel, err := relPathInKernelDir(kernelDir, filepath.Join(kernelDir, "out", "x64", "fxfs.blk"))
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("out", "x64", "fxfs.blk"), rel)

	rel, err = relPathInKernelDir(kernelDir, "out/x64/fxfs.blk")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("out", "x64", "fxfs.blk"), rel)

	for _, bad := range []string{
		"",
		"/etc/passwd",
		filepath.Join(outer, "outside.img"),
		"../outside.img",
	} {
		_, err := relPathInKernelDir(kernelDir, bad)
		assert.Error(t, err, "path %q must be rejected", bad)
	}
}
