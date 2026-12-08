// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/require"
)

func TestShellBuild(t *testing.T) {
	kernelDir := osutil.SandboxTempDir(t)
	outputDir := filepath.Join(osutil.SandboxTempDir(t), "out")
	require.NoError(t, osutil.SandboxChown(kernelDir))

	script := filepath.Join(kernelDir, "build.sh")
	err := osutil.WriteExecFile(script, []byte(`#!/bin/sh
echo $SYZ_BUILD_ACTION > action
mkdir -p $SYZ_OUTPUT_DIR/obj
touch $SYZ_OUTPUT_DIR/image
cp $SYZ_LINKER $SYZ_OUTPUT_DIR/obj/vmlinux
`))
	require.NoError(t, err)
	require.NoError(t, osutil.SandboxChown(script))

	elfBin := filepath.Join(osutil.SandboxTempDir(t), "vmlinux")
	require.NoError(t, osutil.CopyFile(osutil.Abs(os.Args[0]), elfBin))
	require.NoError(t, os.Chmod(elfBin, 0644))

	// Staging directories must ignore a forbidden TMPDIR (such as /var/tmp).
	t.Setenv("TMPDIR", "/var/tmp")

	params := Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
		Linker:     elfBin,
		Make:       "SHELL: " + script,
	}

	_, err = Image(params)
	require.NoError(t, err)

	action, err := os.ReadFile(filepath.Join(kernelDir, "action"))
	require.NoError(t, err)
	require.Equal(t, "build\n", string(action))

	require.True(t, osutil.IsExist(filepath.Join(outputDir, "image")))
	require.True(t, osutil.IsExist(filepath.Join(outputDir, "obj", "vmlinux")))

	err = Clean(params)
	require.NoError(t, err)

	action, err = os.ReadFile(filepath.Join(kernelDir, "action"))
	require.NoError(t, err)
	require.Equal(t, "clean\n", string(action))
}

func TestShellBuildOutputIsolation(t *testing.T) {
	outer := osutil.SandboxTempDir(t)
	outsideFile := filepath.Join(outer, "outside_file")
	require.NoError(t, os.WriteFile(outsideFile, []byte("outside-content"), 0644))
	require.NoError(t, os.Chmod(outsideFile, 0644))

	kernelDir := filepath.Join(outer, "kernel")
	outputDir := filepath.Join(outer, "out")
	require.NoError(t, osutil.MkdirAll(kernelDir))
	require.NoError(t, osutil.SandboxChown(kernelDir))

	elfBin := filepath.Join(outer, "vmlinux")
	require.NoError(t, osutil.CopyFile(osutil.Abs(os.Args[0]), elfBin))
	require.NoError(t, os.Chmod(elfBin, 0644))

	script := filepath.Join(kernelDir, "build.sh")
	require.NoError(t, osutil.WriteExecFile(script, []byte("#!/bin/sh\nset -e\n"+
		"echo img > \"$SYZ_OUTPUT_DIR/image\"\n"+
		"cp \"$SYZ_LINKER\" \"$SYZ_OUTPUT_DIR/obj/vmlinux\"\n"+
		"ln -sf '"+outsideFile+"' \"$SYZ_OUTPUT_DIR/key\"\n"+
		"ln -sf '"+outsideFile+"' \"$SYZ_OUTPUT_DIR/kernel.config\"\n")))
	require.NoError(t, osutil.SandboxChown(script))

	_, err := Image(Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
		Config:     []byte("CONFIG_OK=y\n"),
		Linker:     elfBin,
		Make:       "SHELL: " + script,
	})
	require.NoError(t, err)

	info, err := os.Stat(outsideFile)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0644), info.Mode().Perm())

	cfg, err := os.ReadFile(filepath.Join(outputDir, "kernel.config"))
	require.NoError(t, err)
	require.Equal(t, "CONFIG_OK=y\n", string(cfg))
	require.False(t, osutil.IsExist(filepath.Join(outputDir, "key")))
}

func TestShellBuildFail(t *testing.T) {
	kernelDir := osutil.SandboxTempDir(t)
	outputDir := filepath.Join(osutil.SandboxTempDir(t), "out")
	require.NoError(t, osutil.SandboxChown(kernelDir))

	params := Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
		Make:       "SHELL: exit 1",
	}

	_, err := Image(params)
	require.Error(t, err)
}

func TestShellBuildMissingFile(t *testing.T) {
	kernelDir := osutil.SandboxTempDir(t)
	outputDir := filepath.Join(osutil.SandboxTempDir(t), "out")
	require.NoError(t, osutil.SandboxChown(kernelDir))

	params := Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
		Make:       "SHELL: touch $SYZ_OUTPUT_DIR/image", // missing obj/vmlinux
	}

	_, err := Image(params)
	require.ErrorContains(t, err, "build did not produce required file obj/vmlinux")
}

func TestShellBuildBwrapInfraError(t *testing.T) {
	kernelDir := osutil.SandboxTempDir(t)
	outputDir := filepath.Join(osutil.SandboxTempDir(t), "out")
	require.NoError(t, osutil.SandboxChown(kernelDir))

	script := filepath.Join(kernelDir, "fail.sh")
	require.NoError(t, osutil.WriteExecFile(script, []byte("#!/bin/sh\necho 'bwrap: execvp failed' >&2\nexit 1\n")))
	require.NoError(t, osutil.SandboxChown(script))

	_, err := Image(Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
		Make:       "SHELL: " + script,
	})
	require.Error(t, err)
	var infra *InfraError
	require.True(t, errors.As(err, &infra))
}
