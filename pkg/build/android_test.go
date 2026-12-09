// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAndroidBuildSandboxed(t *testing.T) {
	osutil.RequireSandbox(t)
	outerDir := osutil.SandboxTempDir(t)
	kernelDir := filepath.Join(outerDir, "android")
	outputDir := filepath.Join(outerDir, "out")
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, ".git")))
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, ".git", "config"), []byte("[core]\n")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "dist")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "out")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(outputDir, "obj")))

	// Place a valid ELF binary inside kernelDir/dist/vmlinux for elfBinarySignature.
	require.NoError(t, osutil.CopyFile(osutil.Abs(os.Args[0]), filepath.Join(kernelDir, "dist", "vmlinux")))
	require.NoError(t, os.Chmod(filepath.Join(kernelDir, "dist", "vmlinux"), 0644))

	script := `#!/bin/sh
set -e
if [ "$(id -u)" = "0" ]; then
	echo "running as root" >&2
	exit 1
fi
if touch .git/tampered 2>/dev/null; then
	echo ".git is writable" >&2
	exit 1
fi
mkdir -p out dist
printf 'boot-img-data' > dist/boot.img
printf 'CONFIG_TEST=y\n' > out/.config
printf '#define CONFIG_CC_VERSION_TEXT "clang 19"\n' > out/autoconf.h
`
	require.NoError(t, osutil.WriteExecFile(filepath.Join(kernelDir, "build.sh"), []byte(script)))
	require.NoError(t, osutil.SandboxChown(kernelDir, filepath.Join(kernelDir, "dist"), filepath.Join(kernelDir, "out")))

	buildJSON, err := json.Marshal(BuildParams{
		BuildScript:  "build.sh",
		AutoconfPath: "out/autoconf.h",
		ConfigPath:   "out/.config",
	})
	require.NoError(t, err)

	var a android
	details, err := a.build(Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		VMType:     "proxyapp:android",
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
		Build:      buildJSON,
		Tracer:     &debugtracer.TestTracer{T: t},
	})
	require.NoError(t, err)
	assert.Equal(t, "clang 19", details.CompilerID)
	assert.NotEmpty(t, details.Signature)
	assert.FileExists(t, filepath.Join(outputDir, "image"))
	assert.NoFileExists(t, filepath.Join(kernelDir, ".git", "tampered"))
}
