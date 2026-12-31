// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGVisorBuildSandboxed(t *testing.T) {
	osutil.RequireSandbox(t)
	outerDir := osutil.SandboxTempDir(t)
	kernelDir := filepath.Join(outerDir, "gvisor")
	outputDir := filepath.Join(outerDir, "out")
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, ".git")))
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, ".git", "config"), []byte("[core]\n")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(outputDir, "obj")))

	makefile := `copy:
	@test "$$(id -u)" != "0"
	@! touch .git/tampered 2>/dev/null
	@printf 'gvisor-tarball' > "$(DESTINATION)"
`
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, "Makefile"), []byte(makefile)))
	require.NoError(t, osutil.SandboxChown(kernelDir))

	// Staging directories must ignore a forbidden TMPDIR (such as /var/tmp).
	t.Setenv("TMPDIR", "/var/tmp")

	var gv gvisor
	_, err := gv.build(Params{
		TargetOS:   targets.Linux,
		TargetArch: targets.AMD64,
		VMType:     targets.GVisor,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
		Compiler:   "true",
	})
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(outputDir, "image"))
	require.NoError(t, err)
	assert.Equal(t, "gvisor-tarball", string(data))
	assert.NoFileExists(t, filepath.Join(kernelDir, ".git", "tampered"))
}
