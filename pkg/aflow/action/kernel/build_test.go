// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package kernel

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/build"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildKernelSandboxError(t *testing.T) {
	osutil.RequireSandbox(t)

	// osutil.Sandbox failure before spawning scripts/config must return *build.InfraError.
	err := BuildKernel(osutil.SandboxTempDir(t), "/tmp", "CONFIG_FOO=y\n",
		targets.Linux, targets.AMD64, "", false)
	_, ok := errors.AsType[*build.InfraError](err)
	assert.True(t, ok, "osutil.Sandbox error must be *build.InfraError, got %T (%v)", err, err)

	// Missing scripts/config triggers bwrap: execvp inside the sandbox and must return *build.InfraError.
	emptySrc := osutil.SandboxTempDir(t)
	err = BuildKernel(osutil.SandboxTempDir(t), emptySrc, "CONFIG_FOO=y\n",
		targets.Linux, targets.AMD64, "", false)
	_, ok = errors.AsType[*build.InfraError](err)
	assert.True(t, ok, "bwrap execvp error must be *build.InfraError, got %T (%v)", err, err)

	// Non-bwrap failures from scripts/config must remain VerboseError, not *build.InfraError.
	badConfigSrc := osutil.SandboxTempDir(t)
	scriptPath := filepath.Join(badConfigSrc, "scripts", "config")
	require.NoError(t, osutil.MkdirAll(filepath.Dir(scriptPath)))
	require.NoError(t, osutil.WriteExecFile(scriptPath, []byte("#!/bin/sh\necho 'config script failed' >&2\nexit 1\n")))
	require.NoError(t, osutil.SandboxChown(filepath.Dir(scriptPath)))
	require.NoError(t, osutil.SandboxChown(scriptPath))

	err = BuildKernel(osutil.SandboxTempDir(t), badConfigSrc, "CONFIG_FOO=y\n",
		targets.Linux, targets.AMD64, "", false)
	require.Error(t, err)
	_, ok = errors.AsType[*build.InfraError](err)
	assert.False(t, ok, "non-bwrap scripts/config failure must not be *build.InfraError: %v", err)
	assert.Contains(t, osutil.VerboseMessage(err), "config script failed")
}

func TestCheckpatchSandboxError(t *testing.T) {
	osutil.RequireSandbox(t)

	repoDir := osutil.SandboxTempDir(t)
	repo := vcs.MakeTestRepo(t, repoDir)
	repo.CommitChangeset("init", vcs.FileContent{File: "file.c", Content: "int a = 1;\n"})
	osutil.WriteSandboxFile(t, filepath.Join(repoDir, "file.c"), []byte("int a = 2;\n"))

	// Missing scripts/checkpatch.pl triggers bwrap: execvp inside the sandbox and must error,
	// rather than returning bwrap output as style issues.
	out, hasIssues, err := Checkpatch(repoDir)
	require.Error(t, err)
	assert.False(t, hasIssues)
	assert.Empty(t, out)
	_, ok := errors.AsType[*build.InfraError](err)
	assert.True(t, ok, "bwrap error in Checkpatch must be *build.InfraError, got %T (%v)", err, err)

	// Normal exit-1 checkpatch warnings must still be reported as lint issues.
	scriptPath := filepath.Join(repoDir, "scripts", "checkpatch.pl")
	require.NoError(t, os.MkdirAll(filepath.Dir(scriptPath), osutil.DefaultDirPerm))
	require.NoError(t, osutil.WriteExecFile(scriptPath, []byte("#!/bin/sh\necho 'WARNING: bad style'\nexit 1\n")))
	require.NoError(t, osutil.SandboxChown(filepath.Dir(scriptPath)))
	require.NoError(t, osutil.SandboxChown(scriptPath))

	out, hasIssues, err = Checkpatch(repoDir)
	require.NoError(t, err)
	assert.True(t, hasIssues)
	assert.Contains(t, out, "WARNING: bad style")
}
