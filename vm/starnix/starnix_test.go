// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package starnix

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetToolPathConfinedToRoot(t *testing.T) {
	outer := t.TempDir()
	outsideFile := filepath.Join(outer, "outside-bin")
	require.NoError(t, osutil.WriteExecFile(outsideFile, []byte("#!/bin/sh\n")))

	fuchsiaDir := filepath.Join(outer, "fuchsia")
	buildDir := filepath.Join(fuchsiaDir, "out", "x64")
	require.NoError(t, osutil.MkdirAll(filepath.Join(buildDir, "host_x64")))
	ffxPath := filepath.Join(buildDir, "host_x64", "ffx")
	require.NoError(t, osutil.WriteExecFile(ffxPath, []byte("#!/bin/sh\n")))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(buildDir, "host_x64", "escape")))

	require.NoError(t, osutil.WriteFile(filepath.Join(fuchsiaDir, ".fx-build-dir"), []byte("out/x64\n")))
	toolPaths := `[
		{"name": "ffx", "path": "host_x64/ffx"},
		{"name": "escape-link", "path": "host_x64/escape"},
		{"name": "escape-rel", "path": "../../../outside-bin"},
		{"name": "escape-abs", "path": "/bin/sh"}
	]`
	require.NoError(t, osutil.WriteFile(filepath.Join(buildDir, "tool_paths.json"), []byte(toolPaths)))

	got, err := GetToolPath(fuchsiaDir, "ffx")
	require.NoError(t, err)
	assert.Equal(t, ffxPath, got)

	for _, name := range []string{"escape-link", "escape-rel", "escape-abs", "missing"} {
		_, err := GetToolPath(fuchsiaDir, name)
		assert.Error(t, err, "tool %q must be rejected", name)
	}

	// Escaping .fx-build-dir must also be rejected.
	require.NoError(t, osutil.WriteFile(filepath.Join(fuchsiaDir, ".fx-build-dir"), []byte(outer+"\n")))
	_, err = GetToolPath(fuchsiaDir, "ffx")
	assert.Error(t, err)
}
