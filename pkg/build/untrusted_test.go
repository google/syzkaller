// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"runtime"
	"testing"

	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
)

func TestSupportsUntrusted(t *testing.T) {
	onLinux := runtime.GOOS == targets.Linux

	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: "qemu"}))
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: "gce"}))
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: "cuttlefish"}))
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: "cuttlefish", Compiler: "bazel"}))
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: targets.GVisor}))
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: "proxyapp:android"}))
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.Fuchsia, VMType: "qemu"}))

	// BSD cross-builds in VM are supported on Linux, native BSD builds are not.
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.FreeBSD, VMType: "gce"}))
	assert.Equal(t, onLinux, SupportsUntrusted(Params{TargetOS: targets.OpenBSD, VMType: "gce"}))

	// Unsandboxed or unvetted builders must return false.
	assert.False(t, SupportsUntrusted(Params{TargetOS: targets.NetBSD, VMType: "gce"}))
	assert.False(t, SupportsUntrusted(Params{TargetOS: targets.Darwin, VMType: "qemu"}))
	assert.False(t, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: targets.Starnix}))
	assert.False(t, SupportsUntrusted(Params{TargetOS: targets.Linux, VMType: "qemu", Make: "SHELL: ./build.sh"}))
}
