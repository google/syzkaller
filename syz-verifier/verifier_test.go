// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"testing"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/manager"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Regression test: compareResults should recognize unfinished syscalls by the absence of
// flatrpc.CallFlagFinished bit.
func TestCompareResultsSkipsUnfinished(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	p, err := target.Deserialize([]byte("test$int(0x0, 0x0, 0x0, 0x0, 0x0)\n"), prog.Strict)
	require.NoError(t, err)

	finished := flatrpc.CallFlagExecuted | flatrpc.CallFlagFinished
	blocked := finished | flatrpc.CallFlagBlocked

	tests := []struct {
		name         string
		call0        *flatrpc.CallInfo
		call1        *flatrpc.CallInfo
		wantMismatch bool
	}{
		{
			name:         "timeout ENOSYS vs finished blocked",
			call0:        &flatrpc.CallInfo{Flags: flatrpc.CallFlagExecuted, Error: 38},
			call1:        &flatrpc.CallInfo{Flags: blocked, Error: 0},
			wantMismatch: false,
		},
		{
			name:         "unexecuted 998 vs finished",
			call0:        &flatrpc.CallInfo{Flags: 0, Error: 998},
			call1:        &flatrpc.CallInfo{Flags: finished, Error: 0},
			wantMismatch: false,
		},
		{
			name:         "both finished with different errno",
			call0:        &flatrpc.CallInfo{Flags: finished, Error: 2},
			call1:        &flatrpc.CallInfo{Flags: blocked, Error: 0},
			wantMismatch: true,
		},
		{
			name:         "both finished with same errno",
			call0:        &flatrpc.CallInfo{Flags: finished, Error: 0},
			call1:        &flatrpc.CallInfo{Flags: blocked, Error: 0},
			wantMismatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &mgrconfig.Config{Workdir: t.TempDir(), MaxCrashLogs: 10}
			cs := manager.NewCrashStore(cfg)
			vrf := &Verifier{
				cfg:        cfg,
				target:     target,
				crashStore: cs,
				kernels: []*Kernel{
					{cfg: &mgrconfig.Config{Name: "kernel0"}},
					{cfg: &mgrconfig.Config{Name: "kernel1"}},
				},
			}
			responses := []*queue.Result{
				{Info: &flatrpc.ProgInfo{Calls: []*flatrpc.CallInfo{tc.call0}}},
				{Info: &flatrpc.ProgInfo{Calls: []*flatrpc.CallInfo{tc.call1}}},
			}
			vrf.compareResults(p, responses)

			bugs, err := cs.BugList()
			require.NoError(t, err)
			if tc.wantMismatch {
				assert.NotEmpty(t, bugs)
			} else {
				assert.Empty(t, bugs)
			}
		})
	}
}
