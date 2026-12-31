// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFuzzingTimeUnits(t *testing.T) {
	for _, test := range []struct {
		name   string
		second uint64
		vms    uint64
		start  uint64
	}{
		{"seconds", 1, 10, 0},
		{"nanoseconds", 1e9, 10, 0},
		// The end of a run of 23 days with 500 VMs, all values are above 1e9 seconds.
		{"many seconds", 1, 500, 33400},
	} {
		t.Run(test.name, func(t *testing.T) {
			// 20 executions per second in each VM, one sample per minute.
			const samples = 100
			end := test.start + samples
			var bench []byte
			for i := test.start; i <= end; i++ {
				bench = fmt.Appendf(bench, `{"fuzzing": %v, "uptime": %v, "exec total": %v}`,
					i*60*test.vms*test.second, i*60, i*1200*test.vms)
			}
			file := filepath.Join(t.TempDir(), "bench")
			require.NoError(t, osutil.WriteFile(file, bench))

			data := readFile(file)
			require.Len(t, data, samples+1)
			addExecSpeed(data)
			assert.Equal(t, map[string]uint64{
				"fuzzing":    test.start * 60 * test.vms,
				"uptime":     test.start * 60,
				"exec total": test.start * 1200 * test.vms,
			}, data[0])
			assert.Equal(t, map[string]uint64{
				"fuzzing":    end * 60 * test.vms,
				"uptime":     end * 60,
				"exec total": end * 1200 * test.vms,
				"exec speed": 20000,
			}, data[samples])
		})
	}
}
