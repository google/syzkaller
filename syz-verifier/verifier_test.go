// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/db"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/require"
)

// Regression test: verifierLoop used to start before the corpus was loaded,
// see an empty corpus and silently do nothing.
func TestVerifierRunsWholeCorpus(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)

	// Write a corpus.db with numProgs programs into a temp workdir.
	const numProgs = 100
	workdir := t.TempDir()
	corpusDB, err := db.Open(filepath.Join(workdir, "corpus.db"), true)
	require.NoError(t, err)
	for i := range numProgs {
		data := fmt.Appendf(nil, "test$int(0x%x, 0x0, 0x0, 0x0, 0x0)\n", i)
		corpusDB.Save(fmt.Sprintf("prog-%d", i), data, 0)
	}
	require.NoError(t, corpusDB.Flush())

	// Mock kernel queue.
	kernelQueue := queue.Plain()
	vrf := &Verifier{
		cfg: &mgrconfig.Config{
			Workdir: workdir,
			Derived: mgrconfig.Derived{Target: target, TargetOS: targets.TestOS},
		},
		target:  target,
		sources: map[int]*queue.PlainQueue{0: kernelQueue},
	}

	// A fake kernel: takes each program off the queue, counts it and reports it as executed (with an empty result).
	var executed atomic.Int64
	ctx := t.Context()
	go func() {
		for ctx.Err() == nil {
			req := kernelQueue.Next()
			if req == nil {
				time.Sleep(time.Millisecond)
				continue
			}
			executed.Add(1)
			req.Done(&queue.Result{})
		}
	}()

	// Run the verifier; it returns once it went through the corpus.
	require.NoError(t, vrf.RunVerifierFuzzer(t.Context()))
	require.Equal(t, int64(numProgs), executed.Load(), "not all corpus programs were executed")
}
