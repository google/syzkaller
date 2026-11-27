// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcessLineSkipsOp0Zero(t *testing.T) {
	// PSTATE immediate encodings have op0 == 0 and must be skipped.
	_, ok, err := processLine("0b00\t0b000\t0b0100\t-\t0b101\tSPSel\tStack Pointer Select")
	require.NoError(t, err)
	assert.False(t, ok)

	// Register encoding for SPSel has op0 == 3 -> 0x603000000013c210.
	id, ok, err := processLine("0b11\t0b000\t0b0100\t0b0010\t0b000\tSPSel\tStack Pointer Select")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, int64(0x603000000013c210), id)
}

func TestCollectSysRegIDsFromTable(t *testing.T) {
	table, err := os.ReadFile("msr_mrs.txt")
	require.NoError(t, err)

	ids, err := collectSysRegIDs(table)
	require.NoError(t, err)
	require.NotEmpty(t, ids)

	// Check no op0 == 0 bogus PSTATE immediate IDs remain and no duplicates exist.
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		op0 := (id >> 14) & 0x3
		assert.True(t, op0 == 2 || op0 == 3, "unexpected op0=%d in reg ID 0x%x", op0, id)
		assert.False(t, seen[id], "duplicate reg ID 0x%x", id)
		seen[id] = true
	}

	// Spot-check newly added EL1/EL2/EL12 registers.
	assert.True(t, slices.Contains(ids, 0x603000000013c022)) // ID_AA64PFR2_EL1
	assert.True(t, slices.Contains(ids, 0x603000000013e0a8)) // NVHCR_EL2
	assert.True(t, slices.Contains(ids, 0x603000000013ee00)) // VBAR_EL12

	// Extra registers must not duplicate IDs already covered by kvm_regs_arm64_sys.
	extra := collectExtraCoreRegs(ids)
	assert.NotEmpty(t, extra)
	for _, id := range extra {
		assert.False(t, seen[id], "extra reg ID 0x%x duplicates kvm_regs_arm64_sys", id)
	}
}
