// Copyright (c) Qualcomm Innovation Center, Inc. All rights reserved
// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/db"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDBRemoveMatchLine(t *testing.T) {
	fn, err := osutil.TempFile("syzkaller.test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(fn)
	db1, err := db.Open(fn, false)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	input := []string{
		"r0 = open$dir(&(0x7f0000000000), 0x161840, 0x162)",
		"ioctl$BTRFS_IOC_DEFRAG(r0, 0x50009402, 0x0)",
		"close(r0)",
	}
	want := []string{
		"ioctl$BTRFS_IOC_DEFRAG(0xffffffffffffffff, 0x50009402, 0x0)",
		"close(0xffffffffffffffff)",
	}
	db1.Save("rm", []byte(strings.Join(input, "\n")), 0)
	db1.Flush()
	target, err := prog.GetTarget(targets.Linux, targets.AMD64)
	if err != nil {
		t.Fatal(err)
	}
	rm(fn, "open$dir", target)
	db1, err = db.Open(fn, false)
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	expected := fmt.Sprintf("%s\n", strings.Join(want, "\n"))
	assert.Equal(t, expected, string(db1.Records["rm"].Val))
}

func TestDBRemoveWholeProgram(t *testing.T) {
	target, err := prog.GetTarget(targets.Linux, targets.AMD64)
	require.NoError(t, err)
	fn := filepath.Join(t.TempDir(), "corpus.db")
	db1, err := db.Open(fn, false)
	require.NoError(t, err)
	db1.Save("removed", []byte("getpid()\n"), 0)
	db1.Save("kept", []byte("sync()\n"), 0)
	require.NoError(t, db1.Flush())

	rm(fn, "getpid", target)

	db1, err = db.Open(fn, false)
	require.NoError(t, err)
	assert.Equal(t, map[string]db.Record{"kept": {Val: []byte("sync()\n")}}, db1.Records)
}

func TestDBRemoveKeepsOtherRecords(t *testing.T) {
	target, err := prog.GetTarget(targets.Linux, targets.AMD64)
	require.NoError(t, err)
	fn := filepath.Join(t.TempDir(), "corpus.db")
	db1, err := db.Open(fn, false)
	require.NoError(t, err)
	db1.Save("empty", []byte{}, 1)
	db1.Save("comments", []byte("# requires: arch=amd64\n"), 2)
	db1.Save("commented", []byte("# comment\nsync()\n"), 3)
	require.NoError(t, db1.Flush())
	db1, err = db.Open(fn, false)
	require.NoError(t, err)
	want := db1.Records
	require.Len(t, want, 3)

	rm(fn, "getpid", target)

	db1, err = db.Open(fn, false)
	require.NoError(t, err)
	assert.Equal(t, want, db1.Records)
}
