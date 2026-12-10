// Copyright 2021 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package backend

import (
	"flag"
	"testing"

	"github.com/google/syzkaller/pkg/vminfo"
	"github.com/stretchr/testify/assert"
)

var flagModuleDir = flag.String("module_dir", "", "directory to discover modules")

func TestLocateModules(t *testing.T) {
	// Dump modules discovered in a dir, not really an automated test, use as:
	// go test -run TestLocateModules -v ./pkg/cover/backend -module_dir=/linux/build/dir
	if *flagModuleDir == "" {
		t.Skip("no module dir specified")
	}
	paths, err := locateModules([]string{*flagModuleDir})
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range paths {
		t.Logf("%32v -> %v", name, path)
	}
}

func TestFixModules(t *testing.T) {
	local := []*vminfo.KernelModule{
		{Name: "", Size: 0x1000, Path: "/obj/kernel.full"},
		{Name: "mod1", Size: 0x200, Path: "/obj/mod1.ko"},
	}

	// Non-Linux targets (e.g. FreeBSD) don't report runtime modules from the VM;
	// FixModules should fall back to a copy of the core kernel module only.
	gotLocal := FixModules(local, nil, 0)
	assert.Equal(t, local[:1], gotLocal)
	assert.NotSame(t, local[0], gotLocal[0])
	assert.Nil(t, FixModules(local[1:], nil, 0))
	assert.Nil(t, FixModules(nil, nil, 0))

	// Linux targets report runtime modules and adjust for KASLR offset.
	runtimeMods := []*vminfo.KernelModule{
		{Name: "", Addr: 0xffffffff81001000},
		{Name: "mod1", Addr: 0xffffffffa0001000},
		{Name: "unknown", Addr: 0xffffffffa0002000},
	}
	want := []*vminfo.KernelModule{
		{Name: "", Size: 0x1000, Addr: 0xffffffff81000000, Path: "/obj/kernel.full"},
		{Name: "mod1", Size: 0x200, Addr: 0xffffffffa0000000, Path: "/obj/mod1.ko"},
	}
	assert.Equal(t, want, FixModules(local, runtimeMods, 0xffffffff81000000))
}
