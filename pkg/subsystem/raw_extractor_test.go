// Copyright 2023 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package subsystem

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSubsystemExtractor(t *testing.T) {
	ioUring := &Subsystem{
		Name: "io_uring",
		PathRules: []PathRule{
			{
				IncludeRegexp: `io_uring/.*`,
			},
		},
		Syscalls: []string{"syz_io_uring_setup"},
	}
	security := &Subsystem{
		Name: "security",
		PathRules: []PathRule{
			{
				IncludeRegexp: `security/.*`,
				ExcludeRegexp: `security/selinux/.*`,
			},
			{
				IncludeRegexp: `net/ipv6/calipso\.c`,
			},
		},
	}
	net := &Subsystem{
		Name: "net",
		PathRules: []PathRule{
			{
				IncludeRegexp: `net/.*`,
			},
		},
	}
	obj := makeRawExtractor([]*Subsystem{ioUring, security, net})

	// Verify path matching.
	assert.ElementsMatch(t, obj.FromPath(`io_uring/file.c`), []*Subsystem{ioUring})
	assert.ElementsMatch(t, obj.FromPath(`security/file.c`), []*Subsystem{security})
	assert.ElementsMatch(t, obj.FromPath(`security/selinux/file.c`), []*Subsystem{})
	assert.ElementsMatch(t, obj.FromPath(`net/ipv6/calipso.c`), []*Subsystem{net, security})

	// Verify prog matching.
	// nolint: lll
	assert.ElementsMatch(t, obj.FromProg([]byte(
		`# https://syzkaller.appspot.com/bug?id=708185e841adf6ca28fc50b126fdf9825fd8ae43
# See https://goo.gl/kgGztJ for information about syzkaller reproducers.
#{"repeat":true,"procs":1,"slowdown":1,"sandbox":"","close_fds":false}
r0 = syz_io_uring_setup(0x3ee4, &(0x7f0000000240), &(0x7f0000002000/0x2000)=nil, &(0x7f0000ffd000/0x3000)=nil, &(0x7f0000000100)=<r1=>0x0, &(0x7f0000000140)=<r2=>0x0)
socket$inet_udplite(0x2, 0x2, 0x88)
r3 = openat$ptmx(0xffffffffffffff9c, &(0x7f0000000040), 0x8a04, 0x0)
syz_io_uring_submit(r1, r2, &(0x7f0000000000)=@IORING_OP_READ=@pass_buffer={0x16, 0x0, 0x0, @fd_index=0x5, 0x0, 0x0}, 0x0)
ioctl$TIOCSETD(r3, 0x5423, &(0x7f0000000580)=0x3)
io_uring_enter(r0, 0x2ff, 0x0, 0x0, 0x0, 0x0)`)),
		[]*Subsystem{ioUring})
	// nolint: lll
	assert.ElementsMatch(t, obj.FromProg([]byte(
		`syz_mount_image$nilfs2(&(0x7f0000000000), &(0x7f0000000100)='./file0\x00', 0x100000, 0x3b, &(0x7f0000000200)=[{&(0x7f0000011240)="02", 0x1}, {&(0x7f0000012a40)="03000000", 0x4, 0x1}], 0x0, &(0x7f00000131c0), 0x1)
openat$incfs(0xffffffffffffff9c, &(0x7f0000000000)='.pending_reads\x00', 0x4040, 0x0)`)),
		[]*Subsystem{})
}

func TestRawExtractorSpecializedSyscalls(t *testing.T) {
	kvm := &Subsystem{Name: "kvm", Syscalls: []string{"syz_kvm_setup_syzos_vm", "syz_kvm_add_vcpu"}}
	usb := &Subsystem{Name: "usb", Syscalls: []string{"syz_usb_connect"}}
	input := &Subsystem{Name: "input", Syscalls: []string{"syz_usb_connect$hid"}}
	ext4 := &Subsystem{Name: "ext4", Syscalls: []string{"syz_mount_image$ext4"}}
	obj := makeRawExtractor([]*Subsystem{kvm, usb, input, ext4})

	tests := []struct {
		prog string
		want []*Subsystem
	}{
		{"syz_kvm_setup_syzos_vm$arm64(r1, 0x0)\nsyz_kvm_add_vcpu$arm64(r0, 0x0)", []*Subsystem{kvm}},
		{"syz_usb_connect$uac2(0x0, 0x24, 0x0, 0x0)", []*Subsystem{usb}},
		{"syz_usb_connect$hid(0x0, 0x24, 0x0, 0x0)", []*Subsystem{input, usb}},
		{"syz_mount_image$ext4(0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0)", []*Subsystem{ext4}},
		{"syz_mount_image$xfs(0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0)", nil},
		{"syz_mount_image(0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0)", nil},
	}
	for _, tc := range tests {
		assert.ElementsMatch(t, tc.want, obj.FromProg([]byte(tc.prog)), tc.prog)
	}
}

func TestRawExtractorDeterministicOrder(t *testing.T) {
	z := &Subsystem{Name: "zeta", Syscalls: []string{"syz_foo"}}
	a := &Subsystem{Name: "alpha", Syscalls: []string{"syz_bar"}}
	m := &Subsystem{Name: "mid", Syscalls: []string{"syz_baz"}}
	obj := makeRawExtractor([]*Subsystem{z, a, m})
	progBytes := []byte("syz_foo(0x0)\nsyz_baz(0x0)\nsyz_bar(0x0)\n")
	for range 50 {
		assert.Equal(t, []*Subsystem{a, m, z}, obj.FromProg(progBytes))
	}
}
