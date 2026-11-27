#ifndef EXECUTOR_COMMON_KVM_ARM64_H
#define EXECUTOR_COMMON_KVM_ARM64_H

// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// This file is shared between executor and csource package.

// Implementation of syz_kvm_setup_cpu pseudo-syscall.
#include <sys/mman.h>

#include "common_kvm.h"
#include "kvm.h"

#if SYZ_EXECUTOR || __NR_syz_kvm_setup_cpu || __NR_syz_kvm_add_vcpu || __NR_syz_kvm_setup_syzos_vm
#include "common_kvm_arm64_syzos.h"
#ifdef __cplusplus
extern "C" {
#endif
extern char guest_start[];
#ifdef __cplusplus
}
#endif
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_setup_cpu || __NR_syz_kvm_add_vcpu
// Register encodings from https://docs.kernel.org/virt/kvm/api.html.
#define KVM_ARM64_REGS_X0 0x6030000000100000UL
#define KVM_ARM64_REGS_X1 0x6030000000100002UL
#define KVM_ARM64_REGS_PC 0x6030000000100040UL
#define KVM_ARM64_REGS_SP_EL1 0x6030000000100044UL
#define KVM_ARM64_REGS_SP_EL2 0x603000000013f208UL
#define KVM_ARM64_REGS_TPIDR_EL1 0x603000000013c684
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_setup_cpu || __NR_syz_kvm_setup_syzos_vm
#define ADRP_OPCODE 0x90000000
#define ADRP_OPCODE_MASK 0x9f000000

// Code loading SYZOS into guest memory does not handle data relocations (see
// https://github.com/google/syzkaller/issues/5565), so SYZOS will crash soon after encountering an
// ADRP instruction. Detect these instructions to catch regressions early.
// The most common reason for using data relocaions is accessing global variables and constants.
// Sometimes the compiler may choose to emit a read-only constant to zero-initialize a structure
// or to generate a jump table for a switch statement.
static void validate_guest_code(void* mem, size_t size)
{
	uint32* insns = (uint32*)mem;
	for (size_t i = 0; i < size / 4; i++) {
		if ((insns[i] & ADRP_OPCODE_MASK) == ADRP_OPCODE)
			fail("ADRP instruction detected in SYZOS, exiting");
	}
}

#define ARM64_PT_GPA(page_idx) (ARM64_ADDR_PT_BASE + (uint64)(page_idx) * KVM_PAGE_SIZE)
#define ARM64_L1_IDX(va) (((uint64)(va) >> 30) & 0x1ff)
#define ARM64_L2_IDX(va) (((uint64)(va) >> 21) & 0x1ff)
#define ARM64_L3_IDX(va) (((uint64)(va) >> 12) & 0x1ff)

static void arm64_map_l3_range(uint64* l3, uint64 start, uint64 size, uint64 attrs)
{
	for (uint64 off = 0; off + KVM_PAGE_SIZE <= size; off += KVM_PAGE_SIZE) {
		uint64 pa = start + off;
		l3[ARM64_L3_IDX(pa)] = pa | attrs;
	}
}

// Build an identity-mapped 4KB-granule 39-bit Stage-1 table across the 10 preallocated PT pages:
// - page 0: L1 (entries 0 for [0..1GiB), 3 for [3..4GiB))
// - pages 1..2: L2 for [0..1GiB) and [3..4GiB)
// - pages 3..4: L3 low RAM (up to 4 MiB total across two 2 MiB blocks)
// - page 5: L3 GICv3 MMIO (GICD, GITS, GICR; Device-nGnRnE XN)
// - page 6: L3 GICv3 ITS tables (Normal WBWA XN)
// - page 7: L3 unmapped uexit IPA (Device-nGnRnE XN) + dirty-log pages (Normal WBWA XN)
// - page 8: L3 guest code/executor ROX + dynamic @mrs/@msr scratch code RWX
// - page 9: L3 page tables + per-vCPU EL1/EL2 stacks (Normal WBWA XN)
static void setup_arm64_stage1_pt(void* pt_mem, size_t low_ram_size, size_t its_size)
{
	uint64* l1 = (uint64*)((uint8*)pt_mem + 0 * KVM_PAGE_SIZE);
	uint64* l2_0 = (uint64*)((uint8*)pt_mem + 1 * KVM_PAGE_SIZE);
	uint64* l2_3 = (uint64*)((uint8*)pt_mem + 2 * KVM_PAGE_SIZE);
	uint64* l3_low0 = (uint64*)((uint8*)pt_mem + 3 * KVM_PAGE_SIZE);
	uint64* l3_low1 = (uint64*)((uint8*)pt_mem + 4 * KVM_PAGE_SIZE);
	uint64* l3_gic = (uint64*)((uint8*)pt_mem + 5 * KVM_PAGE_SIZE);
	uint64* l3_its = (uint64*)((uint8*)pt_mem + 6 * KVM_PAGE_SIZE);
	uint64* l3_exit = (uint64*)((uint8*)pt_mem + 7 * KVM_PAGE_SIZE);
	uint64* l3_code = (uint64*)((uint8*)pt_mem + 8 * KVM_PAGE_SIZE);
	uint64* l3_high = (uint64*)((uint8*)pt_mem + 9 * KVM_PAGE_SIZE);

	// Use AP[2:1] = 0b00 (RW) or 0b10 (RO) with PXN=0/UXN=0 on executable pages so mappings
	// work uniformly across EL1&0, EL2 (VHE E2H=1), and EL2 (E2H=0).
	const uint64 dev_rw_xn = ARM64_PTE_TYPE_PAGE | ARM64_PTE_ATTRINDX(ARM64_MAIR_IDX_DEVICE) |
				 ARM64_PTE_AF | ARM64_PTE_PXN | ARM64_PTE_UXN;
	const uint64 norm_rw_xn = ARM64_PTE_TYPE_PAGE | ARM64_PTE_ATTRINDX(ARM64_MAIR_IDX_NORMAL) |
				  ARM64_PTE_SHARED | ARM64_PTE_AF | ARM64_PTE_PXN | ARM64_PTE_UXN;
	const uint64 norm_ro_x = ARM64_PTE_TYPE_PAGE | ARM64_PTE_ATTRINDX(ARM64_MAIR_IDX_NORMAL) |
				 ARM64_PTE_SHARED | ARM64_PTE_AF | ARM64_PTE_RDONLY;
	const uint64 norm_rw_x = ARM64_PTE_TYPE_PAGE | ARM64_PTE_ATTRINDX(ARM64_MAIR_IDX_NORMAL) |
				 ARM64_PTE_SHARED | ARM64_PTE_AF;

	l1[ARM64_L1_IDX(0x00000000ULL)] = ARM64_PT_GPA(1) | ARM64_PTE_TYPE_TABLE;
	l1[ARM64_L1_IDX(0xc0000000ULL)] = ARM64_PT_GPA(2) | ARM64_PTE_TYPE_TABLE;

	l2_0[ARM64_L2_IDX(0x00000000ULL)] = ARM64_PT_GPA(3) | ARM64_PTE_TYPE_TABLE;
	l2_0[ARM64_L2_IDX(0x00200000ULL)] = ARM64_PT_GPA(4) | ARM64_PTE_TYPE_TABLE;
	l2_0[ARM64_L2_IDX(ARM64_ADDR_GICD_BASE)] = ARM64_PT_GPA(5) | ARM64_PTE_TYPE_TABLE;

	l2_3[ARM64_L2_IDX(ARM64_ADDR_ITS_TABLES)] = ARM64_PT_GPA(6) | ARM64_PTE_TYPE_TABLE;
	l2_3[ARM64_L2_IDX(ARM64_ADDR_EXIT)] = ARM64_PT_GPA(7) | ARM64_PTE_TYPE_TABLE;
	l2_3[ARM64_L2_IDX(ARM64_ADDR_USER_CODE)] = ARM64_PT_GPA(8) | ARM64_PTE_TYPE_TABLE;
	l2_3[ARM64_L2_IDX(ARM64_ADDR_PT_BASE)] = ARM64_PT_GPA(9) | ARM64_PTE_TYPE_TABLE;

	const size_t pmd_size = 0x200000;
	size_t low0 = low_ram_size < pmd_size ? low_ram_size : pmd_size;
	arm64_map_l3_range(l3_low0, 0x00000000ULL, low0, norm_rw_xn);
	if (low_ram_size > pmd_size) {
		size_t low1 = low_ram_size - pmd_size;
		if (low1 > pmd_size)
			low1 = pmd_size;
		arm64_map_l3_range(l3_low1, pmd_size, low1, norm_rw_xn);
	}

	arm64_map_l3_range(l3_gic, ARM64_ADDR_GICD_BASE, SZ_64K, dev_rw_xn);
	arm64_map_l3_range(l3_gic, ARM64_ADDR_GITS_BASE, 2 * SZ_64K, dev_rw_xn);
	arm64_map_l3_range(l3_gic, ARM64_ADDR_GICR_BASE, KVM_MAX_VCPU * 2 * SZ_64K, dev_rw_xn);

	arm64_map_l3_range(l3_its, ARM64_ADDR_ITS_TABLES, its_size, norm_rw_xn);

	// Map ARM64_ADDR_EXIT as Device-nGnRnE so guest_uexit() translates through Stage-1
	// and hits KVM's unmapped GPA MMIO exit instead of taking a Stage-1 translation fault.
	arm64_map_l3_range(l3_exit, ARM64_ADDR_EXIT, KVM_PAGE_SIZE, dev_rw_xn);
	arm64_map_l3_range(l3_exit, ARM64_ADDR_DIRTY_PAGES, 2 * KVM_PAGE_SIZE, norm_rw_xn);

	arm64_map_l3_range(l3_code, ARM64_ADDR_USER_CODE, KVM_MAX_VCPU * KVM_PAGE_SIZE, norm_ro_x);
	arm64_map_l3_range(l3_code, SYZOS_ADDR_EXECUTOR_CODE, 4 * KVM_PAGE_SIZE, norm_ro_x);
	arm64_map_l3_range(l3_code, ARM64_ADDR_SCRATCH_CODE, KVM_PAGE_SIZE, norm_rw_x);

	arm64_map_l3_range(l3_high, ARM64_ADDR_PT_BASE, ARM64_PT_PAGES * KVM_PAGE_SIZE, norm_rw_xn);
	arm64_map_l3_range(l3_high, ARM64_ADDR_EL1_STACK_BOTTOM, KVM_MAX_VCPU * KVM_PAGE_SIZE, norm_rw_xn);
	arm64_map_l3_range(l3_high, ARM64_ADDR_EL2_STACK_BOTTOM, KVM_MAX_VCPU * KVM_PAGE_SIZE, norm_rw_xn);
}

static int setup_vm(int vmfd, void* host_mem, size_t mem_size, void** text_slot)
{
	// Guest physical memory layout (must be in sync with executor/kvm.h):
	// 0x00000000 - unused pages
	// 0x08000000 - GICv3 distributor region (MMIO, no memory allocated)
	// 0x08080000 - GICv3 ITS region (MMIO, no memory allocated)
	// 0x080a0000 - GICv3 redistributor region (MMIO, no memory allocated)
	// 0xc0000000 - GICv3 ITS tables (1.5 MiB)
	// 0xdddd0000 - unmapped IPA region for uexit MMIO exits (1 page, Stage-1 Device-nGnRnE)
	// 0xdddd1000 - writable region with KVM_MEM_LOG_DIRTY_PAGES to fuzz dirty ring (2 pages)
	// 0xeeee0000 - user code (4 pages)
	// 0xeeee8000 - executor guest code (4 pages)
	// 0xeeef0000 - scratch memory for code generated at runtime (1 page)
	// 0xfff00000 - Stage-1 page tables (10 pages)
	// 0xffff1000 - EL1 stacks, one page per vCPU (4 pages)
	// 0xffff8000 - EL2 stacks, one page per vCPU (4 pages)
	if (!host_mem) {
		errno = EINVAL;
		return -1;
	}
	// Clear host-supplied memory so stale usermem contents (stacks, scratch, ITS tables, tail pages)
	// do not leak across calls or restarts.
	memset(host_mem, 0, mem_size);
	struct addr_size allocator = {.addr = host_mem, .size = mem_size};
	int slot = 0; // Slot numbers do not matter, they just have to be different.

	struct addr_size host_text = alloc_guest_mem(&allocator, 4 * KVM_PAGE_SIZE);
	if (!host_text.addr) {
		errno = ENOMEM;
		return -1;
	}
	size_t syzos_size = install_syzos_code(host_text.addr, host_text.size);
	validate_guest_code(host_text.addr, syzos_size);
	if (vm_set_user_memory_region(vmfd, slot++, KVM_MEM_READONLY, SYZOS_ADDR_EXECUTOR_CODE,
				      host_text.size, (uintptr_t)host_text.addr))
		return -1;

	struct addr_size next = alloc_guest_mem(&allocator, 2 * KVM_PAGE_SIZE);
	if (!next.addr) {
		errno = ENOMEM;
		return -1;
	}
	if (vm_set_user_memory_region(vmfd, slot++, KVM_MEM_LOG_DIRTY_PAGES, ARM64_ADDR_DIRTY_PAGES,
				      next.size, (uintptr_t)next.addr))
		return -1;

	next = alloc_guest_mem(&allocator, KVM_MAX_VCPU * KVM_PAGE_SIZE);
	if (!next.addr) {
		errno = ENOMEM;
		return -1;
	}
	if (vm_set_user_memory_region(vmfd, slot++, KVM_MEM_READONLY, ARM64_ADDR_USER_CODE,
				      next.size, (uintptr_t)next.addr))
		return -1;
	if (text_slot)
		*text_slot = next.addr;

	next = alloc_guest_mem(&allocator, KVM_MAX_VCPU * KVM_PAGE_SIZE);
	if (!next.addr) {
		errno = ENOMEM;
		return -1;
	}
	if (vm_set_user_memory_region(vmfd, slot++, 0, ARM64_ADDR_EL1_STACK_BOTTOM,
				      next.size, (uintptr_t)next.addr))
		return -1;

	next = alloc_guest_mem(&allocator, KVM_MAX_VCPU * KVM_PAGE_SIZE);
	if (!next.addr) {
		errno = ENOMEM;
		return -1;
	}
	if (vm_set_user_memory_region(vmfd, slot++, 0, ARM64_ADDR_EL2_STACK_BOTTOM,
				      next.size, (uintptr_t)next.addr))
		return -1;

	next = alloc_guest_mem(&allocator, KVM_PAGE_SIZE);
	if (!next.addr) {
		errno = ENOMEM;
		return -1;
	}
	if (vm_set_user_memory_region(vmfd, slot++, 0, ARM64_ADDR_SCRATCH_CODE,
				      next.size, (uintptr_t)next.addr))
		return -1;

	// Allocate memory for the ITS tables: 64K for the device table, collection table, command queue, property table,
	// plus 64K * 4 CPUs for the pending tables, and 64K * 16 devices for the ITT tables.
	size_t its_size = (size_t)SZ_64K * (4 + KVM_MAX_VCPU + ITS_MAX_DEVICES);
	next = alloc_guest_mem(&allocator, its_size);
	if (!next.addr) {
		errno = ENOMEM;
		return -1;
	}
	if (vm_set_user_memory_region(vmfd, slot++, 0, ARM64_ADDR_ITS_TABLES,
				      next.size, (uintptr_t)next.addr))
		return -1;

	next = alloc_guest_mem(&allocator, ARM64_PT_PAGES * KVM_PAGE_SIZE);
	if (!next.addr) {
		errno = ENOMEM;
		return -1;
	}
	if (vm_set_user_memory_region(vmfd, slot++, 0, ARM64_ADDR_PT_BASE,
				      next.size, (uintptr_t)next.addr))
		return -1;
	void* pt_mem = next.addr;

	// Map the remaining pages at address 0.
	size_t low_ram_size = allocator.size;
	if (low_ram_size > 0) {
		next = alloc_guest_mem(&allocator, low_ram_size);
		if (vm_set_user_memory_region(vmfd, slot++, 0, 0, next.size, (uintptr_t)next.addr))
			return -1;
	}
	setup_arm64_stage1_pt(pt_mem, low_ram_size, its_size);
	return 0;
}
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_setup_cpu || __NR_syz_kvm_add_vcpu
// Set the value of the specified register.
static void vcpu_set_reg(int vcpu_fd, uint64 id, uint64 val)
{
	struct kvm_one_reg reg = {.id = id, .addr = (uint64)&val};
	ioctl(vcpu_fd, KVM_SET_ONE_REG, &reg);
}

// Set up CPU registers.
static void reset_cpu_regs(int cpufd, int cpu_id, size_t text_size)
{
	// PC points to the relative offset of guest_start() within the guest code, which enables
	// Stage-1 MMU before branching to guest_main().
	vcpu_set_reg(cpufd, KVM_ARM64_REGS_PC, executor_fn_guest_addr(guest_start));
	// Every vCPU needs its own stack: a vCPU that exits to the host stays suspended in the middle
	// of guest_main(), and another vCPU running in the meantime must not overwrite its frames.
	vcpu_set_reg(cpufd, KVM_ARM64_REGS_SP_EL1, ARM64_ADDR_EL1_STACK(cpu_id));
	// Initialize SP_EL2 as well in case KVM_ARM_VCPU_HAS_EL2 enters guest_main() in EL2h
	// (otherwise KVM resets SP_EL2 to 0x1de7ec7edbadc0de). Ignore -ENOENT on EL1-only vCPUs.
	vcpu_set_reg(cpufd, KVM_ARM64_REGS_SP_EL2, ARM64_ADDR_EL2_STACK(cpu_id));
	// Store the CPU ID in TPIDR_EL1.
	vcpu_set_reg(cpufd, KVM_ARM64_REGS_TPIDR_EL1, cpu_id);
	// Pass parameters to guest_main().
	vcpu_set_reg(cpufd, KVM_ARM64_REGS_X0, text_size);
	vcpu_set_reg(cpufd, KVM_ARM64_REGS_X1, cpu_id);
}

static void install_user_code(int cpufd, void* user_text_slot, int cpu_id, const void* text, size_t text_size)
{
	if ((cpu_id < 0) || (cpu_id >= KVM_MAX_VCPU))
		return;
	if (!user_text_slot)
		return;
	if (text_size > KVM_PAGE_SIZE)
		text_size = KVM_PAGE_SIZE;
	void* target = (void*)((uint64)user_text_slot + (KVM_PAGE_SIZE * cpu_id));
	memcpy(target, text, text_size);
	reset_cpu_regs(cpufd, cpu_id, text_size);
}

static void setup_cpu_with_opts(int vmfd, int cpufd, const struct kvm_opt* opt, int opt_count)
{
	uint32 features = 0;
	if (opt_count > 1)
		opt_count = 1;
	for (int i = 0; i < opt_count; i++) {
		uint64 typ = opt[i].typ;
		uint64 val = opt[i].val;
		switch (typ) {
		case 1:
			features = val;
			break;
		}
	}

	struct kvm_vcpu_init init;
	// Queries KVM for preferred CPU target type.
	ioctl(vmfd, KVM_ARM_PREFERRED_TARGET, &init);
	init.features[0] = features;
	// Use the modified struct kvm_vcpu_init to initialize the virtual CPU.
	int ret = ioctl(cpufd, KVM_ARM_VCPU_INIT, &init);
	if (ret == 0 && (features & (1U << KVM_ARM_VCPU_SVE))) {
		// KVM requires SVE-enabled vCPUs to be finalized before KVM_RUN.
		int feat = KVM_ARM_VCPU_SVE;
		ioctl(cpufd, KVM_ARM_VCPU_FINALIZE, &feat);
	}
}

#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_setup_cpu
// syz_kvm_setup_cpu(fd fd_kvmvm, cpufd fd_kvmcpu, usermem vma[1024], text ptr[in, array[kvm_text, 1]], ntext len[text], flags flags[kvm_setup_flags], opts ptr[in, array[kvm_setup_opt, 0:2]], nopt len[opts])
static volatile long syz_kvm_setup_cpu(volatile long a0, volatile long a1, volatile long a2, volatile long a3, volatile long a4, volatile long a5, volatile long a6, volatile long a7)
{
	const int vmfd = a0;
	const int cpufd = a1;
	void* const host_mem = (void*)a2;
	const struct kvm_text* const text_array_ptr = (struct kvm_text*)a3;
	const uintptr_t text_count = a4;
	const uintptr_t flags = a5;
	const struct kvm_opt* const opt_array_ptr = (struct kvm_opt*)a6;
	uintptr_t opt_count = a7;

	(void)flags;
	(void)opt_count;

	(void)text_count; // fuzzer can spoof count and we need just 1 text, so ignore text_count
	if (!host_mem || !text_array_ptr) {
		errno = EINVAL;
		return -1;
	}
	int text_type = text_array_ptr[0].typ;
	const void* text = text_array_ptr[0].text;
	size_t text_size = text_array_ptr[0].size;
	(void)text_type;

	void* user_text_slot = NULL;
	if (setup_vm(vmfd, host_mem, KVM_GUEST_MEM_SIZE, &user_text_slot))
		return -1;
	setup_cpu_with_opts(vmfd, cpufd, opt_array_ptr, opt_count);

	// Assume CPU is 0.
	install_user_code(cpufd, user_text_slot, 0, text, text_size);
	return 0;
}
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_setup_syzos_vm || __NR_syz_kvm_add_vcpu
struct kvm_syz_vm {
	int vmfd;
	int next_cpu_id;
	void* user_text;
};
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_setup_syzos_vm

static long syz_kvm_setup_syzos_vm(volatile long a0, volatile long a1)
{
	const int vmfd = a0;
	void* host_mem = (void*)a1;

	if (!host_mem) {
		errno = EINVAL;
		return -1;
	}
	void* user_text_slot = NULL;
	struct kvm_syz_vm* ret = (struct kvm_syz_vm*)host_mem;
	host_mem = (void*)((uint64)host_mem + KVM_PAGE_SIZE);
	if (setup_vm(vmfd, host_mem, KVM_GUEST_MEM_SIZE - KVM_PAGE_SIZE, &user_text_slot))
		return -1;
	ret->vmfd = vmfd;
	ret->next_cpu_id = 0;
	ret->user_text = user_text_slot;
	return (long)ret;
}
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_add_vcpu
static long syz_kvm_add_vcpu(volatile long a0, volatile long a1, volatile long a2, volatile long a3)
{
	struct kvm_syz_vm* vm = (struct kvm_syz_vm*)a0;
	struct kvm_text* utext = (struct kvm_text*)a1;
	const struct kvm_opt* const opt_array_ptr = (struct kvm_opt*)a2;
	uintptr_t opt_count = a3;

	if (!vm || !utext) {
		errno = EINVAL;
		return -1;
	}
	const void* text = utext->text;
	size_t text_size = utext->size;
	if (vm->next_cpu_id == KVM_MAX_VCPU) {
		errno = ENOMEM;
		return -1;
	}
	int cpu_id = vm->next_cpu_id;
	int cpufd = ioctl(vm->vmfd, KVM_CREATE_VCPU, cpu_id);
	if (cpufd == -1)
		return -1;
	// Only increment next_cpu_id if CPU creation succeeded.
	vm->next_cpu_id++;
	setup_cpu_with_opts(vm->vmfd, cpufd, opt_array_ptr, opt_count);
	install_user_code(cpufd, vm->user_text, cpu_id, text, text_size);
	return cpufd;
}
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_vgic_v3_setup
static int kvm_set_device_attr(int dev_fd, uint32 group, uint64 attr, void* val)
{
	struct kvm_device_attr kvmattr = {
	    .flags = 0,
	    .group = group,
	    .attr = attr,
	    .addr = (uintptr_t)val,
	};

	return ioctl(dev_fd, KVM_SET_DEVICE_ATTR, &kvmattr);
}

static int kvm_create_device(int vm_fd, int type)
{
	struct kvm_create_device create_dev = {
	    .type = (uint32)type,
	    .fd = (uint32)-1,
	    .flags = 0,
	};

	if (ioctl(vm_fd, KVM_CREATE_DEVICE, &create_dev) != -1)
		return create_dev.fd;
	else
		return -1;
}

#define REDIST_REGION_ATTR_ADDR(count, base, flags, index) \
	(((uint64)(count) << 52) |                         \
	 ((uint64)((base) >> 16) << 16) |                  \
	 ((uint64)(flags) << 12) |                         \
	 index)

// Set up the VGICv3 interrupt controller.
// syz_kvm_vgic_v3_setup(fd fd_kvmvm, ncpus flags[kvm_num_cpus], nirqs flags[kvm_num_irqs])
static long syz_kvm_vgic_v3_setup(volatile long a0, volatile long a1, volatile long a2)
{
	const int vm_fd = a0;
	const int nr_vcpus = a1;
	const int want_nr_irq = a2;

	int vgic_fd = kvm_create_device(vm_fd, KVM_DEV_TYPE_ARM_VGIC_V3);
	if (vgic_fd == -1)
		return -1;

	uint32 nr_irq = want_nr_irq;
	int ret = kvm_set_device_attr(vgic_fd, KVM_DEV_ARM_VGIC_GRP_NR_IRQS, 0, &nr_irq);
	if (ret == -1) {
		close(vgic_fd);
		return -1;
	}

	uint64 gicd_base_gpa = ARM64_ADDR_GICD_BASE;
	ret = kvm_set_device_attr(vgic_fd, KVM_DEV_ARM_VGIC_GRP_ADDR, KVM_VGIC_V3_ADDR_TYPE_DIST, &gicd_base_gpa);
	if (ret == -1) {
		close(vgic_fd);
		return -1;
	}
	uint64 redist_attr = REDIST_REGION_ATTR_ADDR(nr_vcpus, ARM64_ADDR_GICR_BASE, 0, 0);
	ret = kvm_set_device_attr(vgic_fd, KVM_DEV_ARM_VGIC_GRP_ADDR, KVM_VGIC_V3_ADDR_TYPE_REDIST_REGION, &redist_attr);
	if (ret == -1) {
		close(vgic_fd);
		return -1;
	}

	ret = kvm_set_device_attr(vgic_fd, KVM_DEV_ARM_VGIC_GRP_CTRL, KVM_DEV_ARM_VGIC_CTRL_INIT, NULL);
	if (ret == -1) {
		close(vgic_fd);
		return -1;
	}

	return vgic_fd;
}
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_assert_syzos_uexit
static long syz_kvm_assert_syzos_uexit(volatile long a0, volatile long a1,
				       volatile long a2)
{
#if !SYZ_EXECUTOR
	int cpufd = (int)a0;
#endif
	struct kvm_run* run = (struct kvm_run*)a1;
	uint64 expect = a2;

	if (!run || (run->exit_reason != KVM_EXIT_MMIO) ||
	    (run->mmio.phys_addr != ARM64_ADDR_UEXIT)) {
#if !SYZ_EXECUTOR
		fprintf(stderr, "[SYZOS-DEBUG] Assertion Triggered on VCPU %d\n", cpufd);
#endif
		errno = EINVAL;
		return -1;
	}

	uint64 actual_code = ((uint64*)(run->mmio.data))[0];
	if (actual_code != expect) {
#if !SYZ_EXECUTOR
		fprintf(stderr, "[SYZOS-DEBUG] Exit Code Mismatch on VCPU %d\n", cpufd);
		fprintf(stderr, "   Expected: 0x%lx\n", (unsigned long)expect);
		fprintf(stderr, "   Actual:   0x%lx\n",
			(unsigned long)actual_code);
#endif
		errno = EDOM;
		return -1;
	}
	return 0;
}
#endif

#if SYZ_EXECUTOR || __NR_syz_kvm_assert_reg
static long syz_kvm_assert_reg(volatile long a0, volatile long a1, volatile long a2)
{
	int vcpu_fd = (int)a0;
	uint64 id = (uint64)a1;
	uint64 expect = a2, val = 0;

	struct kvm_one_reg reg = {.id = id, .addr = (uint64)&val};
	int ret = ioctl(vcpu_fd, KVM_GET_ONE_REG, &reg);
	if (ret)
		return ret;
	if (val != expect) {
		errno = EDOM;
		return -1;
	}
	return 0;
}
#endif

#endif // EXECUTOR_COMMON_KVM_ARM64_H
