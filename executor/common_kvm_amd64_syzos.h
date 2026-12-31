// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

#ifndef EXECUTOR_COMMON_KVM_AMD64_SYZOS_H
#define EXECUTOR_COMMON_KVM_AMD64_SYZOS_H

// This file provides guest code running inside the AMD64 KVM.

#include <linux/kvm.h>
#include <stdbool.h>

#include "common_kvm_syzos.h"
#include "kvm.h"

// There are no particular rules to assign numbers here, but changing them will
// result in losing some existing reproducers. Therefore, we try to leave spaces
// between unrelated IDs.
// Remember these constants must match those in sys/linux/dev_kvm_amd64.txt.
typedef enum {
	SYZOS_API_UEXIT = 0,
	SYZOS_API_CODE = 10,
	SYZOS_API_CPUID = 100,
	SYZOS_API_WRMSR = 101,
	SYZOS_API_RDMSR = 102,
	SYZOS_API_WR_CRN = 103,
	SYZOS_API_WR_DRN = 104,
	SYZOS_API_IN_DX = 105,
	SYZOS_API_OUT_DX = 106,
	SYZOS_API_MEMWRITE = 110,
	SYZOS_API_SMM_LOAD_CODE = 120,
	SYZOS_API_HYPERCALL = 130,
	SYZOS_API_SET_IRQ_HANDLER = 200,
	SYZOS_API_ENABLE_NESTED = 300,
	SYZOS_API_NESTED_CREATE_VM = 301,
	SYZOS_API_NESTED_LOAD_CODE = 302,
	SYZOS_API_NESTED_VMLAUNCH = 303,
	SYZOS_API_NESTED_VMRESUME = 304,
	SYZOS_API_NESTED_LOAD_SYZOS = 310,
	SYZOS_API_NESTED_SET_STATE_PAGES = 320,
	SYZOS_API_NESTED_MAP_PAGES = 321,
	SYZOS_API_NESTED_INTEL_VMWRITE_MASK = 340,
	SYZOS_API_NESTED_INTEL_MSR_LIST_ADD = 341,
	SYZOS_API_NESTED_INTEL_INVEPT = 342,
	SYZOS_API_NESTED_INTEL_INVVPID = 343,
	SYZOS_API_NESTED_INTEL_EPTP_LIST_SET = 344,
	SYZOS_API_NESTED_INTEL_VMFUNC = 345,
	SYZOS_API_NESTED_INTEL_VMREAD = 346,
	SYZOS_API_NESTED_INTEL_VMWRITE = 347,
	SYZOS_API_NESTED_INTEL_EVMCS_ENABLE = 348,
	SYZOS_API_NESTED_INTEL_EVMCS_WRITE_MASK = 349,
	SYZOS_API_NESTED_INTEL_POST_INTR = 350,
	SYZOS_API_NESTED_INTEL_INJECT_EVENT = 351,
	SYZOS_API_NESTED_AMD_VMCB_WRITE_MASK = 380,
	SYZOS_API_NESTED_AMD_INVLPGA = 381,
	SYZOS_API_NESTED_AMD_STGI = 382,
	SYZOS_API_NESTED_AMD_CLGI = 383,
	SYZOS_API_NESTED_AMD_INJECT_EVENT = 384,
	SYZOS_API_NESTED_AMD_SET_INTERCEPT = 385,
	SYZOS_API_NESTED_AMD_VMLOAD = 386,
	SYZOS_API_NESTED_AMD_VMSAVE = 387,
	SYZOS_API_NESTED_AMD_VIRT_INTR = 388,
	SYZOS_API_RD_CRN = 389,
	SYZOS_API_RD_DRN = 390,
	SYZOS_API_NESTED_AMD_VMRUN_PAGING32 = 391,
	SYZOS_API_CLTS = 392,
	SYZOS_API_LMSW = 393,
	SYZOS_API_SMM_STATE_WRITE_MASK = 394,
	SYZOS_API_XSETBV = 395,
	SYZOS_API_MEM_AVX = 396,
	SYZOS_API_TASK_SWITCH = 397,
	SYZOS_API_MEM_SSE = 398,
	SYZOS_API_NESTED_AMD_NPT32_PATCH_PTE = 399,
	SYZOS_API_WRMSR_MASK = 400,
	SYZOS_API_STOP, // Must be the last one
} syzos_api_id;

// Pages referenced by the nested VMCS/VMCB that SYZOS_API_NESTED_SET_STATE_PAGES can relocate.
// MSRPM and IOPM are supported on both Intel and AMD, the rest are Intel-only.
typedef enum {
	NESTED_PAGE_APIC_ACCESS = 0, // Intel: APIC-access page.
	NESTED_PAGE_VAPIC = 10, // Intel: virtual-APIC page.
	NESTED_PAGE_MSRPM = 20, // Intel: MSR bitmap; AMD: MSR permission map.
	NESTED_PAGE_IOPM = 30, // Intel: I/O bitmaps A and B; AMD: I/O permission map.
	NESTED_PAGE_POSTED_INTR = 40, // Intel: posted-interrupt descriptor.
	NESTED_PAGE_PML = 50, // Intel: page-modification log.
	NESTED_PAGE_EPTP_LIST = 60, // Intel: VMFUNC EPTP list page.
	NESTED_PAGE_VMREAD_BITMAP = 70, // Intel: VMREAD bitmap.
	NESTED_PAGE_VMWRITE_BITMAP = 80, // Intel: VMWRITE bitmap.
	NESTED_PAGE_SHADOW_VMCS = 90, // Intel: shadow VMCS (VMCS link pointer).
} nested_page_type;

typedef enum {
	NESTED_EVMCS_FLAG_NONE = 0,
	NESTED_EVMCS_FLAG_ENABLE = 1 << 0,
	NESTED_EVMCS_FLAG_NESTED_FLUSH = 1 << 1,
} nested_evmcs_flags;

typedef enum {
	NESTED_PI_FLAG_SET_ON = 1 << 0,
	NESTED_PI_FLAG_SEND_SELF_IPI = 1 << 1,
	NESTED_PI_FLAG_VIRT_X2APIC = 1 << 2,
	NESTED_PI_FLAG_APIC_ACCESS = 1 << 3,
} nested_pi_flags;

typedef enum {
	NESTED_AMD_VINTR_V_IRQ = 1 << 0,
	NESTED_AMD_VINTR_IGN_TPR = 1 << 1,
	NESTED_AMD_VINTR_MASKING = 1 << 2,
	NESTED_AMD_VINTR_VGIF_ENABLE = 1 << 3,
	NESTED_AMD_VINTR_VGIF_SET = 1 << 4,
	NESTED_AMD_VINTR_VNMI_ENABLE = 1 << 5,
	NESTED_AMD_VINTR_VNMI_PENDING = 1 << 6,
	NESTED_AMD_VINTR_INTERCEPT_VINTR = 1 << 7,
	NESTED_AMD_VINTR_CLEAR_INTERCEPT_INTR = 1 << 8,
	NESTED_AMD_VINTR_SEND_SELF_IPI = 1 << 9,
	NESTED_AMD_VINTR_SEND_SELF_NMI = 1 << 10,
} nested_amd_vintr_flags;

typedef enum {
	NESTED_AMD_NPT_MODE_32BIT_4K = 0,
	NESTED_AMD_NPT_MODE_32BIT_4M = 1,
	NESTED_AMD_NPT_MODE_PAE_4K = 2,
	NESTED_AMD_NPT_MODE_PAE_2M = 3,
} nested_amd_npt_paging_mode;

typedef enum {
	NESTED_AMD_NPT32_CR0_WP = 1 << 0,
	NESTED_AMD_NPT32_GMET = 1 << 1,
	NESTED_AMD_NPT32_EFER_NXE = 1 << 2,
	NESTED_AMD_NPT32_RO_SCRATCH = 1 << 3,
	NESTED_AMD_NPT32_MAP_EXIT = 1 << 4,
} nested_amd_npt32_flags;

typedef enum {
	NESTED_AMD_NPT32_PATCH_UNLINK_PDE = 1 << 0,
} nested_amd_npt32_patch_flags;

typedef enum {
	NESTED_INTEL_INJECT_VALID = 1 << 0,
	NESTED_INTEL_INJECT_ERRCODE = 1 << 1,
	NESTED_INTEL_INJECT_TRAP_EXC = 1 << 2,
	NESTED_INTEL_INJECT_SET_IF = 1 << 3,
	NESTED_INTEL_INJECT_BLOCK_STI = 1 << 4,
	NESTED_INTEL_INJECT_BLOCK_MOV_SS = 1 << 5,
	NESTED_INTEL_INJECT_BLOCK_NMI = 1 << 6,
} nested_intel_inject_flags;

// Flags for SYZOS_API_MEM_AVX.
#define SYZOS_AVX_MEM_STORE (1ULL << 0)
#define SYZOS_AVX_MEM_256 (1ULL << 1)

// Flags for SYZOS_API_MEM_SSE.
#define SYZOS_SSE_MEM_STORE (1ULL << 0)
#define SYZOS_SSE_MEM_ALIGNED (1ULL << 1)
#define SYZOS_SSE_MEM_MMX (1ULL << 2)

typedef enum {
	SYZOS_TASK_SWITCH_CALL = 0,
	SYZOS_TASK_SWITCH_JMP = 1,
	SYZOS_TASK_SWITCH_GATE = 2,
} syzos_task_switch_mode;

typedef enum {
	SYZOS_TASK_SWITCH_BAD_DPL = 1 << 0,
	SYZOS_TASK_SWITCH_BAD_LIMIT = 1 << 1,
	SYZOS_TASK_SWITCH_BAD_SEL = 1 << 2,
	SYZOS_TASK_SWITCH_NOT_PRESENT = 1 << 3,
} syzos_task_switch_flags;

// Architectural CPUID, APIC, RFLAGS, and VMCS/VMCB event-injection constants.
#define X86_CPUID_1_ECX_VMX (1U << 5)
#define X86_CPUID_1_ECX_X2APIC (1U << 21)
#define X86_CPUID_EXT_MAX_LEAF 0x80000000U
#define X86_CPUID_EXT_FEATURES_LEAF 0x80000001U
#define X86_CPUID_EXT_SVM (1U << 2)
#define X86_CPUID_EXT_EDX_NX (1U << 20)
#define X86_CPUID_SVM_FEATURES 0x8000000aU
#define X86_CPUID_SVM_EDX_VGIF (1U << 16)
#define X86_CPUID_SVM_EDX_GMET (1U << 17)
#define X86_CPUID_SVM_EDX_VNMI (1U << 25)
#define X86_APIC_SVR_SW_ENABLE (1ULL << 8)
#define X86_APIC_SVR_SPURIOUS_VEC 0xffULL
#define X86_RFLAGS_IF (1ULL << 9)
#define X86_PI_DESC_SIZE 64
#define X86_IDT_GATE_INTR64 0x8E
// Little-endian 3-byte hypercall instruction followed by 1-byte `ret` (`0xc3`).
#define X86_INSN_VMCALL_RET 0xc3c1010fU
#define X86_INSN_VMMCALL_RET 0xc3d9010fU
#define X86_SYZOS_UEXIT_INSN_LEN 3
#define X86_SYZOS_L2_GUEST_STACK_TOP (X86_SYZOS_ADDR_STACK_BOTTOM + KVM_PAGE_SIZE - 8)
#define VMX_INTR_INFO_ERRCODE (1U << 11)
#define VMX_INTR_INFO_VALID (1U << 31)
#define VMX_INTR_STATE_BLOCK_STI (1ULL << 0)
#define VMX_INTR_STATE_BLOCK_MOV_SS (1ULL << 1)
#define VMX_INTR_STATE_BLOCK_NMI (1ULL << 3)
#define SVM_EVENTINJ_FLAG_VALID (1ULL << 0)
#define SVM_EVENTINJ_FLAG_ERRCODE (1ULL << 1)
#define SVM_EVENTINJ_EV (1ULL << 11)
#define SVM_EVENTINJ_V (1ULL << 31)

// Non-VMCS Hyper-V fields mutated by SYZOS_API_NESTED_INTEL_EVMCS_WRITE_MASK.
typedef enum {
	NESTED_EVMCS_FIELD_REVISION_ID = 0,
	NESTED_EVMCS_FIELD_ABORT = 1,
	NESTED_EVMCS_FIELD_HV_CLEAN_FIELDS = 2,
	NESTED_EVMCS_FIELD_HV_SYNTHETIC_CONTROLS = 3,
	NESTED_EVMCS_FIELD_HV_ENLIGHTENMENTS_CONTROL = 4,
	NESTED_EVMCS_FIELD_HV_VP_ID = 5,
	NESTED_EVMCS_FIELD_HV_VM_ID = 6,
	NESTED_EVMCS_FIELD_PARTITION_ASSIST_PAGE = 7,
	NESTED_EVMCS_FIELD_VP_ASSIST_ENLIGHTEN_VMENTRY = 8,
	NESTED_EVMCS_FIELD_VP_ASSIST_CURRENT_NESTED_VMCS = 9,
	NESTED_EVMCS_FIELD_VP_ASSIST_NESTED_CONTROL = 10,
	NESTED_EVMCS_FIELD_PA_TLB_LOCK_COUNT = 11,
} nested_evmcs_field;

struct api_call_uexit {
	struct api_call_header header;
	uint64 exit_code;
};

struct api_call_code {
	struct api_call_header header;
	uint8 insns[];
};

struct api_call_smm_load_code {
	struct api_call_header header;
	uint8 insns[];
};

struct api_call_nested_load_code {
	struct api_call_header header;
	uint64 vm_id;
	uint8 insns[];
};

struct api_call_nested_load_syzos {
	struct api_call_header header;
	uint64 vm_id;
	uint64 unused_pages;
	uint8 program[];
};

struct api_call_cpuid {
	struct api_call_header header;
	uint32 eax;
	uint32 ecx;
};

typedef enum {
	SYZOS_HCALL_INSN_AUTO = 0,
	SYZOS_HCALL_INSN_VMCALL = 1,
	SYZOS_HCALL_INSN_VMMCALL = 2,
	SYZOS_HCALL_INSN_PAGE = 3,
} syzos_hcall_insn;

#define SYZOS_HCALL_FLAG_UEXIT_RET (1ULL << 0)
#define SYZOS_HCALL_FLAG_DATA_RBX (1ULL << 1)
#define SYZOS_HCALL_FLAG_DATA_RDX (1ULL << 2)
#define SYZOS_HCALL_FLAG_DATA_RDI (1ULL << 3)
#define SYZOS_HCALL_FLAG_DATA_RSI (1ULL << 4)
#define SYZOS_HCALL_FLAG_OUT_R8 (1ULL << 5)
#define SYZOS_HCALL_FLAG_XMM (1ULL << 6)
#define SYZOS_HCALL_DATA_MASK \
	(SYZOS_HCALL_FLAG_DATA_RBX | SYZOS_HCALL_FLAG_DATA_RDX | SYZOS_HCALL_FLAG_DATA_RDI | SYZOS_HCALL_FLAG_DATA_RSI)

struct api_call_hypercall {
	struct api_call_header header;
	uint64 insn;
	uint64 flags;
	uint64 target;
	uint64 rax;
	uint64 rbx;
	uint64 rcx;
	uint64 rdx;
	uint64 rsi;
	uint64 rdi;
	uint64 r8;
	uint64 r9;
	uint64 r10;
	uint8 data[];
};

struct syzos_hcall_regs {
	uint64 rax;
	uint64 rbx;
	uint64 rcx;
	uint64 rdx;
	uint64 rsi;
	uint64 rdi;
	uint64 r8;
	uint64 r9;
	uint64 r10;
};

struct api_call_memwrite {
	struct api_call_header header;
	uint64 base_addr;
	uint64 offset;
	uint64 value;
	uint64 len;
};

struct api_call_nested_intel_inject_event {
	struct api_call_header header;
	uint64 vm_id;
	uint64 vector;
	uint64 type;
	uint64 error_code;
	uint64 insn_len;
	uint64 flags;
};

struct api_call_nested_amd_npt32_patch {
	struct api_call_header header;
	uint64 vm_id;
	uint64 gpa;
	uint64 set_mask;
	uint64 unset_mask;
	uint64 flip_mask;
	uint64 flags;
};

// This struct must match the push/pop order in nested_vm_exit_handler_intel_asm().
struct l2_guest_regs {
	uint64 rax, rbx, rcx, rdx, rsi, rdi, rbp;
	uint64 r8, r9, r10, r11, r12, r13, r14, r15;
};

struct hv_nested_enlightenments_control {
	union {
		uint32 as_uint32;
		struct {
			uint32 directhypercall : 1;
			uint32 reserved : 31;
		};
	} features;
	union {
		uint32 as_uint32;
		struct {
			uint32 inter_partition_comm : 1;
			uint32 reserved : 31;
		};
	} hypercall_controls;
};

struct hv_vp_assist_page {
	uint32 apic_assist;
	uint32 reserved1;
	uint32 vtl_entry_reason;
	uint32 vtl_reserved;
	uint64 vtl_ret_x64rax;
	uint64 vtl_ret_x64rcx;
	struct hv_nested_enlightenments_control nested_control;
	uint8 enlighten_vmentry;
	uint8 reserved2[7];
	uint64 current_nested_vmcs;
	uint8 synthetic_time_unhalted_timer_expired;
	uint8 reserved3[7];
	uint8 virtualization_fault_information[40];
	uint8 reserved4[8];
	uint8 intercept_message[256];
	uint8 vtl_ret_actions[256];
} __attribute__((packed));

struct hv_enlightened_vmcs {
	uint32 revision_id;
	uint32 abort;
	uint16 host_es_selector;
	uint16 host_cs_selector;
	uint16 host_ss_selector;
	uint16 host_ds_selector;
	uint16 host_fs_selector;
	uint16 host_gs_selector;
	uint16 host_tr_selector;
	uint16 padding16_1;
	uint64 host_ia32_pat;
	uint64 host_ia32_efer;
	uint64 host_cr0;
	uint64 host_cr3;
	uint64 host_cr4;
	uint64 host_ia32_sysenter_esp;
	uint64 host_ia32_sysenter_eip;
	uint64 host_rip;
	uint32 host_ia32_sysenter_cs;
	uint32 pin_based_vm_exec_control;
	uint32 vm_exit_controls;
	uint32 secondary_vm_exec_control;
	uint64 io_bitmap_a;
	uint64 io_bitmap_b;
	uint64 msr_bitmap;
	uint16 guest_es_selector;
	uint16 guest_cs_selector;
	uint16 guest_ss_selector;
	uint16 guest_ds_selector;
	uint16 guest_fs_selector;
	uint16 guest_gs_selector;
	uint16 guest_ldtr_selector;
	uint16 guest_tr_selector;
	uint32 guest_es_limit;
	uint32 guest_cs_limit;
	uint32 guest_ss_limit;
	uint32 guest_ds_limit;
	uint32 guest_fs_limit;
	uint32 guest_gs_limit;
	uint32 guest_ldtr_limit;
	uint32 guest_tr_limit;
	uint32 guest_gdtr_limit;
	uint32 guest_idtr_limit;
	uint32 guest_es_ar_bytes;
	uint32 guest_cs_ar_bytes;
	uint32 guest_ss_ar_bytes;
	uint32 guest_ds_ar_bytes;
	uint32 guest_fs_ar_bytes;
	uint32 guest_gs_ar_bytes;
	uint32 guest_ldtr_ar_bytes;
	uint32 guest_tr_ar_bytes;
	uint64 guest_es_base;
	uint64 guest_cs_base;
	uint64 guest_ss_base;
	uint64 guest_ds_base;
	uint64 guest_fs_base;
	uint64 guest_gs_base;
	uint64 guest_ldtr_base;
	uint64 guest_tr_base;
	uint64 guest_gdtr_base;
	uint64 guest_idtr_base;
	uint64 padding64_1[3];
	uint64 vm_exit_msr_store_addr;
	uint64 vm_exit_msr_load_addr;
	uint64 vm_entry_msr_load_addr;
	uint64 cr3_target_value0;
	uint64 cr3_target_value1;
	uint64 cr3_target_value2;
	uint64 cr3_target_value3;
	uint32 page_fault_error_code_mask;
	uint32 page_fault_error_code_match;
	uint32 cr3_target_count;
	uint32 vm_exit_msr_store_count;
	uint32 vm_exit_msr_load_count;
	uint32 vm_entry_msr_load_count;
	uint64 tsc_offset;
	uint64 virtual_apic_page_addr;
	uint64 vmcs_link_pointer;
	uint64 guest_ia32_debugctl;
	uint64 guest_ia32_pat;
	uint64 guest_ia32_efer;
	uint64 guest_pdptr0;
	uint64 guest_pdptr1;
	uint64 guest_pdptr2;
	uint64 guest_pdptr3;
	uint64 guest_pending_dbg_exceptions;
	uint64 guest_sysenter_esp;
	uint64 guest_sysenter_eip;
	uint32 guest_activity_state;
	uint32 guest_sysenter_cs;
	uint64 cr0_guest_host_mask;
	uint64 cr4_guest_host_mask;
	uint64 cr0_read_shadow;
	uint64 cr4_read_shadow;
	uint64 guest_cr0;
	uint64 guest_cr3;
	uint64 guest_cr4;
	uint64 guest_dr7;
	uint64 host_fs_base;
	uint64 host_gs_base;
	uint64 host_tr_base;
	uint64 host_gdtr_base;
	uint64 host_idtr_base;
	uint64 host_rsp;
	uint64 ept_pointer;
	uint16 virtual_processor_id;
	uint16 padding16_2[3];
	uint64 padding64_2[5];
	uint64 guest_physical_address;
	uint32 vm_instruction_error;
	uint32 vm_exit_reason;
	uint32 vm_exit_intr_info;
	uint32 vm_exit_intr_error_code;
	uint32 idt_vectoring_info_field;
	uint32 idt_vectoring_error_code;
	uint32 vm_exit_instruction_len;
	uint32 vmx_instruction_info;
	uint64 exit_qualification;
	uint64 exit_io_instruction_ecx;
	uint64 exit_io_instruction_esi;
	uint64 exit_io_instruction_edi;
	uint64 exit_io_instruction_eip;
	uint64 guest_linear_address;
	uint64 guest_rsp;
	uint64 guest_rflags;
	uint32 guest_interruptibility_info;
	uint32 cpu_based_vm_exec_control;
	uint32 exception_bitmap;
	uint32 vm_entry_controls;
	uint32 vm_entry_intr_info_field;
	uint32 vm_entry_exception_error_code;
	uint32 vm_entry_instruction_len;
	uint32 tpr_threshold;
	uint64 guest_rip;
	uint32 hv_clean_fields;
	uint32 padding32_1;
	uint32 hv_synthetic_controls;
	union {
		uint32 as_uint32;
		struct {
			uint32 nested_flush_hypercall : 1;
			uint32 msr_bitmap : 1;
			uint32 reserved : 30;
		};
	} hv_enlightenments_control;
	uint32 hv_vp_id;
	uint32 padding32_2;
	uint64 hv_vm_id;
	uint64 partition_assist_page;
	uint64 padding64_4[4];
	uint64 guest_bndcfgs;
	uint64 guest_ia32_perf_global_ctrl;
	uint64 guest_ia32_s_cet;
	uint64 guest_ssp;
	uint64 guest_ia32_int_ssp_table_addr;
	uint64 guest_ia32_lbr_ctl;
	uint64 padding64_5[2];
	uint64 xss_exit_bitmap;
	uint64 encls_exiting_bitmap;
	uint64 host_ia32_perf_global_ctrl;
	uint64 tsc_multiplier;
	uint64 host_ia32_s_cet;
	uint64 host_ssp;
	uint64 host_ia32_int_ssp_table_addr;
	uint64 padding64_6;
} __attribute__((packed));

// AMD64-specific flags for mem_region.
#define MEM_REGION_FLAG_GPA0 (1 << 5)
#define MEM_REGION_FLAG_REMAINING (1 << 7)

struct syzos_boot_args {
	uint32 region_count;
	uint32 reserved;
	struct mem_region regions[];
};

struct syzos_smm_state_patch {
	uint32 state_offset;
	uint32 reserved;
	uint64 set_mask;
	uint64 and_mask;
	uint64 flip_mask;
};

struct syzos_globals {
	uint64 alloc_offset;
	uint64 total_size;
	uint64 reserved_unused_end;
	uint32 unused_lock;
	uint64 text_sizes[KVM_MAX_VCPU];
	struct l2_guest_regs l2_ctx[KVM_MAX_VCPU][KVM_MAX_L2_VMS];
	uint64 active_vm_id[KVM_MAX_VCPU];
	uint64 vendor;
	uint8 evmcs_enabled[KVM_MAX_VCPU][KVM_MAX_L2_VMS];
	uint8 hv_vp_assist_enabled[KVM_MAX_VCPU];
	// 1-based VM index (vm_id + 1) currently active in hv_vp_assist_page, or 0 if none.
	uint8 active_evmcs_vm[KVM_MAX_VCPU];
	uint8 has_irqchip;
	uint8 vm_created[KVM_MAX_VCPU][KVM_MAX_L2_VMS];
	uint32 svm_features_edx;
	uint8 svm_features_valid;
	uint8 l1_paging32_init;
	uint8 npt32_valid[KVM_MAX_VCPU];
	uint8 npt32_vm_id[KVM_MAX_VCPU];
	uint8 npt32_mode[KVM_MAX_VCPU];
	uint64 npt32_flags[KVM_MAX_VCPU];
	struct syzos_smm_state_patch smm_patch;
};

#ifdef __cplusplus
#define SYZOS_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define SYZOS_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

SYZOS_STATIC_ASSERT(sizeof(struct syzos_globals) <= KVM_PAGE_SIZE, "syzos_globals must fit in one page");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, rax) == 0, "syzos_hcall_regs.rax offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, rbx) == 8, "syzos_hcall_regs.rbx offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, rcx) == 16, "syzos_hcall_regs.rcx offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, rdx) == 24, "syzos_hcall_regs.rdx offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, rsi) == 32, "syzos_hcall_regs.rsi offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, rdi) == 40, "syzos_hcall_regs.rdi offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, r8) == 48, "syzos_hcall_regs.r8 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, r9) == 56, "syzos_hcall_regs.r9 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct syzos_hcall_regs, r10) == 64, "syzos_hcall_regs.r10 offset");

#ifdef __cplusplus
extern "C" {
#endif
// These three are called from raw inline assembly (`call guest_uexit` etc.),
// which is invisible to the compiler's call graph. A plain `static` definition
// can end up assigned to a different LTO partition than its asm caller and never
// get linked in, even with __attribute__((used)), which only forces the
// definition to be emitted, not to be resolvable from another partition's
// object file. They're kept non-static so they always get external linkage
// instead. They can't be `inline` either: GUEST_CODE places them in a fixed
// "guest" section that gets copied wholesale into VM guest memory, and GCC's
// vague/COMDAT linkage for inline functions conflicts with that fixed section
// placement. The executor and each generated C reproducer are built as a single
// translation unit, so there's no ODR risk from the external linkage. clang-tidy's
// misc-definitions-in-headers is silenced explicitly on each definition below.
GUEST_CODE void guest_uexit(uint64 exit_code);
GUEST_CODE void nested_vm_exit_handler_intel(struct l2_guest_regs* regs);
GUEST_CODE void nested_vm_exit_handler_amd(uint64 exit_reason, struct l2_guest_regs* regs);
#ifdef __cplusplus
}
#endif
GUEST_CODE static void guest_fatal(uint64 exit_code) __attribute__((noreturn));
GUEST_CODE static void guest_memcpy(void* dst, void* src, int size);
GUEST_CODE static uint64 api_call_min_size(uint64 call_id);
GUEST_CODE static void guest_execute_code(uint8* insns, uint64 size);
GUEST_CODE static void guest_handle_cpuid(uint32 eax, uint32 ecx);
GUEST_CODE static void guest_handle_wrmsr(uint64 reg, uint64 val);
GUEST_CODE static void guest_handle_rdmsr(uint64 reg);
GUEST_CODE static void guest_handle_wr_crn(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_rd_crn(struct api_call_1* cmd);
GUEST_CODE static void guest_handle_wr_drn(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_rd_drn(struct api_call_1* cmd);
GUEST_CODE static void guest_handle_in_dx(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_out_dx(struct api_call_3* cmd);
GUEST_CODE static void guest_handle_memwrite(struct api_call_memwrite* cmd);
GUEST_CODE static void guest_handle_smm_load_code(struct api_call_smm_load_code* cmd);
GUEST_CODE static void guest_handle_hypercall(struct api_call_hypercall* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_set_irq_handler(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_enable_nested(struct api_call_1* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_create_vm(struct api_call_1* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_load_code(struct api_call_nested_load_code* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_load_syzos(struct api_call_nested_load_syzos* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_set_state_pages(struct api_call_3* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_map_pages(struct api_call_5* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_vmentry(struct api_call_1* cmd, uint64 cpu_id, bool is_launch);
GUEST_CODE static void guest_handle_nested_intel_vmwrite_mask(struct api_call_5* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_intel_msr_list_add(struct api_call_4* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_intel_invept(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_nested_intel_invvpid(struct api_call_3* cmd);
GUEST_CODE static void guest_handle_nested_intel_eptp_list_set(struct api_call_3* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_intel_vmfunc(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_nested_intel_vmread(struct api_call_1* cmd);
GUEST_CODE static void guest_handle_nested_intel_vmwrite(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_nested_intel_evmcs_enable(struct api_call_2* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_intel_evmcs_write_mask(struct api_call_5* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_intel_post_intr(struct api_call_4* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_intel_inject_event(struct api_call_nested_intel_inject_event* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_vmcb_write_mask(struct api_call_5* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_invlpga(struct api_call_2* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_stgi();
GUEST_CODE static void guest_handle_nested_amd_clgi();
GUEST_CODE static void guest_handle_nested_amd_inject_event(struct api_call_5* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_set_intercept(struct api_call_4* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_vmload(struct api_call_1* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_vmsave(struct api_call_1* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_virt_intr(struct api_call_5* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_vmrun_paging32(struct api_call_3* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_nested_amd_npt32_patch_pte(struct api_call_nested_amd_npt32_patch* cmd,
							       uint64 cpu_id);
GUEST_CODE static void guest_handle_clts(void);
GUEST_CODE static void guest_handle_lmsw(struct api_call_1* cmd);
GUEST_CODE static void guest_handle_smm_state_write_mask(struct api_call_4* cmd);
GUEST_CODE static void guest_handle_xsetbv(struct api_call_2* cmd);
GUEST_CODE static void guest_handle_mem_avx(struct api_call_4* cmd);
GUEST_CODE static void guest_handle_task_switch(struct api_call_2* cmd, uint64 cpu_id);
GUEST_CODE static void guest_handle_mem_sse(struct api_call_4* cmd);
GUEST_CODE static void guest_handle_wrmsr_mask(struct api_call_4* cmd);

typedef enum {
	UEXIT_END = (uint64)-1,
	UEXIT_IRQ = (uint64)-2,
	UEXIT_ASSERT = (uint64)-3,
	UEXIT_INVALID_MAIN = (uint64)-4,
} uexit_code;

typedef enum {
	CPU_VENDOR_UNKNOWN = 0,
	CPU_VENDOR_INTEL,
	CPU_VENDOR_AMD,
} cpu_vendor_id;

GUEST_CODE static cpu_vendor_id get_cpu_vendor(void);

// Exit code reported for a CPU exception that SYZOS cannot recover from, with the vector in the
// low byte.
#define UEXIT_EXCEPTION(vector) (0xe2ec0000ull | (vector))

__attribute__((naked)) GUEST_CODE static void dummy_null_handler()
{
	asm("iretq");
}

// Size of each entry point in exception_stubs.
#define EXCEPTION_STUB_SIZE 16

// Entry points for CPU exceptions (vectors 0-31) that cannot be resumed with a plain iretq: for
// faults iretq would re-execute the faulting instruction forever, and for exceptions that push an
// error code it would return with a corrupted stack frame. Each EXCEPTION_STUB_SIZE-byte entry
// pushes its vector, so the IDT entry for vector N points to exception_stubs + N *
// EXCEPTION_STUB_SIZE. The common part reports UEXIT_EXCEPTION(vector) to the host every time the
// vCPU is resumed, like guest_fatal() does, and never returns. The error code, if any, is ignored.
__attribute__((naked, aligned(EXCEPTION_STUB_SIZE))) GUEST_CODE static void exception_stubs()
{
	asm volatile(R"(
	    .irp vector, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
	    .p2align 4
	    pushq $\vector
	    jmp 1f
	    .endr
	1:
	    popq %rbx
	    movl $0xe2ec0000, %eax
	    orq %rax, %rbx
	    // The CPU aligns RSP to 16 bytes before pushing the exception frame, so RSP is only
	    // 16-byte aligned here if an error code was pushed. Align it for the call below, this code
	    // never returns to the interrupted context anyway.
	    andq $-16, %rsp
	2:
	    movq %rbx, %rdi
	    call guest_uexit
	    jmp 2b
	)");
}

// Default IDT handler for a vector. #DB, NMI, #BP, #OF and external interrupts can be resumed with
// iretq, all other CPU exceptions are fatal.
static always_inline uint64 syzos_default_idt_handler(uint64 vector)
{
	volatile uint64 v = vector;
	if (v >= 32 || v == 1 || v == 2 || v == 3 || v == 4)
		return executor_fn_guest_addr(dummy_null_handler);
	return executor_fn_guest_addr(exception_stubs) + v * EXCEPTION_STUB_SIZE;
}

__attribute__((naked)) GUEST_CODE static void uexit_irq_handler()
{
	asm volatile(R"(
	    // Save RBP (used to preserve RSP across alignment) and all caller-saved GPRs, since
	    // guest_uexit() follows the System V AMD64 ABI and iretq returns to interrupted code.
	    pushq %rbp
	    pushq %rax
	    pushq %rcx
	    pushq %rdx
	    pushq %rsi
	    pushq %rdi
	    pushq %r8
	    pushq %r9
	    pushq %r10
	    pushq %r11

	    // Ensure 16-byte stack alignment before calling guest_uexit(): the CPU aligns RSP
	    // before pushing the 5-qword interrupt frame (leaving 16n+8 on entry), and the 10 pushes
	    // above keep it misaligned by 8 bytes.
	    movq %rsp, %rbp
	    andq $-16, %rsp

	    // Call guest_uexit(UEXIT_IRQ).
	    movq $-2, %rdi
	    call guest_uexit

	    movq %rbp, %rsp
	    popq %r11
	    popq %r10
	    popq %r9
	    popq %r8
	    popq %rdi
	    popq %rsi
	    popq %rdx
	    popq %rcx
	    popq %rax
	    popq %rbp
	    iretq
	)");
}

// Main guest function that performs necessary setup and passes the control to the user-provided
// payload.
// The inner loop uses a complex if-statement, because Clang is eager to insert a jump table into
// a switch statement.

// TODO(glider): executor/style_test.go insists that single-line compound statements should not
// be used e.g. in the following case:
//   if (call == SYZOS_API_UEXIT) {
//     struct api_call_uexit* ucmd = (struct api_call_uexit*)cmd;
//     guest_uexit(ucmd->exit_code);
//   } else if (call == SYZOS_API_WR_CRN) {
//     guest_handle_wr_crn((struct api_call_2*)cmd);  // Style check fails here
//   }
// , i.e. when the braces are consistent with the rest of the code, even despite this violates the
// Google C++ style guide.
// We add single-line comments to justify having the compound statements below.
__attribute__((used))
GUEST_CODE static void
guest_main(uint64 cpu)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	uint64 size = globals->text_sizes[cpu];
	uint64 addr = X86_SYZOS_ADDR_USER_CODE + cpu * KVM_PAGE_SIZE;

	while (size >= sizeof(struct api_call_header)) {
		struct api_call_header* cmd = (struct api_call_header*)addr;
		volatile uint64 call = cmd->call;
		// A command must at least hold its header and the fixed arguments of the call: a
		// zero-sized command would be executed forever, and the handlers would read the arguments
		// of a truncated one from past its end.
		// Do not return: the host may resume the vCPU, and there is nowhere to return to.
		if ((call >= SYZOS_API_STOP) || (cmd->size > size) ||
		    (cmd->size < api_call_min_size(call)))
			guest_fatal(UEXIT_INVALID_MAIN);
		if (call == SYZOS_API_UEXIT) {
			// Issue a user exit.
			struct api_call_uexit* ucmd = (struct api_call_uexit*)cmd;
			guest_uexit(ucmd->exit_code);
		} else if (call == SYZOS_API_CODE) {
			// Execute an instruction blob.
			struct api_call_code* ccmd = (struct api_call_code*)cmd;
			guest_execute_code(ccmd->insns, cmd->size - sizeof(struct api_call_header));
		} else if (call == SYZOS_API_CPUID) {
			// Issue CPUID.
			struct api_call_cpuid* ccmd = (struct api_call_cpuid*)cmd;
			guest_handle_cpuid(ccmd->eax, ccmd->ecx);
		} else if (call == SYZOS_API_WRMSR) {
			// Write an MSR register.
			struct api_call_2* ccmd = (struct api_call_2*)cmd;
			guest_handle_wrmsr(ccmd->args[0], ccmd->args[1]);
		} else if (call == SYZOS_API_RDMSR) {
			// Read an MSR register.
			struct api_call_1* ccmd = (struct api_call_1*)cmd;
			guest_handle_rdmsr(ccmd->arg);
		} else if (call == SYZOS_API_WR_CRN) {
			// Write value to a control register.
			guest_handle_wr_crn((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_WR_DRN) {
			// Write value to a debug register.
			guest_handle_wr_drn((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_IN_DX) {
			// Read data from an I/O port.
			guest_handle_in_dx((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_OUT_DX) {
			// Write data to an I/O port.
			guest_handle_out_dx((struct api_call_3*)cmd);
		} else if (call == SYZOS_API_MEMWRITE) {
			// Write data to a guest memory address.
			guest_handle_memwrite((struct api_call_memwrite*)cmd);
		} else if (call == SYZOS_API_SMM_LOAD_CODE) {
			// Load 16-bit SMM code into SMRAM.
			guest_handle_smm_load_code((struct api_call_smm_load_code*)cmd);
		} else if (call == SYZOS_API_HYPERCALL) {
			// Invoke a hypercall (KVM PV, Hyper-V, or Xen).
			guest_handle_hypercall((struct api_call_hypercall*)cmd, cpu);
		} else if (call == SYZOS_API_SET_IRQ_HANDLER) {
			// Set the handler for a particular IRQ.
			guest_handle_set_irq_handler((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_ENABLE_NESTED) {
			// Enable nested virtualization.
			guest_handle_enable_nested((struct api_call_1*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_CREATE_VM) {
			// Create a nested VM.
			guest_handle_nested_create_vm((struct api_call_1*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_LOAD_CODE) {
			// Load code into the nested VM.
			guest_handle_nested_load_code((struct api_call_nested_load_code*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_LOAD_SYZOS) {
			// Load SYZOS into the nested VM.
			guest_handle_nested_load_syzos((struct api_call_nested_load_syzos*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_SET_STATE_PAGES) {
			// Mutate nested state pages (APIC access, vAPIC, MSRPM, IOPM, PI desc, PML).
			guest_handle_nested_set_state_pages((struct api_call_3*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_MAP_PAGES) {
			// Map L2 guest physical pages (4 KiB or 2 MiB) with custom permissions.
			guest_handle_nested_map_pages((struct api_call_5*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_VMLAUNCH) {
			// Launch the nested VM.
			guest_handle_nested_vmentry((struct api_call_1*)cmd, cpu, true);
		} else if (call == SYZOS_API_NESTED_VMRESUME) {
			// Resume a nested VM.
			guest_handle_nested_vmentry((struct api_call_1*)cmd, cpu, false);
		} else if (call == SYZOS_API_NESTED_INTEL_VMWRITE_MASK) {
			// Write to a VMCS field using masks.
			guest_handle_nested_intel_vmwrite_mask((struct api_call_5*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_INTEL_MSR_LIST_ADD) {
			// Append an entry to one of the VMX MSR load/store lists.
			guest_handle_nested_intel_msr_list_add((struct api_call_4*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_INTEL_INVEPT) {
			// Invalidate the mappings derived from EPT.
			guest_handle_nested_intel_invept((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_NESTED_INTEL_INVVPID) {
			// Invalidate the mappings tagged with a VPID.
			guest_handle_nested_intel_invvpid((struct api_call_3*)cmd);
		} else if (call == SYZOS_API_NESTED_INTEL_EPTP_LIST_SET) {
			// Set a VMFUNC EPTP list entry and enable EPTP switching.
			guest_handle_nested_intel_eptp_list_set((struct api_call_3*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_INTEL_VMFUNC) {
			// Execute VMFUNC.
			guest_handle_nested_intel_vmfunc((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_NESTED_INTEL_VMREAD) {
			// Execute VMREAD.
			guest_handle_nested_intel_vmread((struct api_call_1*)cmd);
		} else if (call == SYZOS_API_NESTED_INTEL_VMWRITE) {
			// Execute VMWRITE.
			guest_handle_nested_intel_vmwrite((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_NESTED_INTEL_EVMCS_ENABLE) {
			// Enable Hyper-V eVMCS (and optionally L2 direct TLB flush) for a nested VM.
			guest_handle_nested_intel_evmcs_enable((struct api_call_2*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_INTEL_EVMCS_WRITE_MASK) {
			// Write to a Hyper-V eVMCS or VP assist field using masks.
			guest_handle_nested_intel_evmcs_write_mask((struct api_call_5*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_INTEL_POST_INTR) {
			// Configure nested APICv / posted interrupts and optionally send an L1 self-IPI.
			guest_handle_nested_intel_post_intr((struct api_call_4*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_INTEL_INJECT_EVENT) {
			// Inject a VM-entry event into the L2 guest via VMCS.
			guest_handle_nested_intel_inject_event((struct api_call_nested_intel_inject_event*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_AMD_VMCB_WRITE_MASK) {
			// Write to a VMCB field using masks.
			guest_handle_nested_amd_vmcb_write_mask((struct api_call_5*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_AMD_INVLPGA) {
			// Invalidate TLB mappings for the specified address/ASID.
			guest_handle_nested_amd_invlpga((struct api_call_2*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_AMD_STGI) {
			// Set Global Interrupt Flag (Enable Interrupts).
			guest_handle_nested_amd_stgi();
		} else if (call == SYZOS_API_NESTED_AMD_CLGI) {
			// Clear Global Interrupt Flag (Disable Interrupts, including NMI).
			guest_handle_nested_amd_clgi();
		} else if (call == SYZOS_API_NESTED_AMD_INJECT_EVENT) {
			// Inject an event (IRQ/Exception) into the L2 guest via VMCB.
			guest_handle_nested_amd_inject_event((struct api_call_5*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_AMD_SET_INTERCEPT) {
			// Set/Clear specific intercept bits in the VMCB.
			guest_handle_nested_amd_set_intercept((struct api_call_4*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_AMD_VMLOAD) {
			// Execute VMLOAD to load state from VMCB.
			guest_handle_nested_amd_vmload((struct api_call_1*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_AMD_VMSAVE) {
			// Execute VMSAVE to save state to VMCB.
			guest_handle_nested_amd_vmsave((struct api_call_1*)cmd, cpu);
		} else if (call == SYZOS_API_NESTED_AMD_VIRT_INTR) {
			// Configure AMD nested virtual interrupt, vGIF, and vNMI controls.
			guest_handle_nested_amd_virt_intr((struct api_call_5*)cmd, cpu);
		} else if (call == SYZOS_API_RD_CRN) {
			// Read a control register.
			guest_handle_rd_crn((struct api_call_1*)cmd);
		} else if (call == SYZOS_API_RD_DRN) {
			// Read a debug register.
			guest_handle_rd_drn((struct api_call_1*)cmd);
		} else if (call == SYZOS_API_NESTED_AMD_VMRUN_PAGING32) {
			// Run VMRUN from 32-bit non-PAE or PAE L1 paging mode with 32-bit/PAE NPT.
			guest_handle_nested_amd_vmrun_paging32((struct api_call_3*)cmd, cpu);
		} else if (call == SYZOS_API_CLTS) {
			// Clear CR0.TS (Task Switched).
			guest_handle_clts();
		} else if (call == SYZOS_API_LMSW) {
			// Load Machine Status Word (CR0[3:0]).
			guest_handle_lmsw((struct api_call_1*)cmd);
		} else if (call == SYZOS_API_SMM_STATE_WRITE_MASK) {
			// Install an SMM stub that mutates a 64-bit SMRAM state-save field before RSM.
			guest_handle_smm_state_write_mask((struct api_call_4*)cmd);
		} else if (call == SYZOS_API_XSETBV) {
			// Execute XSETBV to update XCR0 (or trigger #UD/#GP on invalid state).
			guest_handle_xsetbv((struct api_call_2*)cmd);
		} else if (call == SYZOS_API_MEM_AVX) {
			// Execute a VEX-encoded 128-bit or 256-bit AVX memory load/store.
			guest_handle_mem_avx((struct api_call_4*)cmd);
		} else if (call == SYZOS_API_TASK_SWITCH) {
			// Execute a 32-bit hardware task switch (CALL, JMP, or IDT Task Gate).
			guest_handle_task_switch((struct api_call_2*)cmd, cpu);
		} else if (call == SYZOS_API_MEM_SSE) {
			// Execute a legacy 128-bit SSE (movdqu/movdqa) or 64-bit MMX (movq) memory load/store.
			guest_handle_mem_sse((struct api_call_4*)cmd);
		} else if (call == SYZOS_API_NESTED_AMD_NPT32_PATCH_PTE) {
			// Patch a cached 32-bit/PAE L2 NPT leaf PTE in place to exercise shadow NPT SPTE sync.
			guest_handle_nested_amd_npt32_patch_pte((struct api_call_nested_amd_npt32_patch*)cmd, cpu);
		} else if (call == SYZOS_API_WRMSR_MASK) {
			// Read-modify-write an MSR using ((old & ~unset) | set) ^ flip masks.
			guest_handle_wrmsr_mask((struct api_call_4*)cmd);
		}
		addr += cmd->size;
		size -= cmd->size;
	};
	guest_uexit(UEXIT_END);
}

// Return the minimum size of a command: the header plus the fixed-size arguments of the call.
// This must match the descriptions of the calls in sys/linux/dev_kvm_amd64.txt.
GUEST_CODE static noinline uint64 api_call_min_size(uint64 call_id)
{
	// Prevent the compiler from generating a switch table.
	volatile uint64 call = call_id;
	if (call == SYZOS_API_UEXIT)
		return sizeof(struct api_call_uexit);
	if (call == SYZOS_API_CPUID)
		return sizeof(struct api_call_cpuid);
	if (call == SYZOS_API_MEMWRITE)
		return sizeof(struct api_call_memwrite);
	if (call == SYZOS_API_NESTED_INTEL_INJECT_EVENT)
		return sizeof(struct api_call_nested_intel_inject_event);
	if (call == SYZOS_API_NESTED_AMD_NPT32_PATCH_PTE)
		return sizeof(struct api_call_nested_amd_npt32_patch);
	if (call == SYZOS_API_HYPERCALL)
		return __builtin_offsetof(struct api_call_hypercall, data);
	if (call == SYZOS_API_NESTED_LOAD_CODE)
		return __builtin_offsetof(struct api_call_nested_load_code, insns);
	if (call == SYZOS_API_NESTED_LOAD_SYZOS)
		return __builtin_offsetof(struct api_call_nested_load_syzos, program);
	if ((call == SYZOS_API_RDMSR) || (call == SYZOS_API_ENABLE_NESTED) ||
	    (call == SYZOS_API_NESTED_CREATE_VM) || (call == SYZOS_API_NESTED_VMLAUNCH) ||
	    (call == SYZOS_API_NESTED_VMRESUME) || (call == SYZOS_API_NESTED_INTEL_VMREAD) ||
	    (call == SYZOS_API_NESTED_AMD_VMLOAD) || (call == SYZOS_API_NESTED_AMD_VMSAVE) ||
	    (call == SYZOS_API_RD_CRN) || (call == SYZOS_API_RD_DRN) ||
	    (call == SYZOS_API_LMSW))
		return sizeof(struct api_call_1);
	if ((call == SYZOS_API_WRMSR) || (call == SYZOS_API_WR_CRN) || (call == SYZOS_API_WR_DRN) ||
	    (call == SYZOS_API_IN_DX) || (call == SYZOS_API_SET_IRQ_HANDLER) ||
	    (call == SYZOS_API_NESTED_INTEL_INVEPT) || (call == SYZOS_API_NESTED_INTEL_VMFUNC) ||
	    (call == SYZOS_API_NESTED_INTEL_VMWRITE) ||
	    (call == SYZOS_API_NESTED_INTEL_EVMCS_ENABLE) ||
	    (call == SYZOS_API_NESTED_AMD_INVLPGA) || (call == SYZOS_API_XSETBV) ||
	    (call == SYZOS_API_TASK_SWITCH))
		return sizeof(struct api_call_2);
	if ((call == SYZOS_API_OUT_DX) || (call == SYZOS_API_NESTED_SET_STATE_PAGES) ||
	    (call == SYZOS_API_NESTED_INTEL_INVVPID) || (call == SYZOS_API_NESTED_INTEL_EPTP_LIST_SET) ||
	    (call == SYZOS_API_NESTED_AMD_VMRUN_PAGING32))
		return sizeof(struct api_call_3);
	if ((call == SYZOS_API_NESTED_INTEL_MSR_LIST_ADD) ||
	    (call == SYZOS_API_NESTED_INTEL_POST_INTR) ||
	    (call == SYZOS_API_NESTED_AMD_SET_INTERCEPT) ||
	    (call == SYZOS_API_SMM_STATE_WRITE_MASK) || (call == SYZOS_API_MEM_AVX) ||
	    (call == SYZOS_API_MEM_SSE) || (call == SYZOS_API_WRMSR_MASK))
		return sizeof(struct api_call_4);
	if ((call == SYZOS_API_NESTED_MAP_PAGES) ||
	    (call == SYZOS_API_NESTED_INTEL_VMWRITE_MASK) ||
	    (call == SYZOS_API_NESTED_INTEL_EVMCS_WRITE_MASK) ||
	    (call == SYZOS_API_NESTED_AMD_VMCB_WRITE_MASK) ||
	    (call == SYZOS_API_NESTED_AMD_INJECT_EVENT) ||
	    (call == SYZOS_API_NESTED_AMD_VIRT_INTR))
		return sizeof(struct api_call_5);
	// SYZOS_API_CODE, SYZOS_API_SMM_LOAD_CODE, SYZOS_API_NESTED_AMD_STGI,
	// SYZOS_API_NESTED_AMD_CLGI, and SYZOS_API_CLTS have no fixed arguments.
	return sizeof(struct api_call_header);
}

GUEST_CODE static noinline void guest_execute_code(uint8* insns, uint64 size)
{
	volatile void (*fn)() = (volatile void (*)())insns;
	fn();
}

// Perform a userspace exit that can be handled by the host.
// The host returns from ioctl(KVM_RUN) with kvm_run.exit_reason=KVM_EXIT_MMIO,
// and can handle the call depending on the data passed as exit code.

// Called from inline asm; see the forward declaration above for why this is non-static.
__attribute__((used))
GUEST_CODE noinline void
// NOLINTNEXTLINE(misc-definitions-in-headers)
guest_uexit(uint64 exit_code)
{
	// Force exit_code into RAX using inline asm constraints ("a").
	// We write to X86_SYZOS_ADDR_UEXIT (0x40100).
	// This allows the L1 hypervisor to reliably read RAX during an EPT violation.
	volatile uint64* ptr = (volatile uint64*)X86_SYZOS_ADDR_UEXIT;
	// Pin ptr to RDX so the store uses the 3-byte `movq %rax, (%rdx)` encoding
	// assumed when advancing L2 RIP in nested_vm_exit_handler_{intel,amd}().
	asm volatile("movq %0, (%1)" ::"a"(exit_code), "d"(ptr) : "memory");
}

// Report an unrecoverable error to the host and never return. The host may resume the vCPU after
// guest_uexit(), so report the same exit code again every time instead of continuing with broken
// state.
GUEST_CODE static noinline __attribute__((noreturn)) void guest_fatal(uint64 exit_code)
{
	for (;;)
		guest_uexit(exit_code);
}

GUEST_CODE static noinline void guest_handle_cpuid(uint32 eax, uint32 ecx)
{
	asm volatile(
	    "cpuid\n"
	    : // Currently ignore outputs
	    : "a"(eax), "c"(ecx)
	    : "rbx", "rdx");
}

GUEST_CODE static noinline void wrmsr(uint64 reg, uint64 val)
{
	asm volatile(
	    "wrmsr"
	    :
	    : "c"(reg),
	      "a"((uint32)val),
	      "d"((uint32)(val >> 32))
	    : "memory");
}

// Write val into an MSR register reg.
GUEST_CODE static noinline void guest_handle_wrmsr(uint64 reg, uint64 val)
{
	wrmsr(reg, val);
}

GUEST_CODE static noinline uint64 rdmsr(uint64 msr_id)
{
	uint32 low = 0, high = 0; // nolint
	// The RDMSR instruction takes the MSR address in ecx.
	// It puts the lower 32 bits of the MSR value into eax, and the upper.
	// 32 bits of the MSR value into edx.
	asm volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(msr_id));
	return ((uint64)high << 32) | low;
}

// Read an MSR register, ignore the result.
GUEST_CODE static noinline void guest_handle_rdmsr(uint64 reg)
{
	(void)rdmsr(reg);
}

// Read-modify-write an MSR using ((old & ~unset_mask) | set_mask) ^ flip_mask.
GUEST_CODE static noinline void guest_handle_wrmsr_mask(struct api_call_4* cmd)
{
	uint64 reg = cmd->args[0];
	uint64 set_mask = cmd->args[1];
	uint64 unset_mask = cmd->args[2];
	uint64 flip_mask = cmd->args[3];
	uint64 val = rdmsr(reg);
	val = ((val & ~unset_mask) | set_mask) ^ flip_mask;
	wrmsr(reg, val);
}

// Read IA32_PERF_GLOBAL_CTRL if it exists, return 0 otherwise.
// KVM only exposes the MSR if the guest PMU version (CPUID.0AH:EAX[7:0]) is at least 2,
// e.g. it is absent if the host has no PMU, and reading it would cause a #GP.
GUEST_CODE static noinline uint64 read_perf_global_ctrl(void)
{
	// If leaf 0xA is above the maximum basic leaf, CPUID returns the data of the
	// highest basic leaf instead, so check the maximum leaf first.
	uint32 eax = 0, ecx = 0;
	asm volatile("cpuid" : "+a"(eax), "+c"(ecx) : : "ebx", "edx");
	if (eax < 0xa)
		return 0;
	eax = 0xa;
	ecx = 0;
	asm volatile("cpuid" : "+a"(eax), "+c"(ecx) : : "ebx", "edx");
	if ((eax & 0xff) < 2)
		return 0;
	return rdmsr(X86_MSR_CORE_PERF_GLOBAL_CTRL);
}

// Write to CRn control register.
GUEST_CODE static noinline void guest_handle_wr_crn(struct api_call_2* cmd)
{
	uint64 value = cmd->args[1];
	// Prevent the compiler from generating a switch table.
	volatile uint64 reg = cmd->args[0];
	if (reg == 0) {
		// Move value to CR0.
		asm volatile("movq %0, %%cr0" ::"r"(value) : "memory");
		return;
	}
	if (reg == 2) {
		// Move value to CR2.
		asm volatile("movq %0, %%cr2" ::"r"(value) : "memory");
		return;
	}
	if (reg == 3) {
		// Move value to CR3.
		asm volatile("movq %0, %%cr3" ::"r"(value) : "memory");
		return;
	}
	if (reg == 4) {
		// Move value to CR4.
		asm volatile("movq %0, %%cr4" ::"r"(value) : "memory");
		return;
	}
	if (reg == 8) {
		// Move value to CR8 (TPR - Task Priority Register).
		asm volatile("movq %0, %%cr8" ::"r"(value) : "memory");
		return;
	}
}

// Read CRn control register, discard the result.
GUEST_CODE static noinline void guest_handle_rd_crn(struct api_call_1* cmd)
{
	volatile uint64 reg = cmd->arg;
	volatile uint64 val = 0;
	if (reg == 0) {
		asm volatile("movq %%cr0, %0" : "=r"(val));
		return;
	}
	if (reg == 2) {
		asm volatile("movq %%cr2, %0" : "=r"(val));
		return;
	}
	if (reg == 3) {
		asm volatile("movq %%cr3, %0" : "=r"(val));
		return;
	}
	if (reg == 4) {
		asm volatile("movq %%cr4, %0" : "=r"(val));
		return;
	}
	if (reg == 8) {
		asm volatile("movq %%cr8, %0" : "=r"(val));
		return;
	}
	(void)val;
}

// Clear CR0.TS (Task Switched).
GUEST_CODE static noinline void guest_handle_clts(void)
{
	asm volatile("clts" ::: "memory");
}

// Load Machine Status Word (updates CR0[3:0]; cannot clear CR0.PE once set).
GUEST_CODE static noinline void guest_handle_lmsw(struct api_call_1* cmd)
{
	uint16 value = (uint16)cmd->arg;
	asm volatile("lmsw %w0" ::"r"(value) : "memory");
}

// Write to DRn debug register.
GUEST_CODE static noinline void guest_handle_wr_drn(struct api_call_2* cmd)
{
	uint64 value = cmd->args[1];
	volatile uint64 reg = cmd->args[0];
	if (reg == 0) {
		asm volatile("movq %0, %%dr0" ::"r"(value) : "memory");
		return;
	}
	if (reg == 1) {
		asm volatile("movq %0, %%dr1" ::"r"(value) : "memory");
		return;
	}
	if (reg == 2) {
		asm volatile("movq %0, %%dr2" ::"r"(value) : "memory");
		return;
	}
	if (reg == 3) {
		asm volatile("movq %0, %%dr3" ::"r"(value) : "memory");
		return;
	}
	if (reg == 4) {
		asm volatile("movq %0, %%dr4" ::"r"(value) : "memory");
		return;
	}
	if (reg == 5) {
		asm volatile("movq %0, %%dr5" ::"r"(value) : "memory");
		return;
	}
	if (reg == 6) {
		asm volatile("movq %0, %%dr6" ::"r"(value) : "memory");
		return;
	}
	if (reg == 7) {
		asm volatile("movq %0, %%dr7" ::"r"(value) : "memory");
		return;
	}
}

// Read DRn debug register, discard the result.
GUEST_CODE static noinline void guest_handle_rd_drn(struct api_call_1* cmd)
{
	volatile uint64 reg = cmd->arg;
	volatile uint64 val = 0;
	if (reg == 0) {
		asm volatile("movq %%dr0, %0" : "=r"(val));
		return;
	}
	if (reg == 1) {
		asm volatile("movq %%dr1, %0" : "=r"(val));
		return;
	}
	if (reg == 2) {
		asm volatile("movq %%dr2, %0" : "=r"(val));
		return;
	}
	if (reg == 3) {
		asm volatile("movq %%dr3, %0" : "=r"(val));
		return;
	}
	if (reg == 4) {
		asm volatile("movq %%dr4, %0" : "=r"(val));
		return;
	}
	if (reg == 5) {
		asm volatile("movq %%dr5, %0" : "=r"(val));
		return;
	}
	if (reg == 6) {
		asm volatile("movq %%dr6, %0" : "=r"(val));
		return;
	}
	if (reg == 7) {
		asm volatile("movq %%dr7, %0" : "=r"(val));
		return;
	}
	(void)val;
}

// Read data from an I/O port, should result in KVM_EXIT_IO.
GUEST_CODE static noinline void guest_handle_in_dx(struct api_call_2* cmd)
{
	uint16 port = cmd->args[0];
	volatile int size = cmd->args[1];

	if (size == 1) {
		uint8 unused;
		// Reads 1 byte from the port in DX into AL.
		asm volatile("inb %w1, %b0" : "=a"(unused) : "d"(port));
		return;
	}
	if (size == 2) {
		uint16 unused;
		// Reads 2 bytes from the port in DX into AX.
		asm volatile("inw %w1, %w0" : "=a"(unused) : "d"(port));
		return;
	}
	if (size == 4) {
		uint32 unused;
		// Reads 4 bytes from the port in DX into EAX.
		asm volatile("inl %w1, %k0" : "=a"(unused) : "d"(port));
	}
	return;
}

// Write data to an I/O port, should result in KVM_EXIT_IO.
GUEST_CODE static noinline void guest_handle_out_dx(struct api_call_3* cmd)
{
	uint16 port = cmd->args[0];
	volatile int size = cmd->args[1];
	uint32 data = (uint32)cmd->args[2];

	if (size == 1) {
		// Writes 1 byte from AL to the port in DX.
		asm volatile("outb %b0, %w1" ::"a"(data), "d"(port));
		return;
	}
	if (size == 2) {
		// Writes 2 bytes from AX to the port in DX.
		asm volatile("outw %w0, %w1" ::"a"(data), "d"(port));
		return;
	}
	if (size == 4) {
		// Writes 4 bytes from EAX to the port in DX.
		asm volatile("outl %k0, %w1" ::"a"(data), "d"(port));
		return;
	}
}

GUEST_CODE static noinline void guest_handle_memwrite(struct api_call_memwrite* cmd)
{
	uint64 dest = cmd->base_addr + cmd->offset;
	uint64 val = cmd->value;
	volatile uint64 len = cmd->len;
	if (len == 1) {
		// Writes 1 byte to dest.
		asm volatile("movb %b0, (%1)" ::"q"(val), "r"(dest) : "memory");
		return;
	}
	if (len == 2) {
		// Writes 2 bytes to dest.
		asm volatile("movw %w0, (%1)" ::"r"(val), "r"(dest) : "memory");
		return;
	}
	if (len == 4) {
		// Writes 4 bytes to dest.
		asm volatile("movl %k0, (%1)" ::"r"(val), "r"(dest) : "memory");
		return;
	}
	if (len == 8) {
		// Writes 8 bytes to dest.
		asm volatile("movq %0, (%1)" ::"r"(val), "r"(dest) : "memory");
		return;
	}
	if (len == 16) {
		// Writes 16 bytes (XMM store) to dest.
		asm volatile(
		    "movq %0, %%xmm0\n\t"
		    "punpcklqdq %%xmm0, %%xmm0\n\t"
		    "movups %%xmm0, (%1)" ::"r"(val),
		    "r"(dest)
		    : "xmm0", "memory");
		return;
	}
}

// Execute XSETBV (ECX = XCR index, EDX:EAX = new value) to configure XCR0.
// Raises #UD when CR4.OSXSAVE == 0, or #GP(0) on unsupported XCR/bit combinations.
GUEST_CODE static noinline void guest_handle_xsetbv(struct api_call_2* cmd)
{
	uint32 xcr = (uint32)cmd->args[0];
	uint64 val = cmd->args[1];
	asm volatile("xsetbv"
		     :
		     : "c"(xcr), "a"((uint32)val), "d"((uint32)(val >> 32))
		     : "memory");
}

// Execute a VEX-encoded 128-bit or 256-bit vmovdqu load/store on xmm0..15/ymm0..15.
// Targeting unbacked/MMIO GPAs forces KVM instruction emulation through x86_decode_avx()
// and _kvm_write_avx_reg() / _kvm_read_avx_reg() without requiring -mavx at compile time.
GUEST_CODE static noinline void guest_handle_mem_avx(struct api_call_4* cmd)
{
	uint64 addr = cmd->args[0] + cmd->args[1];
	// Volatile index + if/else chain avoids .rodata jump tables in the guest section.
	volatile uint64 reg = cmd->args[2] & 15;
	bool store = !!(cmd->args[3] & SYZOS_AVX_MEM_STORE);
	bool is_256 = !!(cmd->args[3] & SYZOS_AVX_MEM_256);

#define SYZOS_AVX_MEM_CASE(idx)                                            \
	if (reg == (idx)) {                                                \
		if (store) {                                               \
			if (is_256)                                        \
				asm volatile("vmovdqu %%ymm" #idx ", (%0)" \
					     :                             \
					     : "r"(addr)                   \
					     : "memory");                  \
			else                                               \
				asm volatile("vmovdqu %%xmm" #idx ", (%0)" \
					     :                             \
					     : "r"(addr)                   \
					     : "memory");                  \
		} else {                                                   \
			if (is_256)                                        \
				asm volatile("vmovdqu (%0), %%ymm" #idx    \
					     :                             \
					     : "r"(addr)                   \
					     : "xmm" #idx, "memory");      \
			else                                               \
				asm volatile("vmovdqu (%0), %%xmm" #idx    \
					     :                             \
					     : "r"(addr)                   \
					     : "xmm" #idx, "memory");      \
		}                                                          \
		return;                                                    \
	}

	SYZOS_AVX_MEM_CASE(0)
	SYZOS_AVX_MEM_CASE(1)
	SYZOS_AVX_MEM_CASE(2)
	SYZOS_AVX_MEM_CASE(3)
	SYZOS_AVX_MEM_CASE(4)
	SYZOS_AVX_MEM_CASE(5)
	SYZOS_AVX_MEM_CASE(6)
	SYZOS_AVX_MEM_CASE(7)
	SYZOS_AVX_MEM_CASE(8)
	SYZOS_AVX_MEM_CASE(9)
	SYZOS_AVX_MEM_CASE(10)
	SYZOS_AVX_MEM_CASE(11)
	SYZOS_AVX_MEM_CASE(12)
	SYZOS_AVX_MEM_CASE(13)
	SYZOS_AVX_MEM_CASE(14)
	SYZOS_AVX_MEM_CASE(15)
#undef SYZOS_AVX_MEM_CASE
}

// Execute a legacy SSE (128-bit movdqu/movdqa on xmm0..15) or MMX (64-bit movq on mm0..7)
// load/store. Unlike VEX-encoded vmovdqu, legacy SSE/MMX opcodes clear the emulator Avx flag
// and route through _kvm_write_sse_reg()/_kvm_read_sse_reg() and _kvm_write_mmx_reg()/
// _kvm_read_mmx_reg().
GUEST_CODE static noinline void guest_handle_mem_sse(struct api_call_4* cmd)
{
	uint64 addr = cmd->args[0] + cmd->args[1];
	// Volatile index + if/else chain avoids .rodata jump tables in the guest section.
	bool store = !!(cmd->args[3] & SYZOS_SSE_MEM_STORE);
	bool aligned = !!(cmd->args[3] & SYZOS_SSE_MEM_ALIGNED);
	bool is_mmx = !!(cmd->args[3] & SYZOS_SSE_MEM_MMX);

	if (is_mmx) {
		volatile uint64 reg = cmd->args[2] & 7;
		// Clear x87 FPU tag bits via emms so later x87 ops start clean.
#define SYZOS_MMX_MEM_CASE(idx)                                \
	if (reg == (idx)) {                                    \
		if (store)                                     \
			asm volatile("movq %%mm" #idx ", (%0)" \
				     :                         \
				     : "r"(addr)               \
				     : "memory");              \
		else                                           \
			asm volatile("movq (%0), %%mm" #idx    \
				     :                         \
				     : "r"(addr)               \
				     : "mm" #idx, "memory");   \
		asm volatile("emms" : : : "memory");           \
		return;                                        \
	}

		SYZOS_MMX_MEM_CASE(0)
		SYZOS_MMX_MEM_CASE(1)
		SYZOS_MMX_MEM_CASE(2)
		SYZOS_MMX_MEM_CASE(3)
		SYZOS_MMX_MEM_CASE(4)
		SYZOS_MMX_MEM_CASE(5)
		SYZOS_MMX_MEM_CASE(6)
		SYZOS_MMX_MEM_CASE(7)
#undef SYZOS_MMX_MEM_CASE
		return;
	}

	volatile uint64 reg = cmd->args[2] & 15;
#define SYZOS_SSE_MEM_CASE(idx)                                           \
	if (reg == (idx)) {                                               \
		if (store) {                                              \
			if (aligned)                                      \
				asm volatile("movdqa %%xmm" #idx ", (%0)" \
					     :                            \
					     : "r"(addr)                  \
					     : "memory");                 \
			else                                              \
				asm volatile("movdqu %%xmm" #idx ", (%0)" \
					     :                            \
					     : "r"(addr)                  \
					     : "memory");                 \
		} else {                                                  \
			if (aligned)                                      \
				asm volatile("movdqa (%0), %%xmm" #idx    \
					     :                            \
					     : "r"(addr)                  \
					     : "xmm" #idx, "memory");     \
			else                                              \
				asm volatile("movdqu (%0), %%xmm" #idx    \
					     :                            \
					     : "r"(addr)                  \
					     : "xmm" #idx, "memory");     \
		}                                                         \
		return;                                                   \
	}

	SYZOS_SSE_MEM_CASE(0)
	SYZOS_SSE_MEM_CASE(1)
	SYZOS_SSE_MEM_CASE(2)
	SYZOS_SSE_MEM_CASE(3)
	SYZOS_SSE_MEM_CASE(4)
	SYZOS_SSE_MEM_CASE(5)
	SYZOS_SSE_MEM_CASE(6)
	SYZOS_SSE_MEM_CASE(7)
	SYZOS_SSE_MEM_CASE(8)
	SYZOS_SSE_MEM_CASE(9)
	SYZOS_SSE_MEM_CASE(10)
	SYZOS_SSE_MEM_CASE(11)
	SYZOS_SSE_MEM_CASE(12)
	SYZOS_SSE_MEM_CASE(13)
	SYZOS_SSE_MEM_CASE(14)
	SYZOS_SSE_MEM_CASE(15)
#undef SYZOS_SSE_MEM_CASE
}

// Load 16-bit SMM code at the default SMBASE + 0x8000 entry point and terminate it with RSM.
// KVM blocks guest access to MSR_IA32_SMBASE (#GP unless host-initiated), so keep writes
// bounded to the code region below the 0xfe00 state-save area within X86_SYZOS_ADDR_SMRAM.
GUEST_CODE static noinline void guest_handle_smm_load_code(struct api_call_smm_load_code* cmd)
{
	uint64 code_size = 0;
	if (cmd->header.size > sizeof(struct api_call_header))
		code_size = cmd->header.size - sizeof(struct api_call_header);
	if (code_size > X86_SYZOS_SMM_MAX_CODE_SIZE)
		code_size = X86_SYZOS_SMM_MAX_CODE_SIZE;
	volatile uint8* entry =
	    (volatile uint8*)(X86_SYZOS_ADDR_SMRAM + X86_SYZOS_SMM_ENTRY_OFFSET);
	guest_memcpy((void*)entry, (void*)cmd->insns, (int)code_size);
	entry[code_size] = 0x0f;
	entry[code_size + 1] = 0xaa;
}

GUEST_CODE static void guest_zero_page(uint64 gpa)
{
	volatile uint64* p = (volatile uint64*)gpa;
	for (uint64 i = 0; i < KVM_PAGE_SIZE / sizeof(uint64); i++)
		p[i] = 0;
}

// Execute a hypercall via vmcall, vmmcall, or a guest hypercall page entry.
// The scratch stub in X86_SYZOS_ADDR_HCALL_STUB(cpu_id) is writable so cross-vendor #UD
// patching (emulator_fix_hypercall) can rewrite it when KVM_X86_QUIRK_FIX_HYPERCALL_INSN is active.
GUEST_CODE static noinline void
guest_handle_hypercall(struct api_call_hypercall* cmd, uint64 cpu_id)
{
	volatile uint64 mode = cmd->insn;
	uint64 call_target = 0;
	if (mode == SYZOS_HCALL_INSN_PAGE) {
		call_target = cmd->target;
	} else if (mode <= SYZOS_HCALL_INSN_VMMCALL) {
		uint32 opcode = 0;
		if (mode == SYZOS_HCALL_INSN_AUTO) {
			opcode = (get_cpu_vendor() == CPU_VENDOR_AMD) ? X86_INSN_VMMCALL_RET : X86_INSN_VMCALL_RET;
		} else if (mode == SYZOS_HCALL_INSN_VMCALL) {
			opcode = X86_INSN_VMCALL_RET;
		} else {
			opcode = X86_INSN_VMMCALL_RET;
		}
		call_target = X86_SYZOS_ADDR_HCALL_STUB(cpu_id);
		*(volatile uint32*)call_target = opcode;
	} else {
		return;
	}

	struct syzos_hcall_regs regs;
	regs.rax = cmd->rax;
	regs.rbx = cmd->rbx;
	regs.rcx = cmd->rcx;
	regs.rdx = cmd->rdx;
	regs.rsi = cmd->rsi;
	regs.rdi = cmd->rdi;
	regs.r8 = cmd->r8;
	regs.r9 = cmd->r9;
	regs.r10 = cmd->r10;

	uint64 flags = cmd->flags;
	uint64 data_len = cmd->header.size - __builtin_offsetof(struct api_call_hypercall, data);
	if (flags & SYZOS_HCALL_DATA_MASK) {
		uint64 data_gpa = X86_SYZOS_ADDR_HCALL_DATA(cpu_id);
		uint64 copy_len = data_len > KVM_PAGE_SIZE ? KVM_PAGE_SIZE : data_len;
		guest_zero_page(data_gpa);
		guest_memcpy((void*)data_gpa, (void*)cmd->data, (int)copy_len);
		if (flags & SYZOS_HCALL_FLAG_DATA_RBX)
			regs.rbx = data_gpa;
		if (flags & SYZOS_HCALL_FLAG_DATA_RDX)
			regs.rdx = data_gpa;
		if (flags & SYZOS_HCALL_FLAG_DATA_RDI)
			regs.rdi = data_gpa;
		if (flags & SYZOS_HCALL_FLAG_DATA_RSI)
			regs.rsi = data_gpa;
	}
	if (flags & SYZOS_HCALL_FLAG_OUT_R8) {
		uint64 out_gpa = X86_SYZOS_ADDR_HCALL_OUT(cpu_id);
		guest_zero_page(out_gpa);
		regs.r8 = out_gpa;
	}

	uint64 xmm_buf[12];
	uint64 xmm_ptr = 0;
	if (flags & SYZOS_HCALL_FLAG_XMM) {
		for (int i = 0; i < 12; i++)
			xmm_buf[i] = 0;
		uint64 xmm_len = data_len > sizeof(xmm_buf) ? sizeof(xmm_buf) : data_len;
		guest_memcpy(xmm_buf, (void*)cmd->data, (int)xmm_len);
		xmm_ptr = (uint64)xmm_buf;
	}

	asm volatile(R"(
		sub $128, %%rsp
		push %%rbx
		push %%r12
		push %%r13
		push %[regs]
		push %[target]
		push %[xmm]
		pop %%rax
		pop %%r11
		pop %%r12
		mov %%rsp, %%r13
		andq $-16, %%rsp
		test %%rax, %%rax
		jz 1f
		movdqu 0(%%rax), %%xmm0
		movdqu 16(%%rax), %%xmm1
		movdqu 32(%%rax), %%xmm2
		movdqu 48(%%rax), %%xmm3
		movdqu 64(%%rax), %%xmm4
		movdqu 80(%%rax), %%xmm5
	1:
		movq 0(%%r12), %%rax
		movq 8(%%r12), %%rbx
		movq 16(%%r12), %%rcx
		movq 24(%%r12), %%rdx
		movq 32(%%r12), %%rsi
		movq 40(%%r12), %%rdi
		movq 48(%%r12), %%r8
		movq 56(%%r12), %%r9
		movq 64(%%r12), %%r10
		call *%%r11
		movq %%rax, 0(%%r12)
		mov %%r13, %%rsp
		pop %%r13
		pop %%r12
		pop %%rbx
		add $128, %%rsp
	)"
		     :
		     : [regs] "r"(&regs), [target] "r"(call_target), [xmm] "r"(xmm_ptr)
		     : "cc", "memory", "rax", "rcx", "rdx", "rsi", "rdi",
		       "r8", "r9", "r10", "r11",
		       "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5");

	if (flags & SYZOS_HCALL_FLAG_UEXIT_RET)
		guest_uexit(regs.rax);
}

// See https://wiki.osdev.org/Interrupt_Descriptor_Table#Gate_Descriptor_2.
struct idt_entry_64 {
	uint16 offset_low;
	uint16 selector;
	// Interrupt Stack Table offset in bits 0..2
	uint8 ist;
	// Gate Type, P and DPL.
	uint8 type_attr;
	uint16 offset_mid;
	uint32 offset_high;
	uint32 reserved;
} __attribute__((packed));

// Populate a 64-bit interrupt gate in the IDT (shared by host setup and guest IRQ handler updates).
static always_inline void syzos_write_idt_entry(volatile struct idt_entry_64* idt, uint8 vector, uint64 handler)
{
	volatile struct idt_entry_64* idt_entry = &idt[vector];
	idt_entry->offset_low = (uint16)handler;
	idt_entry->offset_mid = (uint16)(handler >> 16);
	idt_entry->offset_high = (uint32)(handler >> 32);
	idt_entry->selector = X86_SYZOS_SEL_CODE;
	idt_entry->type_attr = X86_IDT_GATE_INTR64;
	idt_entry->ist = 0;
	idt_entry->reserved = 0;
}

GUEST_CODE static void set_idt_gate(uint8 vector, uint64 handler)
{
	volatile struct idt_entry_64* idt =
	    (volatile struct idt_entry_64*)(X86_SYZOS_ADDR_VAR_IDT);
	syzos_write_idt_entry(idt, vector, handler);
}

GUEST_CODE static noinline void guest_handle_set_irq_handler(struct api_call_2* cmd)
{
	uint8 vector = (uint8)cmd->args[0];
	uint64 type = cmd->args[1];
	volatile uint64 handler_addr = syzos_default_idt_handler(vector);
	if (type == 1)
		handler_addr = executor_fn_guest_addr(dummy_null_handler);
	else if (type == 2)
		handler_addr = executor_fn_guest_addr(uexit_irq_handler);
	set_idt_gate(vector, handler_addr);
}

GUEST_CODE static cpu_vendor_id get_cpu_vendor(void)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	uint64 cached = __atomic_load_n(&globals->vendor, __ATOMIC_RELAXED);
	if (cached == CPU_VENDOR_INTEL || cached == CPU_VENDOR_AMD)
		return (cpu_vendor_id)cached;

	uint32 ebx, eax = 0;

	asm volatile(
	    "cpuid"
	    : "+a"(eax), "=b"(ebx)
	    : // No explicit inputs, EAX is handled by +a.
	    : "ecx", "edx");

	if (ebx == 0x756e6547) { // "Genu[ineIntel]".
		__atomic_store_n(&globals->vendor, CPU_VENDOR_INTEL, __ATOMIC_RELAXED);
		return CPU_VENDOR_INTEL;
	} else if (ebx == 0x68747541) { // "Auth[enticAMD]".
		__atomic_store_n(&globals->vendor, CPU_VENDOR_AMD, __ATOMIC_RELAXED);
		return CPU_VENDOR_AMD;
	} else {
		// Should not happen on AMD64, but for completeness.
		guest_uexit(UEXIT_ASSERT);
		return CPU_VENDOR_INTEL; // Default to Intel if unknown.
	}
}

GUEST_CODE static inline uint64 read_cr0(void)
{
	uint64 val;
	asm volatile("mov %%cr0, %0" : "=r"(val));
	return val;
}

GUEST_CODE static inline uint64 read_cr3(void)
{
	uint64 val;
	asm volatile("mov %%cr3, %0" : "=r"(val));
	return val;
}

GUEST_CODE static inline uint64 read_cr4(void)
{
	uint64 val;
	asm volatile("mov %%cr4, %0" : "=r"(val));
	return val;
}

GUEST_CODE static inline void write_cr4(uint64 val)
{
	asm volatile("mov %0, %%cr4" : : "r"(val));
}

// Write a VMCS field, return false if VMWRITE fails (e.g. the field does not exist or is read-only).
GUEST_CODE static noinline bool vmwrite_noassert(uint64 field, uint64 value)
{
	uint8 error = 0; // nolint
	// 'setna' sets the byte to 1 if CF=1 or ZF=1 (VMfail)
	asm volatile("vmwrite %%rax, %%rbx; setna %0"
		     : "=q"(error)
		     : "a"(value), "b"(field)
		     : "cc", "memory");
	return !error;
}

// Write a VMCS field that is known to exist and to be writable, report UEXIT_ASSERT otherwise.
GUEST_CODE static noinline void vmwrite(uint64 field, uint64 value)
{
	if (!vmwrite_noassert(field, value))
		guest_uexit(UEXIT_ASSERT);
}

GUEST_CODE static noinline uint64 vmread(uint64 field)
{
	uint64 value;
	asm volatile("vmread %%rbx, %%rax"
		     : "=a"(value)
		     : "b"(field)
		     : "cc");
	return value;
}

// Check whether a field exists in the current VMCS: VMREAD fails for unsupported
// fields. Some fields only exist if the CPU supports the corresponding feature,
// and writing them otherwise fails as well. Probing is more reliable than checking
// the VMX capability MSRs, because nested KVM advertises some controls (e.g.
// loading IA32_PERF_GLOBAL_CTRL) without supporting the matching fields.
GUEST_CODE static noinline bool vmcs_field_exists(uint64 field)
{
	uint8 error = 0; // nolint
	// 'setna' sets the byte to 1 if CF=1 or ZF=1 (VMfail)
	asm volatile("vmread %%rbx, %%rax; setna %0"
		     : "=q"(error)
		     : "b"(field)
		     : "rax", "cc");
	return !error;
}

// Check the index of an L2 VM passed by the fuzzer. Out-of-range indices must be rejected, because
// the per-VM memory regions and l2_ctx[] are sized for KVM_MAX_L2_VMS VMs per vCPU, so the handlers
// would otherwise corrupt the state of other VMs and vCPUs.
GUEST_CODE static inline bool nested_vm_id_valid(uint64 vm_id)
{
	return vm_id < KVM_MAX_L2_VMS;
}

// Make the VMCS of the given VM current. Returns false (after reporting the error to the host) on
// failure, e.g. if the VM has not been created. The caller must not touch the VMCS in that case.
GUEST_CODE static noinline bool nested_vmptrld(uint64 cpu_id, uint64 vm_id)
{
	uint64 vmcs_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint8 error = 0; // nolint
	asm volatile("vmptrld %1; setna %0"
		     : "=q"(error)
		     : "m"(vmcs_addr)
		     : "memory", "cc");
	if (error) {
		guest_uexit(0xE2BAD2);
		return false;
	}
	return true;
}

#define EVMCS_DESC(fld, mask) \
	(((uint32)(mask) << 16) | (uint32) __builtin_offsetof(struct hv_enlightened_vmcs, fld))
#define EVMCS_RANGE(lo, hi, first, mask) \
	if ((f >= (lo)) && (f <= (hi)))  \
	return EVMCS_DESC(first, mask) + (((f - (lo)) >> 1) * (uint32)sizeof(((struct hv_enlightened_vmcs*)0)->first))
#define EVMCS_ONE(enc, fld, mask) \
	if (f == (enc))           \
	return EVMCS_DESC(fld, mask)

// Map a VMCS field encoding to ((hv_clean_fields_mask << 16) | offset) in hv_enlightened_vmcs,
// matching KVM's vmcs_field_to_evmcs_1[], or 0 if unsupported.
GUEST_CODE static noinline uint32 evmcs_field_desc(uint64 field)
{
	if (field & ~0x7FFEULL)
		return 0;
	// Prevent the compiler from generating a switch table.
	volatile uint32 f = (uint32)field;
	// 16-bit fields
	EVMCS_RANGE(VMCS_HOST_ES_SELECTOR, VMCS_HOST_TR_SELECTOR, host_es_selector, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_GRP1);
	EVMCS_RANGE(VMCS_GUEST_ES_SELECTOR, VMCS_GUEST_TR_SELECTOR, guest_es_selector, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP2);
	EVMCS_ONE(VMCS_VIRTUAL_PROCESSOR_ID, virtual_processor_id, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_XLAT);
	// 32-bit fields
	EVMCS_RANGE(VMCS_GUEST_ES_LIMIT, VMCS_GUEST_IDTR_LIMIT, guest_es_limit, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP2);
	EVMCS_RANGE(VMCS_GUEST_ES_ACCESS_RIGHTS, VMCS_GUEST_TR_ACCESS_RIGHTS, guest_es_ar_bytes, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP2);
	EVMCS_RANGE(VMCS_VM_INSTRUCTION_ERROR, VMCS_VMX_INSTRUCTION_INFO, vm_instruction_error, HV_VMX_ENLIGHTENED_CLEAN_FIELD_NONE);
	EVMCS_RANGE(VMCS_PAGE_FAULT_ERROR_CODE_MASK, VMCS_CR3_TARGET_COUNT, page_fault_error_code_mask, HV_VMX_ENLIGHTENED_CLEAN_FIELD_ALL);
	EVMCS_RANGE(VMCS_VM_EXIT_MSR_STORE_COUNT, VMCS_VM_EXIT_MSR_LOAD_COUNT, vm_exit_msr_store_count, HV_VMX_ENLIGHTENED_CLEAN_FIELD_ALL);
	EVMCS_RANGE(VMCS_VM_ENTRY_INTR_INFO_FIELD, VMCS_VM_ENTRY_INSTRUCTION_LEN, vm_entry_intr_info_field, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_EVENT);
	EVMCS_ONE(VMCS_VM_ENTRY_MSR_LOAD_COUNT, vm_entry_msr_load_count, HV_VMX_ENLIGHTENED_CLEAN_FIELD_ALL);
	EVMCS_ONE(VMCS_PIN_BASED_VM_EXEC_CONTROL, pin_based_vm_exec_control, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP1);
	EVMCS_ONE(VMCS_CPU_BASED_VM_EXEC_CONTROL, cpu_based_vm_exec_control, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_PROC);
	EVMCS_ONE(VMCS_EXCEPTION_BITMAP, exception_bitmap, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_EXCPN);
	EVMCS_ONE(VMCS_VM_EXIT_CONTROLS, vm_exit_controls, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP1);
	EVMCS_ONE(VMCS_VM_ENTRY_CONTROLS, vm_entry_controls, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_ENTRY);
	EVMCS_ONE(VMCS_TPR_THRESHOLD, tpr_threshold, HV_VMX_ENLIGHTENED_CLEAN_FIELD_NONE);
	EVMCS_ONE(VMCS_SECONDARY_VM_EXEC_CONTROL, secondary_vm_exec_control, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP1);
	EVMCS_ONE(VMCS_GUEST_INTERRUPTIBILITY_INFO, guest_interruptibility_info, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_BASIC);
	EVMCS_ONE(VMCS_GUEST_ACTIVITY_STATE, guest_activity_state, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_ONE(VMCS_GUEST_SYSENTER_CS, guest_sysenter_cs, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_ONE(VMCS_HOST_IA32_SYSENTER_CS, host_ia32_sysenter_cs, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_GRP1);
	// 64-bit and natural-width fields
	EVMCS_RANGE(VMCS_GUEST_ES_BASE, VMCS_GUEST_IDTR_BASE, guest_es_base, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP2);
	EVMCS_RANGE(VMCS_CR0_GUEST_HOST_MASK, VMCS_CR4_READ_SHADOW, cr0_guest_host_mask, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CRDR);
	EVMCS_RANGE(VMCS_GUEST_CR0, VMCS_GUEST_CR4, guest_cr0, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CRDR);
	EVMCS_RANGE(VMCS_HOST_CR0, VMCS_HOST_CR4, host_cr0, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_GRP1);
	EVMCS_RANGE(VMCS_HOST_FS_BASE, VMCS_HOST_IDTR_BASE, host_fs_base, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_POINTER);
	EVMCS_RANGE(VMCS_GUEST_IA32_DEBUGCTL, VMCS_GUEST_IA32_EFER, guest_ia32_debugctl, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_RANGE(VMCS_GUEST_PDPTR0, VMCS_GUEST_PDPTR3, guest_pdptr0, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_RANGE(VMCS_HOST_IA32_PAT, VMCS_HOST_IA32_EFER, host_ia32_pat, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_GRP1);
	EVMCS_RANGE(VMCS_IO_BITMAP_A, VMCS_IO_BITMAP_B, io_bitmap_a, HV_VMX_ENLIGHTENED_CLEAN_FIELD_IO_BITMAP);
	EVMCS_RANGE(VMCS_VM_EXIT_MSR_STORE_ADDR, VMCS_VM_ENTRY_MSR_LOAD_ADDR, vm_exit_msr_store_addr, HV_VMX_ENLIGHTENED_CLEAN_FIELD_ALL);
	EVMCS_RANGE(VMCS_GUEST_SYSENTER_ESP, VMCS_GUEST_SYSENTER_EIP, guest_sysenter_esp, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_RANGE(VMCS_HOST_IA32_SYSENTER_ESP, VMCS_HOST_IA32_SYSENTER_EIP, host_ia32_sysenter_esp, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_GRP1);
	EVMCS_ONE(VMCS_MSR_BITMAP, msr_bitmap, HV_VMX_ENLIGHTENED_CLEAN_FIELD_MSR_BITMAP);
	EVMCS_ONE(VMCS_TSC_OFFSET, tsc_offset, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP2);
	EVMCS_ONE(VMCS_VIRTUAL_APIC_PAGE_ADDR, virtual_apic_page_addr, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP2);
	EVMCS_ONE(VMCS_EPT_POINTER, ept_pointer, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_XLAT);
	EVMCS_ONE(VMCS_XSS_EXIT_BITMAP, xss_exit_bitmap, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP2);
	EVMCS_ONE(VMCS_ENCLS_EXITING_BITMAP, encls_exiting_bitmap, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP2);
	EVMCS_ONE(VMCS_TSC_MULTIPLIER, tsc_multiplier, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CONTROL_GRP2);
	EVMCS_ONE(VMCS_GUEST_PHYSICAL_ADDRESS, guest_physical_address, HV_VMX_ENLIGHTENED_CLEAN_FIELD_NONE);
	EVMCS_ONE(VMCS_LINK_POINTER, vmcs_link_pointer, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_ONE(VMCS_GUEST_IA32_PERF_GLOBAL_CTRL, guest_ia32_perf_global_ctrl, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_ONE(VMCS_GUEST_BNDCFGS, guest_bndcfgs, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_ONE(VMCS_HOST_IA32_PERF_GLOBAL_CTRL, host_ia32_perf_global_ctrl, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_GRP1);
	EVMCS_ONE(VMCS_EXIT_QUALIFICATION, exit_qualification, HV_VMX_ENLIGHTENED_CLEAN_FIELD_NONE);
	EVMCS_ONE(VMCS_GUEST_LINEAR_ADDRESS, guest_linear_address, HV_VMX_ENLIGHTENED_CLEAN_FIELD_NONE);
	EVMCS_ONE(VMCS_GUEST_DR7, guest_dr7, HV_VMX_ENLIGHTENED_CLEAN_FIELD_CRDR);
	EVMCS_ONE(VMCS_GUEST_RSP, guest_rsp, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_BASIC);
	EVMCS_ONE(VMCS_GUEST_RIP, guest_rip, HV_VMX_ENLIGHTENED_CLEAN_FIELD_NONE);
	EVMCS_ONE(VMCS_GUEST_RFLAGS, guest_rflags, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_BASIC);
	EVMCS_ONE(VMCS_GUEST_PENDING_DBG_EXCEPTIONS, guest_pending_dbg_exceptions, HV_VMX_ENLIGHTENED_CLEAN_FIELD_GUEST_GRP1);
	EVMCS_ONE(VMCS_HOST_RSP, host_rsp, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_POINTER);
	EVMCS_ONE(VMCS_HOST_RIP, host_rip, HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_GRP1);
	return 0;
}

#undef EVMCS_DESC
#undef EVMCS_RANGE
#undef EVMCS_ONE

GUEST_CODE static noinline void evmcs_write(uint64 evmcs_gpa, uint64 field, uint32 desc, uint64 value)
{
	uint64 addr = evmcs_gpa + (desc & 0xFFFF);
	uint64 width = (field >> 13) & 3;
	if (width == 0)
		*(volatile uint16*)addr = (uint16)value;
	else if (width == 2)
		*(volatile uint32*)addr = (uint32)value;
	else
		*(volatile uint64*)addr = value;
	((volatile struct hv_enlightened_vmcs*)evmcs_gpa)->hv_clean_fields &= ~(desc >> 16);
}

GUEST_CODE static noinline void nested_deactivate_evmcs_intel(uint64 cpu_id)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	uint8 active = globals->active_evmcs_vm[cpu_id];
	if (!active)
		return;
	uint64 evmcs_gpa = X86_SYZOS_ADDR_EVMCS(cpu_id, active - 1);
	volatile struct hv_vp_assist_page* vp_assist =
	    (volatile struct hv_vp_assist_page*)X86_SYZOS_ADDR_HV_VP_ASSIST(cpu_id);
	// Restore VP assist fields before vmclear so KVM's nested_evmcs_handle_vmclear() runs.
	// Preserve host_es_selector/host_cs_selector (at offset 8) in case the eVMCS cap is disabled
	// in L0, where vmclear treats the page as VMCS12 and zeroes launch_state at offset 8.
	vp_assist->current_nested_vmcs = evmcs_gpa;
	vp_assist->enlighten_vmentry = 1;
	uint64 host_sel_off = __builtin_offsetof(struct hv_enlightened_vmcs, host_es_selector);
	uint32 saved_host_sel = *(volatile uint32*)(evmcs_gpa + host_sel_off);
	asm volatile("vmclear %0" : : "m"(evmcs_gpa) : "memory", "cc");
	*(volatile uint32*)(evmcs_gpa + host_sel_off) = saved_host_sel;
	vp_assist->enlighten_vmentry = 0;
	vp_assist->current_nested_vmcs = ~0ULL;
	globals->active_evmcs_vm[cpu_id] = 0;
}

// Select either eVMCS or regular VMCS for the given L2 VM before accessing its state or entering L2.
GUEST_CODE static noinline bool nested_select_vm_intel(uint64 cpu_id, uint64 vm_id)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (globals->evmcs_enabled[cpu_id][vm_id]) {
		if (globals->active_evmcs_vm[cpu_id] != vm_id + 1) {
			nested_deactivate_evmcs_intel(cpu_id);
			volatile struct hv_vp_assist_page* vp_assist =
			    (volatile struct hv_vp_assist_page*)X86_SYZOS_ADDR_HV_VP_ASSIST(cpu_id);
			vp_assist->current_nested_vmcs = X86_SYZOS_ADDR_EVMCS(cpu_id, vm_id);
			vp_assist->enlighten_vmentry = 1;
			globals->active_evmcs_vm[cpu_id] = vm_id + 1;
		}
		return true;
	}
	nested_deactivate_evmcs_intel(cpu_id);
	return nested_vmptrld(cpu_id, vm_id);
}

GUEST_CODE static noinline bool nested_vmcs_field_exists(uint64 cpu_id, uint64 vm_id, uint64 field)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (globals->evmcs_enabled[cpu_id][vm_id])
		return evmcs_field_desc(field) != 0;
	return vmcs_field_exists(field);
}

GUEST_CODE static noinline uint64 nested_vmread(uint64 cpu_id, uint64 vm_id, uint64 field)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (globals->evmcs_enabled[cpu_id][vm_id]) {
		uint32 desc = evmcs_field_desc(field);
		if (!desc)
			return 0;
		uint64 addr = X86_SYZOS_ADDR_EVMCS(cpu_id, vm_id) + (desc & 0xFFFF);
		uint64 width = (field >> 13) & 3;
		if (width == 0)
			return *(volatile uint16*)addr;
		if (width == 2)
			return *(volatile uint32*)addr;
		return *(volatile uint64*)addr;
	}
	return vmread(field);
}

GUEST_CODE static noinline bool nested_vmwrite_noassert(uint64 cpu_id, uint64 vm_id,
							uint64 field, uint64 value)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (globals->evmcs_enabled[cpu_id][vm_id]) {
		uint32 desc = evmcs_field_desc(field);
		if (!desc)
			return false;
		evmcs_write(X86_SYZOS_ADDR_EVMCS(cpu_id, vm_id), field, desc, value);
		return true;
	}
	return vmwrite_noassert(field, value);
}

GUEST_CODE static noinline void nested_vmwrite(uint64 cpu_id, uint64 vm_id, uint64 field, uint64 value)
{
	if (!nested_vmwrite_noassert(cpu_id, vm_id, field, value))
		guest_uexit(UEXIT_ASSERT);
}

GUEST_CODE static noinline bool nested_vmwrite_if_exists(uint64 cpu_id, uint64 vm_id,
							 uint64 field, uint64 value)
{
	if (!nested_vmcs_field_exists(cpu_id, vm_id, field))
		return false;
	nested_vmwrite(cpu_id, vm_id, field, value);
	return true;
}

GUEST_CODE static noinline void nested_vmcs_set_bits(uint64 cpu_id, uint64 vm_id,
						     uint64 field, uint64 bits)
{
	nested_vmwrite(cpu_id, vm_id, field, nested_vmread(cpu_id, vm_id, field) | bits);
}

GUEST_CODE static noinline void vmcb_write16(uint64 vmcb, uint16 offset, uint16 val)
{
	*((volatile uint16*)(vmcb + offset)) = val;
}

GUEST_CODE static noinline void vmcb_write32(uint64 vmcb, uint16 offset, uint32 val)
{
	*((volatile uint32*)(vmcb + offset)) = val;
}

GUEST_CODE static noinline uint32 vmcb_read32(uint64 vmcb, uint16 offset)
{
	return *((volatile uint32*)(vmcb + offset));
}

GUEST_CODE static noinline void vmcb_write64(uint64 vmcb, uint16 offset, uint64 val)
{
	*((volatile uint64*)(vmcb + offset)) = val;
}

GUEST_CODE static noinline void vmcb_update_bits32(uint64 vmcb, uint16 offset,
						   uint32 set_bits, uint32 clear_bits)
{
	uint32 val = vmcb_read32(vmcb, offset);
	val = (val & ~clear_bits) | set_bits;
	vmcb_write32(vmcb, offset, val);
}

GUEST_CODE static inline uint64 guest_apply_mask(uint64 val, uint64 set_mask,
						 uint64 unset_mask, uint64 flip_mask)
{
	return ((val & ~unset_mask) | set_mask) ^ flip_mask;
}

GUEST_CODE static noinline uint64 vmcb_read64(volatile uint8* vmcb, uint16 offset)
{
	return *((volatile uint64*)(vmcb + offset));
}

GUEST_CODE static void guest_memset(void* s, uint8 c, int size)
{
	volatile uint8* p = (volatile uint8*)s;
	for (int i = 0; i < size; i++)
		p[i] = c;
}

GUEST_CODE static void guest_memcpy(void* dst, void* src, int size)
{
	volatile uint8* d = (volatile uint8*)dst;
	volatile uint8* s = (volatile uint8*)src;
	for (int i = 0; i < size; i++)
		d[i] = s[i];
}

// Return EAX of the given CPUID leaf (subleaf 0).
GUEST_CODE static noinline uint32 cpuid_eax(uint32 leaf)
{
	uint32 eax = leaf, ecx = 0;
	asm volatile("cpuid" : "+a"(eax), "+c"(ecx) : : "ebx", "edx");
	return eax;
}

// Return ECX of the given CPUID leaf (subleaf 0).
GUEST_CODE static noinline uint32 cpuid_ecx(uint32 leaf)
{
	uint32 eax = leaf, ecx = 0;
	asm volatile("cpuid" : "+a"(eax), "+c"(ecx) : : "ebx", "edx");
	return ecx;
}

// Return EDX of the given CPUID leaf (subleaf 0).
GUEST_CODE static noinline uint32 cpuid_edx(uint32 leaf)
{
	uint32 eax = leaf, ecx = 0, edx = 0;
	asm volatile("cpuid" : "+a"(eax), "+c"(ecx), "=d"(edx) : : "ebx");
	return edx;
}

GUEST_CODE static noinline void
nested_enable_vmx_intel(uint64 cpu_id)
{
	// Without VMX (CPUID.1:ECX[5]) setting CR4.VMXE causes a #GP.
	if (!(cpuid_ecx(1) & X86_CPUID_1_ECX_VMX))
		return;

	uint64 vmxon_addr = X86_SYZOS_ADDR_VM_ARCH_SPECIFIC(cpu_id);
	uint64 cr4 = read_cr4();
	cr4 |= X86_CR4_VMXE;
	write_cr4(cr4);

	uint64 feature_control = rdmsr(X86_MSR_IA32_FEATURE_CONTROL);
	// Check if Lock bit (bit 0) is clear.
	if ((feature_control & 1) == 0) {
		// If unlocked, set Lock bit (bit 0) and Enable VMX outside SMX bit (bit 2).
		feature_control |= 0b101;
		asm volatile("wrmsr" : : "d"(0x0), "c"(X86_MSR_IA32_FEATURE_CONTROL), "A"(feature_control));
	}

	// Store revision ID at the beginning of VMXON.
	*(uint32*)vmxon_addr = rdmsr(X86_MSR_IA32_VMX_BASIC);
	uint8 error;
	// Can't use enter_vmx_operation() yet, because VMCS is not valid.
	asm volatile("vmxon %1; setna %0"
		     : "=q"(error)
		     : "m"(vmxon_addr)
		     : "memory", "cc");
	if (error) {
		guest_uexit(0xE2BAD0);
		return;
	}
}

GUEST_CODE static noinline void
nested_enable_svm_amd(uint64 cpu_id)
{
	// Without SVM (CPUID.80000001h:ECX[2]) setting EFER.SVME causes a #GP.
	if (!(cpuid_ecx(0x80000001) & X86_CPUID_EXT_SVM))
		return;

	// Get the Host Save Area (HSAVE) physical address for this CPU.
	// The HSAVE area stores the host processor's state on VMRUN and is restored on VMEXIT.
	uint64 hsave_addr = X86_SYZOS_ADDR_VM_ARCH_SPECIFIC(cpu_id);

	// Set the SVM Enable (SVME) bit in EFER. This enables SVM operations.
	uint64 efer = rdmsr(X86_MSR_IA32_EFER);
	efer |= X86_EFER_SVME;
	wrmsr(X86_MSR_IA32_EFER, efer);

	// Write the physical address of the HSAVE area to the VM_HSAVE_PA MSR.
	// This MSR tells the CPU where to save/restore host state during VMRUN/VMEXIT.
	wrmsr(X86_MSR_VM_HSAVE_PA, hsave_addr);
}

GUEST_CODE static noinline void
guest_handle_enable_nested(struct api_call_1* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() == CPU_VENDOR_INTEL) {
		nested_enable_vmx_intel(cpu_id);
	} else {
		nested_enable_svm_amd(cpu_id);
	}
}

// Calculate the size of the unused memory region from the boot arguments.
GUEST_CODE static uint64 get_unused_memory_size()
{
	volatile struct syzos_boot_args* args = (volatile struct syzos_boot_args*)X86_SYZOS_ADDR_BOOT_ARGS;
	for (uint32 i = 0; i < args->region_count; i++) {
		if (args->regions[i].gpa == X86_SYZOS_ADDR_UNUSED)
			return args->regions[i].pages * KVM_PAGE_SIZE;
	}
	return 0;
}

GUEST_CODE static void unused_lock_acquire(volatile struct syzos_globals* globals)
{
	while (__atomic_exchange_n(&globals->unused_lock, 1, __ATOMIC_ACQUIRE) != 0)
		asm volatile("pause");
}

GUEST_CODE static void unused_lock_release(volatile struct syzos_globals* globals)
{
	__atomic_store_n(&globals->unused_lock, 0, __ATOMIC_RELEASE);
}

GUEST_CODE static uint64 get_unused_total_size(volatile struct syzos_globals* globals)
{
	if (globals->total_size == 0)
		globals->total_size = get_unused_memory_size();
	return globals->total_size;
}

// Allocate a page from the top of X86_SYZOS_ADDR_UNUSED downward using a non-reclaiming bump
// allocator, keeping low 2 MiB-aligned UNUSED memory available for explicit nested mappings.
GUEST_CODE static uint64 guest_alloc_page()
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	unused_lock_acquire(globals);
	uint64 total = get_unused_total_size(globals);
	uint64 ptr = 0;
	if (total >= KVM_PAGE_SIZE && globals->alloc_offset <= total - KVM_PAGE_SIZE) {
		uint64 cand = X86_SYZOS_ADDR_UNUSED + (total - globals->alloc_offset - KVM_PAGE_SIZE);
		if (cand >= globals->reserved_unused_end) {
			globals->alloc_offset += KVM_PAGE_SIZE;
			ptr = cand;
		}
	}
	unused_lock_release(globals);
	if (!ptr)
		guest_fatal(UEXIT_ASSERT);

	guest_memset((void*)ptr, 0, KVM_PAGE_SIZE);
	return ptr;
}

#define L2_PA_MASK GENMASK_ULL(51, 12)
#define L2_2M_PA_MASK GENMASK_ULL(51, 21)
#define L2_1G_PA_MASK GENMASK_ULL(51, 30)
#define L2_PT_INDEX_MASK 0x1FFULL
#define L2_PAGE_OFFSET_MASK 0xFFFULL
#define L2_1G_OFFSET_MASK ((1ULL << 30) - 1)
#define L2_PT_NONLEAF_FLAGS (X86_PDE64_PRESENT | X86_PDE64_RW | X86_PDE64_USER)
// EPT leaf flags: RWX [2:0], memory type [5:3], IPAT [6], accessed/dirty [9:8] (excludes PS bit 7).
#define EPT_ENTRY_FLAGS_MASK 0x37FULL
// NPT leaf flags: P/RW/US [2:0] and NX bit 63.
#define NPT_ENTRY_FLAGS_MASK (X86_PDE64_PRESENT | X86_PDE64_RW | X86_PDE64_USER | (1ULL << 63))

GUEST_CODE static inline bool l2_entry_present(uint64 entry, cpu_vendor_id vendor)
{
	if (vendor == CPU_VENDOR_INTEL)
		return (entry & EPT_RWX_MASK) != 0;
	return (entry & X86_PDE64_PRESENT) != 0;
}

GUEST_CODE static uint64 l2_walk_to_pd(uint64 cpu_id, uint64 vm_id, uint64 gpa, cpu_vendor_id vendor)
{
	uint64 pml4_addr = X86_SYZOS_ADDR_VM_PGTABLE(cpu_id, vm_id);
	volatile uint64* pml4 = (volatile uint64*)pml4_addr;
	uint64 pml4_idx = (gpa >> 39) & L2_PT_INDEX_MASK;
	if (!l2_entry_present(pml4[pml4_idx], vendor)) {
		uint64 page = guest_alloc_page();
		pml4[pml4_idx] = page | L2_PT_NONLEAF_FLAGS;
	}

	volatile uint64* pdpt = (volatile uint64*)(pml4[pml4_idx] & L2_PA_MASK);
	uint64 pdpt_idx = (gpa >> 30) & L2_PT_INDEX_MASK;
	if (!l2_entry_present(pdpt[pdpt_idx], vendor)) {
		uint64 page = guest_alloc_page();
		pdpt[pdpt_idx] = page | L2_PT_NONLEAF_FLAGS;
	} else if (pdpt[pdpt_idx] & X86_PDE64_PS)
		return 0;

	return pdpt[pdpt_idx] & L2_PA_MASK;
}

// Helper to map a 4 KiB page in L2's EPT/NPT, splitting an existing 2 MiB PDE if necessary.
GUEST_CODE static void l2_map_page(cpu_vendor_id vendor, uint64 cpu_id, uint64 vm_id,
				   uint64 gpa, uint64 host_pa, uint64 flags, bool overwrite)
{
	uint64 pd_addr = l2_walk_to_pd(cpu_id, vm_id, gpa, vendor);
	if (!pd_addr)
		return;
	volatile uint64* pd = (volatile uint64*)pd_addr;

	uint64 pd_idx = (gpa >> 21) & L2_PT_INDEX_MASK;
	if (!l2_entry_present(pd[pd_idx], vendor)) {
		uint64 page = guest_alloc_page();
		pd[pd_idx] = page | L2_PT_NONLEAF_FLAGS;
	} else if (pd[pd_idx] & X86_PDE64_PS) {
		uint64 old_pde = pd[pd_idx];
		uint64 base_pa = old_pde & L2_2M_PA_MASK;
		uint64 split_flags = (old_pde & (GENMASK_ULL(63, 52) | L2_PAGE_OFFSET_MASK)) & ~X86_PDE64_PS;
		uint64 pt_page = guest_alloc_page();
		volatile uint64* new_pt = (volatile uint64*)pt_page;
		for (uint64 i = 0; i < 512; i++)
			new_pt[i] = (base_pa + i * KVM_PAGE_SIZE) | split_flags;
		pd[pd_idx] = pt_page | L2_PT_NONLEAF_FLAGS;
	}

	volatile uint64* pt = (volatile uint64*)(pd[pd_idx] & L2_PA_MASK);
	uint64 pt_idx = (gpa >> 12) & L2_PT_INDEX_MASK;
	if (overwrite || !l2_entry_present(pt[pt_idx], vendor))
		pt[pt_idx] = l2_entry_present(flags, vendor) ? ((host_pa & L2_PA_MASK) | flags) : 0;
}

// Helper to map a 2 MiB hugepage in L2's EPT/NPT.
GUEST_CODE static void l2_map_huge_page(cpu_vendor_id vendor, uint64 cpu_id, uint64 vm_id,
					uint64 gpa, uint64 host_pa, uint64 flags)
{
	uint64 pd_addr = l2_walk_to_pd(cpu_id, vm_id, gpa, vendor);
	if (!pd_addr)
		return;
	volatile uint64* pd = (volatile uint64*)pd_addr;
	uint64 pd_idx = (gpa >> 21) & L2_PT_INDEX_MASK;
	pd[pd_idx] = l2_entry_present(flags, vendor) ? ((host_pa & L2_2M_PA_MASK) | flags | X86_PDE64_PS) : 0;
}

// Allocate the globals page of an L2 VM, see setup_l2_page_tables().
GUEST_CODE static uint64 l2_alloc_globals_page()
{
	uint64 page = guest_alloc_page();
	volatile struct syzos_globals* l2_globals = (volatile struct syzos_globals*)page;
	// L2 sees the same heap pages as L1, which already uses them (e.g. for the page tables of
	// this very VM), so L2 must not allocate from the heap. Mark its heap as exhausted.
	l2_globals->total_size = KVM_PAGE_SIZE;
	l2_globals->alloc_offset = KVM_PAGE_SIZE;
	return page;
}

GUEST_CODE static bool l2_region_backing_pa(uint64 cpu_id, uint64 vm_id, uint64 gpa,
					    uint64 reg_gpa, int page_idx, uint64 l2_globals_pa,
					    uint64* out_pa)
{
	if (reg_gpa == X86_SYZOS_ADDR_USER_CODE && (uint64)page_idx == cpu_id) {
		// Map the user code page of this vCPU to the VM's dedicated code buffer.
		// L2 SYZOS runs with the same vCPU index as L1 (see nested_load_syzos),
		// so this is where it looks for its program.
		*out_pa = X86_SYZOS_ADDR_VM_CODE(cpu_id, vm_id);
		return true;
	}
	if (reg_gpa == X86_SYZOS_ADDR_GLOBALS) {
		// L2 gets its own globals page so it does not overwrite L1's globals.
		*out_pa = l2_globals_pa;
		return true;
	}
	if (reg_gpa == X86_SYZOS_ADDR_STACK_BOTTOM) {
		// Map only stack page 0 to the VM's dedicated stack buffer so L1 vCPU stacks
		// remain isolated from L2.
		if (page_idx != 0)
			return false;
		*out_pa = X86_SYZOS_ADDR_VM_STACK(cpu_id, vm_id);
		return true;
	}
	*out_pa = gpa;
	return true;
}

GUEST_CODE static noinline void setup_l2_page_tables(cpu_vendor_id vendor, uint64 cpu_id, uint64 vm_id)
{
	// Intel EPT: set Read, Write, Execute.
	// AMD NPT: set Present, Write, User.
	// The accessed and dirty bits are deliberately left clear, so that L0 has to set them when
	// L2 touches the page: always for NPT, and for EPT if the fuzzer enables the A/D bits in the
	// EPT pointer (which is also what makes L0 log the dirty pages to the PML buffer of L1).
	uint64 flags = X86_PDE64_PRESENT | X86_PDE64_RW | X86_PDE64_USER;
	if (vendor == CPU_VENDOR_INTEL)
		flags |= EPT_MEMTYPE_WB;

	uint64 l2_globals_pa = l2_alloc_globals_page();

	// Replicate L1 memory layout from boot args.
	volatile struct syzos_boot_args* args = (volatile struct syzos_boot_args*)X86_SYZOS_ADDR_BOOT_ARGS;
	uint32 region_count = args->region_count;
	const uint32 max_regions = (KVM_PAGE_SIZE - sizeof(struct syzos_boot_args)) / sizeof(struct mem_region);
	if (region_count > max_regions)
		region_count = max_regions;
	for (uint32 i = 0; i < region_count; i++) {
		struct mem_region r;
		r.gpa = args->regions[i].gpa;
		r.pages = args->regions[i].pages;
		r.flags = args->regions[i].flags;

		// Skip NO_HOST_MEM regions (like the Exit/UEXIT region).
		// This ensures that L2 accesses to these pages cause a nested page fault
		// (EPT Violation / NPT Fault), allowing L1 to intercept and modify the exit code.
		if (r.flags & MEM_REGION_FLAG_NO_HOST_MEM)
			continue;

		// Map the initial X86_SYZOS_L2_UNUSED_PAGES of UNUSED for L2 scratch/allocator overhead.
		if (r.flags & MEM_REGION_FLAG_REMAINING)
			r.pages = X86_SYZOS_L2_UNUSED_PAGES;

		for (int p = 0; p < r.pages; p++) {
			uint64 gpa = r.gpa + ((uint64)p * KVM_PAGE_SIZE);
			uint64 backing = 0;
			if (!l2_region_backing_pa(cpu_id, vm_id, gpa, r.gpa, p, l2_globals_pa, &backing))
				continue;
			l2_map_page(vendor, cpu_id, vm_id, gpa, backing, flags, false);
		}
	}
}

GUEST_CODE static noinline void nested_vmwrite_zero_if_exists(uint64 field)
{
	if (vmcs_field_exists(field))
		vmwrite(field, 0);
}

GUEST_CODE static noinline void init_vmcs_control_fields(uint64 cpu_id, uint64 vm_id)
{
	// Read and write Pin-Based controls from TRUE MSR.
	uint64 vmx_msr = rdmsr(X86_MSR_IA32_VMX_TRUE_PINBASED_CTLS);
	vmwrite(VMCS_PIN_BASED_VM_EXEC_CONTROL, (uint32)vmx_msr);

	// Setup Secondary Processor-Based controls: enable EPT.
	vmx_msr = (uint32)rdmsr(X86_MSR_IA32_VMX_PROCBASED_CTLS2);
	vmx_msr |= SECONDARY_EXEC_ENABLE_EPT | SECONDARY_EXEC_ENABLE_RDTSCP;
	vmwrite(VMCS_SECONDARY_VM_EXEC_CONTROL, vmx_msr);

	// Read and write Primary Processor-Based controls from TRUE MSR.
	// We also add the bit to enable the secondary controls.
	vmx_msr = rdmsr(X86_MSR_IA32_VMX_TRUE_PROCBASED_CTLS);
	vmx_msr |= CPU_BASED_ACTIVATE_SECONDARY_CONTROLS;
	// Exit on HLT and RDTSC.
	vmx_msr |= CPU_BASED_HLT_EXITING | CPU_BASED_RDTSC_EXITING;
	vmwrite(VMCS_CPU_BASED_VM_EXEC_CONTROL, (uint32)vmx_msr);

	// Set up VM-Exit controls via TRUE MSR: indicate a 64-bit host.
	vmx_msr = rdmsr(X86_MSR_IA32_VMX_TRUE_EXIT_CTLS);
	vmwrite(VMCS_VM_EXIT_CONTROLS, (uint32)vmx_msr | VM_EXIT_HOST_ADDR_SPACE_SIZE);
	// Read and write VM-Entry controls from TRUE MSR
	// We add the bit to indicate a 64-bit guest.
	vmx_msr = rdmsr(X86_MSR_IA32_VMX_TRUE_ENTRY_CTLS);
	vmwrite(VMCS_VM_ENTRY_CONTROLS, (uint32)vmx_msr | VM_ENTRY_IA32E_MODE);

	// Set up the EPT Pointer.
	// We use the L2 PML4 address we calculate in guest_handle_create_nested_vm.
	// The EPT Pointer has:
	// - Memory Type = 6 (Write-Back)
	// - Page-Walk Length = 3 (meaning 4 levels: PML4, PDPT, PD, PT)
	// - Address of the PML4 table
	uint64 eptp = (X86_SYZOS_ADDR_VM_PGTABLE(cpu_id, vm_id) & ~L2_PAGE_OFFSET_MASK) | (6 << 0) | (3 << 3);
	vmwrite(VMCS_EPT_POINTER, eptp);

	// Set CR0/CR4 masks and shadows.
	// This simple setup (masks=0) means any guest CR0/CR4 write is allowed
	// and won't cause a VM-Exit.
	vmwrite(VMCS_CR0_GUEST_HOST_MASK, 0);
	vmwrite(VMCS_CR4_GUEST_HOST_MASK, 0);
	vmwrite(VMCS_CR0_READ_SHADOW, read_cr0());
	vmwrite(VMCS_CR4_READ_SHADOW, read_cr4());

	// Disable the bitmaps which we do not use.
	vmwrite(VMCS_MSR_BITMAP, 0);
	vmwrite(VMCS_VMREAD_BITMAP, 0);
	vmwrite(VMCS_VMWRITE_BITMAP, 0);

	// Intercept #UD (Invalid Opcode)
	vmwrite(VMCS_EXCEPTION_BITMAP, (1 << 6));

	// Initialize the fields we do not use: the SDM requires all fields to be
	// initialized with VMWRITE. Skip the ones that do not exist on this CPU.
	nested_vmwrite_zero_if_exists(VMCS_VIRTUAL_PROCESSOR_ID);
	nested_vmwrite_zero_if_exists(VMCS_POSTED_INTR_NV);
	nested_vmwrite_zero_if_exists(VMCS_APIC_ACCESS_ADDR);
	nested_vmwrite_zero_if_exists(VMCS_VIRTUAL_APIC_PAGE_ADDR);
	nested_vmwrite_zero_if_exists(VMCS_POSTED_INTR_DESC_ADDR);
	nested_vmwrite_zero_if_exists(VMCS_VM_FUNCTION_CONTROL);
	nested_vmwrite_zero_if_exists(VMCS_EPTP_LIST_ADDRESS);
	nested_vmwrite_zero_if_exists(VMCS_XSS_EXIT_BITMAP);
	nested_vmwrite_zero_if_exists(VMCS_ENCLS_EXITING_BITMAP);
	vmwrite(VMCS_PAGE_FAULT_ERROR_CODE_MASK, 0);
	vmwrite(VMCS_PAGE_FAULT_ERROR_CODE_MATCH, -1);
	vmwrite(VMCS_CR3_TARGET_COUNT, 0);
	vmwrite(VMCS_VM_EXIT_MSR_STORE_COUNT, 0);
	vmwrite(VMCS_VM_EXIT_MSR_LOAD_COUNT, 0);
	vmwrite(VMCS_VM_ENTRY_MSR_LOAD_COUNT, 0);
	vmwrite(VMCS_VM_ENTRY_INTR_INFO_FIELD, 0);
	vmwrite(VMCS_VM_ENTRY_EXCEPTION_ERROR_CODE, 0);
	vmwrite(VMCS_VM_ENTRY_INSTRUCTION_LEN, 0);
	nested_vmwrite_zero_if_exists(VMCS_TPR_THRESHOLD);
}

// Common L2 exit reasons for Intel and AMD.
typedef enum {
	SYZOS_NESTED_EXIT_REASON_HLT = 1,
	SYZOS_NESTED_EXIT_REASON_INVD = 2,
	SYZOS_NESTED_EXIT_REASON_CPUID = 3,
	SYZOS_NESTED_EXIT_REASON_RDTSC = 4,
	SYZOS_NESTED_EXIT_REASON_RDTSCP = 5,
	SYZOS_NESTED_EXIT_REASON_EPT_VIOLATION = 6,
	SYZOS_NESTED_EXIT_REASON_UNKNOWN = 0xFF,
} syz_nested_exit_reason;

GUEST_CODE static void handle_nested_uexit(uint64 exit_code)
{
	// Increment the nesting level (top byte).
	uint64 level = (exit_code >> 56) + 1;
	exit_code = (exit_code & 0x00FFFFFFFFFFFFFFULL) | (level << 56);

	// Perform L1 uexit with the modified code.
	guest_uexit(exit_code);
	// guest_uexit terminates, so we don't return.
}

GUEST_CODE static void guest_uexit_l2(uint64 exit_reason, syz_nested_exit_reason mapped_reason,
				      cpu_vendor_id vendor)
{
	if (mapped_reason != SYZOS_NESTED_EXIT_REASON_UNKNOWN) {
		guest_uexit(0xe2e20000 | mapped_reason);
	} else if (vendor == CPU_VENDOR_INTEL) {
		guest_uexit(0xe2110000 | exit_reason);
	} else {
		// AMD exit codes are 64-bit, and the error ones (e.g. VMEXIT_INVALID) are negative.
		// Only report the low 16 bits, so that they do not turn into UEXIT_END and friends.
		guest_uexit(0xe2aa0000 | (exit_reason & 0xffff));
	}
}

#define EXIT_REASON_CPUID 0xa
#define EXIT_REASON_HLT 0xc
#define EXIT_REASON_INVD 0xd
#define EXIT_REASON_EPT_VIOLATION 0x30
#define EXIT_REASON_RDTSC 0x10
#define EXIT_REASON_RDTSCP 0x33

GUEST_CODE static syz_nested_exit_reason map_intel_exit_reason(uint64 basic_reason)
{
	// Disable optimizations.
	volatile uint64 reason = basic_reason;
	if (reason == EXIT_REASON_HLT)
		return SYZOS_NESTED_EXIT_REASON_HLT;
	if (reason == EXIT_REASON_INVD)
		return SYZOS_NESTED_EXIT_REASON_INVD;
	if (reason == EXIT_REASON_CPUID)
		return SYZOS_NESTED_EXIT_REASON_CPUID;
	if (reason == EXIT_REASON_RDTSC)
		return SYZOS_NESTED_EXIT_REASON_RDTSC;
	if (reason == EXIT_REASON_RDTSCP)
		return SYZOS_NESTED_EXIT_REASON_RDTSCP;
	if (reason == EXIT_REASON_EPT_VIOLATION)
		return SYZOS_NESTED_EXIT_REASON_EPT_VIOLATION;
	return SYZOS_NESTED_EXIT_REASON_UNKNOWN;
}

// Basic exit reasons 0-63 of the VM exits caused by the execution of an instruction that L1 is
// expected to emulate and skip: CPUID (10), INVD (13), INVLPG (14), RDPMC (15), RDTSC (16),
// VMCALL (18), VMX instructions (19-27), CR access (28), DR access (29), I/O (30), RDMSR (31),
// WRMSR (32), MWAIT (36), MONITOR (39), PAUSE (40), GDTR/IDTR access (46), LDTR/TR access (47),
// INVEPT (50), RDTSCP (51), INVVPID (53), WBINVD (54), XSETBV (55), RDRAND (57), INVPCID (58),
// VMFUNC (59), ENCLS (60), RDSEED (61), XSAVES (63).
// HLT (12) is deliberately missing: an L2 program ends with HLT, and skipping it would make L2
// run into the memory past its code when resumed.
#define EXIT_REASONS_TO_SKIP_INTEL 0xbeecc191fffde400ULL
#define EXIT_REASON_XRSTORS 64

// After reporting an exit caused by an instruction, move the L2 RIP past it, so that resuming L2
// executes the next instruction instead of exiting for the same reason again.
GUEST_CODE static void advance_l2_rip_intel(uint64 exit_reason, uint64 cpu_id, uint64 vm_id)
{
	if (exit_reason >> 16)
		return;
	uint64 basic_reason = exit_reason & 0xFFFF;
	if ((basic_reason != EXIT_REASON_XRSTORS) &&
	    ((basic_reason >= 64) || !((EXIT_REASONS_TO_SKIP_INTEL >> basic_reason) & 1)))
		return;
	// The CPU reports the length of the instruction for all these exits.
	nested_vmwrite(cpu_id, vm_id, VMCS_GUEST_RIP,
		       nested_vmread(cpu_id, vm_id, VMCS_GUEST_RIP) +
			   nested_vmread(cpu_id, vm_id, VMCS_VM_EXIT_INSTRUCTION_LEN));
}

// Called from inline asm; see the forward declaration above for why this is non-static.
__attribute__((used))
GUEST_CODE void
// NOLINTNEXTLINE(misc-definitions-in-headers)
nested_vm_exit_handler_intel(struct l2_guest_regs* regs)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	// Recover cpu_id from the stack. It was pushed before L1 registers.
	// Stack: [RFLAGS] [cpu_id] [launch] [L1 GPRs x6] [L2 GPRs x15]
	// Index: 23       22       21       15..20        0..14
	// regs points to the start of L2 GPRs.
	uint64 cpu_id = *(uint64*)((char*)regs + sizeof(struct l2_guest_regs) + 7 * 8);
	uint64 vm_id = globals->active_vm_id[cpu_id];

	// Persist L2 registers.
	guest_memcpy((void*)&globals->l2_ctx[cpu_id][vm_id], regs, sizeof(struct l2_guest_regs));

	uint64 exit_reason = nested_vmread(cpu_id, vm_id, VMCS_VM_EXIT_REASON);
	uint64 basic_reason = exit_reason & 0xFFFF;

	// Handle EPT Violation (Nested UEXIT).
	if ((exit_reason >> 16) == 0 && basic_reason == EXIT_REASON_EPT_VIOLATION) {
		uint64 gpa = nested_vmread(cpu_id, vm_id, VMCS_GUEST_PHYSICAL_ADDRESS);
		// Only handle violations on the specific UEXIT page.
		if ((gpa & ~L2_PAGE_OFFSET_MASK) == X86_SYZOS_ADDR_EXIT) {
			// This is a uexit from L2.
			// We enforced usage of RAX in guest_uexit.
			// Read RAX from the saved L2 guest registers.
			// Note: On Intel exit, guest registers are NOT saved to VMCS.
			// They are saved to 'regs' by our asm wrapper.
			handle_nested_uexit(regs->rax);
			// Advance L2 RIP past the 3-byte `movq %rax, (%rdx)` in guest_uexit().
			nested_vmwrite(cpu_id, vm_id, VMCS_GUEST_RIP,
				       nested_vmread(cpu_id, vm_id, VMCS_GUEST_RIP) + X86_SYZOS_UEXIT_INSN_LEN);
			return;
		}
	}

	syz_nested_exit_reason mapped_reason = (exit_reason >> 16)
						   ? SYZOS_NESTED_EXIT_REASON_UNKNOWN
						   : map_intel_exit_reason(basic_reason);
	guest_uexit_l2(exit_reason, mapped_reason, CPU_VENDOR_INTEL);
	advance_l2_rip_intel(exit_reason, cpu_id, vm_id);
}

extern char after_vmentry_label;
__attribute__((naked)) GUEST_CODE static void nested_vm_exit_handler_intel_asm(void)
{
	asm volatile(R"(
      // Save L2's GPRs. This creates the 'struct l2_guest_regs' on the stack.
      // We push in reverse order so that RAX ends up at offset 0 (Top of Stack).
      push %%r15
      push %%r14
      push %%r13
      push %%r12
      push %%r11
      push %%r10
      push %%r9
      push %%r8
      push %%rbp
      push %%rdi
      push %%rsi
      push %%rdx
      push %%rcx
      push %%rbx
      push %%rax

      // Prepare arguments for the C handler:
      //    arg1 (RDI) = pointer to the saved registers
      mov %%rsp, %%rdi

      // Align RSP to 16 bytes for the C call, since VMCS_HOST_RSP depends on
      // the compiler's stack frame around the vmentry inline asm.
      mov %%rsp, %%rbp
      andq $-16, %%rsp

      // Call the C handler.
      call nested_vm_exit_handler_intel

      // Restore pre-alignment RSP pointing at struct l2_guest_regs.
      mov %%rbp, %%rsp

      // The C handler has processed the exit. Now, return to the L1 command
      // processing loop. VMX remains enabled.

      // 1. Discard L2 GPRs.
      add %[l2_regs_size], %%rsp

      // 2. Restore L1 callee-saved registers.
      // Order must be reverse of push: r15, r14, r13, r12, rbp, rbx.
      pop %%r15
      pop %%r14
      pop %%r13
      pop %%r12
      pop %%rbp
      pop %%rbx

      // 3. Discard launch flag and cpu_id.
      add $16, %%rsp

      // 4. Restore L1 RFLAGS and Red Zone without clobbering flags.
      popfq
      lea 128(%%rsp), %%rsp

      // Jump to L1 main flow
      jmp after_vmentry_label
	)"

		     : : [l2_regs_size] "i"(sizeof(struct l2_guest_regs)) : "memory", "cc", "rdi");
}

#define VMEXIT_RDTSC 0x6e
#define VMEXIT_CPUID 0x72
#define VMEXIT_INVD 0x76
#define VMEXIT_HLT 0x78
#define VMEXIT_NPF 0x400
#define VMEXIT_RDTSCP 0x87

GUEST_CODE static syz_nested_exit_reason map_amd_exit_reason(uint64 basic_reason)
{
	// Disable optimizations.
	volatile uint64 reason = basic_reason;
	if (reason == VMEXIT_HLT)
		return SYZOS_NESTED_EXIT_REASON_HLT;
	if (reason == VMEXIT_INVD)
		return SYZOS_NESTED_EXIT_REASON_INVD;
	if (reason == VMEXIT_CPUID)
		return SYZOS_NESTED_EXIT_REASON_CPUID;
	if (reason == VMEXIT_RDTSC)
		return SYZOS_NESTED_EXIT_REASON_RDTSC;
	if (reason == VMEXIT_RDTSCP)
		return SYZOS_NESTED_EXIT_REASON_RDTSCP;
	if (reason == VMEXIT_NPF)
		return SYZOS_NESTED_EXIT_REASON_EPT_VIOLATION;
	return SYZOS_NESTED_EXIT_REASON_UNKNOWN;
}

// Exit codes of the #VMEXITs caused by the execution of an instruction that L1 is expected to
// emulate and skip. CR and DR accesses (0x00-0x3f) are checked separately.
// Codes 0x40-0x7f: selective CR0 write (0x65), IDTR/GDTR/LDTR/TR access (0x66-0x6d),
// RDTSC (0x6e), RDPMC (0x6f), CPUID (0x72), INVD (0x76), PAUSE (0x77), INVLPG (0x79),
// INVLPGA (0x7a), I/O (0x7b), MSR access (0x7c).
// HLT (0x78) is deliberately missing: an L2 program ends with HLT, and skipping it would make L2
// run into the memory past its code when resumed. IRET (0x74) is intercepted before it executes
// and cannot be skipped either.
#define EXIT_CODES_TO_SKIP_AMD_40 0x1ec4ffe000000000ULL
// Codes 0x80-0xbf: VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI, SKINIT, RDTSCP (0x80-0x87),
// WBINVD (0x89), MONITOR (0x8a), MWAIT (0x8b), XSETBV (0x8d), RDPRU (0x8e), INVPCID (0xa2).
#define EXIT_CODES_TO_SKIP_AMD_80 0x400006effULL

GUEST_CODE static bool amd_exit_is_skippable(uint64 code)
{
	if (code < 0x40)
		return true;
	if (code < 0x80)
		return (EXIT_CODES_TO_SKIP_AMD_40 >> (code - 0x40)) & 1;
	if (code < 0xc0)
		return (EXIT_CODES_TO_SKIP_AMD_80 >> (code - 0x80)) & 1;
	return false;
}

// After reporting an exit caused by an instruction, move the L2 RIP past it, so that resuming L2
// executes the next instruction instead of exiting for the same reason again.
GUEST_CODE static void advance_l2_rip_amd(uint64 basic_reason, uint64 cpu_id, uint64 vm_id)
{
	// Disable optimizations.
	volatile uint64 reason = basic_reason;
	if (!amd_exit_is_skippable(reason))
		return;
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint64 rip = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_GUEST_RIP);
	// With the NRIPS feature the CPU reports the address of the next instruction.
	uint64 next_rip = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_CTRL_NEXT_RIP);
	if (next_rip) {
		rip = next_rip;
	} else if ((reason == VMEXIT_INVD) || (reason == VMEXIT_CPUID) || (reason == VMEXIT_RDTSC)) {
		// Without NRIPS only skip the instructions with a fixed length.
		rip += 2;
	} else if (reason == VMEXIT_RDTSCP) {
		// We insist on a single-line compound statement for else-if.
		rip += 3;
	}
	vmcb_write64(vmcb_addr, VMCB_GUEST_RIP, rip);
}

GUEST_CODE static void amd_report_vmexit(uint64 cpu_id, uint64 vm_id, uint64 exit_reason, uint64 l2_rax)
{
	volatile uint64 basic_reason = exit_reason & 0xFFFF;

	// Handle NPT Fault (Nested UEXIT).
	if (basic_reason == VMEXIT_NPF) {
		uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
		// EXITINFO2 contains the faulting GPA.
		uint64 fault_gpa = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_EXITINFO2);
		if ((fault_gpa & ~L2_PAGE_OFFSET_MASK) == X86_SYZOS_ADDR_EXIT) {
			handle_nested_uexit(l2_rax);
			// Advance L2 RIP past the 3-byte `movq %rax, (%rdx)` in guest_uexit().
			uint64 rip = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_GUEST_RIP);
			vmcb_write64(vmcb_addr, VMCB_GUEST_RIP, rip + X86_SYZOS_UEXIT_INSN_LEN);
			return;
		}
	}

	syz_nested_exit_reason mapped_reason = map_amd_exit_reason(basic_reason);
	guest_uexit_l2(exit_reason, mapped_reason, CPU_VENDOR_AMD);
	advance_l2_rip_amd(basic_reason, cpu_id, vm_id);
}

// Called from inline asm; see the forward declaration above for why this is non-static.
__attribute__((used)) GUEST_CODE void
// NOLINTNEXTLINE(misc-definitions-in-headers)
nested_vm_exit_handler_amd(uint64 exit_reason, struct l2_guest_regs* regs)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	// Recover cpu_id from the stack.
	// Stack: [cpu_id] [vmcb_addr] [6 L1 GPRs] [exit_code] [15 L2 GPRs]
	// Index: 23       22          16..21       15          0..14
	// regs points to Index 0.
	uint64 cpu_id = *(uint64*)((char*)regs + sizeof(struct l2_guest_regs) + 8 * 8);
	uint64 vm_id = globals->active_vm_id[cpu_id];

	// Persist L2 registers.
	guest_memcpy((void*)&globals->l2_ctx[cpu_id][vm_id], regs, sizeof(struct l2_guest_regs));

	amd_report_vmexit(cpu_id, vm_id, exit_reason, regs->rax);
}

GUEST_CODE static noinline void init_vmcs_host_state(void)
{
	// Segment Selectors.
	vmwrite(VMCS_HOST_CS_SELECTOR, X86_SYZOS_SEL_CODE);
	vmwrite(VMCS_HOST_DS_SELECTOR, X86_SYZOS_SEL_DATA);
	vmwrite(VMCS_HOST_ES_SELECTOR, X86_SYZOS_SEL_DATA);
	vmwrite(VMCS_HOST_SS_SELECTOR, X86_SYZOS_SEL_DATA);
	vmwrite(VMCS_HOST_FS_SELECTOR, X86_SYZOS_SEL_DATA);
	vmwrite(VMCS_HOST_GS_SELECTOR, X86_SYZOS_SEL_DATA);
	vmwrite(VMCS_HOST_TR_SELECTOR, X86_SYZOS_SEL_TSS64);

	// Base addresses.
	vmwrite(VMCS_HOST_TR_BASE, X86_SYZOS_ADDR_VAR_TSS);
	vmwrite(VMCS_HOST_GDTR_BASE, X86_SYZOS_ADDR_GDT);
	vmwrite(VMCS_HOST_IDTR_BASE, X86_SYZOS_ADDR_VAR_IDT);
	vmwrite(VMCS_HOST_FS_BASE, rdmsr(X86_MSR_FS_BASE));
	vmwrite(VMCS_HOST_GS_BASE, rdmsr(X86_MSR_GS_BASE));

	// Exit handler in RIP.
	vmwrite(VMCS_HOST_RIP, executor_fn_guest_addr(nested_vm_exit_handler_intel_asm));

	// Control Registers.
	vmwrite(VMCS_HOST_CR0, read_cr0());
	vmwrite(VMCS_HOST_CR3, read_cr3());
	vmwrite(VMCS_HOST_CR4, read_cr4());

	// MSRs.
	vmwrite(VMCS_HOST_IA32_PAT, rdmsr(X86_MSR_IA32_CR_PAT));
	vmwrite(VMCS_HOST_IA32_EFER, rdmsr(X86_MSR_IA32_EFER));
	// The field may not exist without hardware support for loading IA32_PERF_GLOBAL_CTRL,
	// and the MSR itself may not exist without a vPMU.
	if (vmcs_field_exists(VMCS_HOST_IA32_PERF_GLOBAL_CTRL))
		vmwrite(VMCS_HOST_IA32_PERF_GLOBAL_CTRL, read_perf_global_ctrl());
	vmwrite(VMCS_HOST_IA32_SYSENTER_CS, rdmsr(X86_MSR_IA32_SYSENTER_CS));
	vmwrite(VMCS_HOST_IA32_SYSENTER_ESP, rdmsr(X86_MSR_IA32_SYSENTER_ESP));
	vmwrite(VMCS_HOST_IA32_SYSENTER_EIP, rdmsr(X86_MSR_IA32_SYSENTER_EIP));
	// Zero optional CET host-state fields so stale values do not persist across VMCS reuse.
	nested_vmwrite_zero_if_exists(VMCS_HOST_IA32_S_CET);
	nested_vmwrite_zero_if_exists(VMCS_HOST_SSP);
	nested_vmwrite_zero_if_exists(VMCS_HOST_IA32_INT_SSP_TABLE_ADDR);
}

#define COPY_VMCS_FIELD(GUEST_FIELD, HOST_FIELD) \
	vmwrite(GUEST_FIELD, vmread(HOST_FIELD))

#define SETUP_L2_SEGMENT(SEG, SELECTOR, BASE, LIMIT, AR) \
	vmwrite(VMCS_GUEST_##SEG##_SELECTOR, SELECTOR);  \
	vmwrite(VMCS_GUEST_##SEG##_BASE, BASE);          \
	vmwrite(VMCS_GUEST_##SEG##_LIMIT, LIMIT);        \
	vmwrite(VMCS_GUEST_##SEG##_ACCESS_RIGHTS, AR);

GUEST_CODE static noinline void init_vmcs_guest_state(uint64 cpu_id, uint64 vm_id)
{
	uint64 l2_code_addr = X86_SYZOS_ADDR_VM_CODE(cpu_id, vm_id);
	uint64 l2_stack_addr = X86_SYZOS_ADDR_VM_STACK(cpu_id, vm_id);
	// Segment Registers.
	SETUP_L2_SEGMENT(CS, vmread(VMCS_HOST_CS_SELECTOR), 0, 0xFFFFFFFF, VMX_AR_64BIT_CODE);
	SETUP_L2_SEGMENT(DS, vmread(VMCS_HOST_DS_SELECTOR), 0, 0xFFFFFFFF, VMX_AR_64BIT_DATA_STACK);
	SETUP_L2_SEGMENT(ES, vmread(VMCS_HOST_ES_SELECTOR), 0, 0xFFFFFFFF, VMX_AR_64BIT_DATA_STACK);
	SETUP_L2_SEGMENT(SS, vmread(VMCS_HOST_SS_SELECTOR), 0, 0xFFFFFFFF, VMX_AR_64BIT_DATA_STACK);
	SETUP_L2_SEGMENT(FS, vmread(VMCS_HOST_FS_SELECTOR), vmread(VMCS_HOST_FS_BASE), 0xFFFFFFFF, VMX_AR_64BIT_DATA_STACK);
	SETUP_L2_SEGMENT(GS, vmread(VMCS_HOST_GS_SELECTOR), vmread(VMCS_HOST_GS_BASE), 0xFFFFFFFF, VMX_AR_64BIT_DATA_STACK);

	// Task and LDT Registers.
	SETUP_L2_SEGMENT(TR, vmread(VMCS_HOST_TR_SELECTOR), vmread(VMCS_HOST_TR_BASE), 0x67, VMX_AR_TSS_BUSY);
	SETUP_L2_SEGMENT(LDTR, 0, 0, 0, VMX_AR_LDTR_UNUSABLE);

	// Control Registers & CPU State.
	vmwrite(VMCS_GUEST_CR0, vmread(VMCS_HOST_CR0));
	vmwrite(VMCS_GUEST_CR3, vmread(VMCS_HOST_CR3));
	vmwrite(VMCS_GUEST_CR4, vmread(VMCS_HOST_CR4));
	vmwrite(VMCS_GUEST_RIP, l2_code_addr);
	vmwrite(VMCS_GUEST_RSP, l2_stack_addr + KVM_PAGE_SIZE - 8);
	vmwrite(VMCS_GUEST_RFLAGS, RFLAGS_1_BIT);
	// Bit 10 of DR7 is reserved and fixed to 1.
	vmwrite(VMCS_GUEST_DR7, 0x400);

	// MSRs - Copy from host or set to default.
	COPY_VMCS_FIELD(VMCS_GUEST_IA32_EFER, VMCS_HOST_IA32_EFER);
	COPY_VMCS_FIELD(VMCS_GUEST_IA32_PAT, VMCS_HOST_IA32_PAT);
	if (vmcs_field_exists(VMCS_GUEST_IA32_PERF_GLOBAL_CTRL) &&
	    vmcs_field_exists(VMCS_HOST_IA32_PERF_GLOBAL_CTRL))
		COPY_VMCS_FIELD(VMCS_GUEST_IA32_PERF_GLOBAL_CTRL, VMCS_HOST_IA32_PERF_GLOBAL_CTRL);
	COPY_VMCS_FIELD(VMCS_GUEST_SYSENTER_CS, VMCS_HOST_IA32_SYSENTER_CS);
	COPY_VMCS_FIELD(VMCS_GUEST_SYSENTER_ESP, VMCS_HOST_IA32_SYSENTER_ESP);
	COPY_VMCS_FIELD(VMCS_GUEST_SYSENTER_EIP, VMCS_HOST_IA32_SYSENTER_EIP);
	vmwrite(VMCS_GUEST_IA32_DEBUGCTL, 0);

	// Descriptor Tables.
	vmwrite(VMCS_GUEST_GDTR_BASE, vmread(VMCS_HOST_GDTR_BASE));
	vmwrite(VMCS_GUEST_GDTR_LIMIT, 0xffff);
	vmwrite(VMCS_GUEST_IDTR_BASE, vmread(VMCS_HOST_IDTR_BASE));
	vmwrite(VMCS_GUEST_IDTR_LIMIT, 0xffff);

	// Miscellaneous Fields.
	vmwrite(VMCS_LINK_POINTER, 0xffffffffffffffff);
	// 0 = Active.
	vmwrite(VMCS_GUEST_ACTIVITY_STATE, 0);
	vmwrite(VMCS_GUEST_INTERRUPTIBILITY_INFO, 0);
	vmwrite(VMCS_GUEST_PENDING_DBG_EXCEPTIONS, 0);
	// KVM always emulates the VMX preemption timer and PML, so their fields exist
	// even if the CPU does not support them.
	vmwrite(VMCS_VMX_PREEMPTION_TIMER_VALUE, 0);
	if (vmcs_field_exists(VMCS_GUEST_INTR_STATUS))
		vmwrite(VMCS_GUEST_INTR_STATUS, 0);
	vmwrite(VMCS_GUEST_PML_INDEX, 0);
	// Zero optional CET guest-state fields so stale values do not persist across VMCS reuse.
	nested_vmwrite_zero_if_exists(VMCS_GUEST_IA32_S_CET);
	nested_vmwrite_zero_if_exists(VMCS_GUEST_SSP);
	nested_vmwrite_zero_if_exists(VMCS_GUEST_IA32_INT_SSP_TABLE_ADDR);
}

GUEST_CODE static noinline void
nested_create_vm_intel(struct api_call_1* cmd, uint64 cpu_id)
{
	uint64 vm_id = cmd->arg;
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	uint64 vmcs_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint8 error = 0; // nolint
	uint64 l2_pml4_addr = X86_SYZOS_ADDR_VM_PGTABLE(cpu_id, vm_id);
	uint64 l2_msr_bitmap = X86_SYZOS_ADDR_MSR_BITMAP(cpu_id, vm_id);
	uint64 l2_eptp_list = X86_SYZOS_ADDR_EPTP_LIST(cpu_id, vm_id);

	globals->evmcs_enabled[cpu_id][vm_id] = 0;
	nested_deactivate_evmcs_intel(cpu_id);

	*(uint32*)vmcs_addr = rdmsr(X86_MSR_IA32_VMX_BASIC);
	asm volatile("vmclear %1; setna %0"
		     : "=q"(error)
		     : "m"(vmcs_addr)
		     : "memory", "cc");
	if (error) {
		guest_uexit(0xE2BAD1);
		return;
	}
	if (!nested_vmptrld(cpu_id, vm_id))
		return;

	// Zero out critical structures.
	guest_memset((void*)l2_pml4_addr, 0, KVM_PAGE_SIZE);
	guest_memset((void*)l2_msr_bitmap, 0, KVM_PAGE_SIZE);
	guest_memset((void*)l2_eptp_list, 0, KVM_PAGE_SIZE);

	setup_l2_page_tables(CPU_VENDOR_INTEL, cpu_id, vm_id);
	init_vmcs_control_fields(cpu_id, vm_id);
	init_vmcs_host_state();
	init_vmcs_guest_state(cpu_id, vm_id);
	globals->vm_created[cpu_id][vm_id] = 1;
}

// Helper for setting up a segment in the VMCB
#define SETUP_L2_SEGMENT_SVM(VMBC_PTR, SEG_NAME, SELECTOR, BASE, LIMIT, ATTR) \
	vmcb_write16(VMBC_PTR, VMCB_GUEST_##SEG_NAME##_SEL, SELECTOR);        \
	vmcb_write16(VMBC_PTR, VMCB_GUEST_##SEG_NAME##_ATTR, ATTR);           \
	vmcb_write32(VMBC_PTR, VMCB_GUEST_##SEG_NAME##_LIM, LIMIT);           \
	vmcb_write64(VMBC_PTR, VMCB_GUEST_##SEG_NAME##_BASE, BASE);

GUEST_CODE static noinline void init_vmcb_guest_state(uint64 cpu_id, uint64 vm_id)
{
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint64 l2_code_addr = X86_SYZOS_ADDR_VM_CODE(cpu_id, vm_id);
	uint64 l2_stack_addr = X86_SYZOS_ADDR_VM_STACK(cpu_id, vm_id);
	uint64 npt_pml4_addr = X86_SYZOS_ADDR_VM_PGTABLE(cpu_id, vm_id);
	// Setup Guest Segment Registers.
	// We copy the L1 guest's segment setup, as it's a good 64-bit environment.
	SETUP_L2_SEGMENT_SVM(vmcb_addr, CS, X86_SYZOS_SEL_CODE, 0, 0xFFFFFFFF, SVM_ATTR_64BIT_CODE);
	SETUP_L2_SEGMENT_SVM(vmcb_addr, DS, X86_SYZOS_SEL_DATA, 0, 0xFFFFFFFF, SVM_ATTR_64BIT_DATA);
	SETUP_L2_SEGMENT_SVM(vmcb_addr, ES, X86_SYZOS_SEL_DATA, 0, 0xFFFFFFFF, SVM_ATTR_64BIT_DATA);
	SETUP_L2_SEGMENT_SVM(vmcb_addr, SS, X86_SYZOS_SEL_DATA, 0, 0xFFFFFFFF, SVM_ATTR_64BIT_DATA);
	SETUP_L2_SEGMENT_SVM(vmcb_addr, FS, X86_SYZOS_SEL_DATA, 0, 0xFFFFFFFF, SVM_ATTR_64BIT_DATA);
	SETUP_L2_SEGMENT_SVM(vmcb_addr, GS, X86_SYZOS_SEL_DATA, 0, 0xFFFFFFFF, SVM_ATTR_64BIT_DATA);

	// Task Register (TR). Must point to a valid, present, 64-bit TSS.
	SETUP_L2_SEGMENT_SVM(vmcb_addr, TR, X86_SYZOS_SEL_TSS64, X86_SYZOS_ADDR_VAR_TSS, 0x67, SVM_ATTR_TSS_BUSY);

	// LDT Register (LDTR) - Mark as unusable.
	// A null selector and attribute is the correct way to disable LDTR.
	SETUP_L2_SEGMENT_SVM(vmcb_addr, LDTR, 0, 0, 0, SVM_ATTR_LDTR_UNUSABLE);

	// Setup Guest Control Registers & CPU State.
	vmcb_write64(vmcb_addr, VMCB_GUEST_CR0, read_cr0() | X86_CR0_WP);
	// L2 will use L1's page tables.
	vmcb_write64(vmcb_addr, VMCB_GUEST_CR3, read_cr3());
	vmcb_write64(vmcb_addr, VMCB_GUEST_CR4, read_cr4());
	vmcb_write64(vmcb_addr, VMCB_GUEST_RIP, l2_code_addr);
	vmcb_write64(vmcb_addr, VMCB_GUEST_RSP, l2_stack_addr + KVM_PAGE_SIZE - 8);
	vmcb_write64(vmcb_addr, VMCB_GUEST_RFLAGS, RFLAGS_1_BIT);

	// Setup Guest EFER. Must have SVME, LME, and LMA for 64-bit nested.
	vmcb_write64(vmcb_addr, VMCB_GUEST_EFER, X86_EFER_LME | X86_EFER_LMA | X86_EFER_SVME);
	vmcb_write64(vmcb_addr, VMCB_RAX, 0);

	// Setup Guest Descriptor Tables.
	struct {
		uint16 limit;
		uint64 base;
	} __attribute__((packed)) gdtr, idtr;
	asm volatile("sgdt %0" : "=m"(gdtr));
	asm volatile("sidt %0" : "=m"(idtr));
	vmcb_write64(vmcb_addr, VMCB_GUEST_GDTR_BASE, gdtr.base);
	vmcb_write32(vmcb_addr, VMCB_GUEST_GDTR_LIM, gdtr.limit);
	vmcb_write64(vmcb_addr, VMCB_GUEST_IDTR_BASE, idtr.base);
	vmcb_write32(vmcb_addr, VMCB_GUEST_IDTR_LIM, idtr.limit);

	// Setup VMCB Control Fields.
	vmcb_write32(vmcb_addr, VMCB_CTRL_INTERCEPT_VEC3, VMCB_CTRL_INTERCEPT_VEC3_ALL);
	vmcb_write32(vmcb_addr, VMCB_CTRL_INTERCEPT_VEC4, VMCB_CTRL_INTERCEPT_VEC4_ALL);

	// Enable Nested Paging (NPT):
	// Write '1' to the NPT Enable field (0x090).
	vmcb_write64(vmcb_addr, VMCB_CTRL_NP_ENABLE, (1 << VMCB_CTRL_NPT_ENABLE_BIT));

	// Write the NPT root address to N_CR3 (VMCB_CTRL_N_CR3).
	// Unlike Intel's EPTP, AMD's N_CR3 field is *only* the
	// 4K-aligned physical address of the PML4 table.
	// It does not contain any control bits.
	uint64 npt_pointer = (npt_pml4_addr & ~L2_PAGE_OFFSET_MASK);
	vmcb_write64(vmcb_addr, VMCB_CTRL_N_CR3, npt_pointer);

	// Set Guest ASID.
	vmcb_write32(vmcb_addr, VMCB_CTRL_ASID, 1);
}

GUEST_CODE static noinline void
nested_create_vm_amd(struct api_call_1* cmd, uint64 cpu_id)
{
	uint64 vm_id = cmd->arg;
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint64 l2_pml4_addr = X86_SYZOS_ADDR_VM_PGTABLE(cpu_id, vm_id);
	uint64 l2_msr_bitmap = X86_SYZOS_ADDR_MSR_BITMAP(cpu_id, vm_id);

	guest_memset((void*)vmcb_addr, 0, KVM_PAGE_SIZE);
	guest_memset((void*)X86_SYZOS_ADDR_VM_ARCH_SPECIFIC(cpu_id), 0, KVM_PAGE_SIZE);
	guest_memset((void*)l2_pml4_addr, 0, KVM_PAGE_SIZE);
	guest_memset((void*)l2_msr_bitmap, 0, KVM_PAGE_SIZE);

	// Setup NPT (Nested Page Tables)
	setup_l2_page_tables(CPU_VENDOR_AMD, cpu_id, vm_id);

	// Initialize VMCB Control and Guest State
	init_vmcb_guest_state(cpu_id, vm_id);
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	globals->vm_created[cpu_id][vm_id] = 1;
	globals->npt32_valid[cpu_id] = 0;
}

GUEST_CODE static noinline void
guest_handle_nested_create_vm(struct api_call_1* cmd, uint64 cpu_id)
{
	if (!nested_vm_id_valid(cmd->arg))
		return;
	if (get_cpu_vendor() == CPU_VENDOR_INTEL) {
		nested_create_vm_intel(cmd, cpu_id);
	} else {
		nested_create_vm_amd(cmd, cpu_id);
	}
}

GUEST_CODE static uint64 l2_gpa_to_pa(uint64 cpu_id, uint64 vm_id, uint64 gpa)
{
	cpu_vendor_id vendor = get_cpu_vendor();
	uint64 pml4_addr = X86_SYZOS_ADDR_VM_PGTABLE(cpu_id, vm_id);
	volatile uint64* pml4 = (volatile uint64*)pml4_addr;
	uint64 pml4e = pml4[(gpa >> 39) & L2_PT_INDEX_MASK];
	if (!l2_entry_present(pml4e, vendor))
		return 0;

	volatile uint64* pdpt = (volatile uint64*)(pml4e & L2_PA_MASK);
	uint64 pdpte = pdpt[(gpa >> 30) & L2_PT_INDEX_MASK];
	if (!l2_entry_present(pdpte, vendor))
		return 0;
	if (pdpte & X86_PDE64_PS)
		return (pdpte & L2_1G_PA_MASK) + (gpa & L2_1G_OFFSET_MASK);

	volatile uint64* pd = (volatile uint64*)(pdpte & L2_PA_MASK);
	uint64 pde = pd[(gpa >> 21) & L2_PT_INDEX_MASK];
	if (!l2_entry_present(pde, vendor))
		return 0;
	if (pde & X86_PDE64_PS)
		return (pde & L2_2M_PA_MASK) + (gpa & (SZ_2M - 1));

	volatile uint64* pt = (volatile uint64*)(pde & L2_PA_MASK);
	uint64 pte = pt[(gpa >> 12) & L2_PT_INDEX_MASK];
	if (!l2_entry_present(pte, vendor))
		return 0;

	return (pte & L2_PA_MASK) + (gpa & L2_PAGE_OFFSET_MASK);
}

// Configure an L2 VM's initial RIP and RSP before VMLAUNCH/VMRUN.
GUEST_CODE static noinline void
nested_set_guest_entry(cpu_vendor_id vendor, uint64 cpu_id, uint64 vm_id, uint64 entry_rip)
{
	if (vendor == CPU_VENDOR_INTEL) {
		if (!nested_select_vm_intel(cpu_id, vm_id))
			return;
		nested_vmwrite(cpu_id, vm_id, VMCS_GUEST_RIP, entry_rip);
		nested_vmwrite(cpu_id, vm_id, VMCS_GUEST_RSP, X86_SYZOS_L2_GUEST_STACK_TOP);
	} else {
		uint64 vmcb = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
		vmcb_write64(vmcb, VMCB_GUEST_RIP, entry_rip);
		vmcb_write64(vmcb, VMCB_GUEST_RSP, X86_SYZOS_L2_GUEST_STACK_TOP);
	}
}

GUEST_CODE static noinline void
guest_handle_nested_load_code(struct api_call_nested_load_code* cmd, uint64 cpu_id)
{
	uint64 vm_id = cmd->vm_id;
	if (!nested_vm_id_valid(vm_id))
		return;
	// The L2 code is mapped at the user code page of this vCPU, see setup_l2_page_tables().
	uint64 l2_code_gpa = X86_SYZOS_ADDR_USER_CODE + cpu_id * KVM_PAGE_SIZE;
	// Backing address in L1 for the L2 User Code.
	uint64 l2_code_backing = l2_gpa_to_pa(cpu_id, vm_id, l2_code_gpa);
	if (!l2_code_backing) {
		guest_uexit(0xE2BAD4);
		return;
	}

	// Code size = command size - header size - vm_id size.
	uint64 l2_code_size = cmd->header.size - sizeof(struct api_call_header) - sizeof(uint64);
	if (l2_code_size > KVM_PAGE_SIZE)
		l2_code_size = KVM_PAGE_SIZE;
	guest_memcpy((void*)l2_code_backing, (void*)cmd->insns,
		     l2_code_size);

	nested_set_guest_entry(get_cpu_vendor(), cpu_id, vm_id, l2_code_gpa);
}

GUEST_CODE static noinline void
guest_handle_nested_load_syzos(struct api_call_nested_load_syzos* cmd, uint64 cpu_id)
{
	uint64 vm_id = cmd->vm_id;
	if (!nested_vm_id_valid(vm_id))
		return;
	uint64 prog_size = cmd->header.size - __builtin_offsetof(struct api_call_nested_load_syzos, program);
	uint64 l2_code_backing = X86_SYZOS_ADDR_VM_CODE(cpu_id, vm_id);
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;

	if (prog_size > KVM_PAGE_SIZE)
		prog_size = KVM_PAGE_SIZE;

	// Copy Payload to Code buffer.
	guest_memcpy((void*)l2_code_backing, (void*)cmd->program, prog_size);

	// Populate Globals.
	uint64 globals_pa = l2_gpa_to_pa(cpu_id, vm_id, X86_SYZOS_ADDR_GLOBALS);
	if (!globals_pa) {
		guest_uexit(0xE2BAD3);
		return;
	}
	volatile struct syzos_globals* l2_globals = (volatile struct syzos_globals*)globals_pa;
	// L2 SYZOS runs guest_main(cpu_id), i.e. with the vCPU index of L1: this is the only user
	// code page of L2 that is backed by the VM's code buffer, and the per-vCPU memory regions
	// it may touch are those of this L1 vCPU. Note that l2_ctx[] is indexed by the L1 vCPU, so
	// only the entry of this vCPU belongs to the VM.
	cpu_vendor_id vendor = get_cpu_vendor();
	l2_globals->text_sizes[cpu_id] = prog_size;
	// Pass the cached CPU vendor so L2 SYZOS handlers do not trigger CPUID VM exits.
	l2_globals->vendor = vendor;
	globals->l2_ctx[cpu_id][vm_id].rdi = cpu_id;
	globals->l2_ctx[cpu_id][vm_id].rax = 0; // Default RAX
	// Note: RSP and RIP are set in the VMCB/VMCS, but they could also be in l2_ctx
	// since the shims load them if we wanted. But currently they are in VMCB/VMCS.

	// Set RIP to guest_main.
	nested_set_guest_entry(vendor, cpu_id, vm_id, executor_fn_guest_addr(guest_main));
}

GUEST_CODE static noinline void
guest_handle_nested_vmentry_intel(uint64 vm_id, uint64 cpu_id, bool is_launch)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	struct l2_guest_regs* l2_regs = (struct l2_guest_regs*)&globals->l2_ctx[cpu_id][vm_id];
	uint64 vmx_error_code = 0;
	// 0 = success, 1 = VMfailValid (ZF=1), 2 = VMfailInvalid (CF=1).
	uint64 fail_flag = 0;
	if (!nested_select_vm_intel(cpu_id, vm_id))
		return;

	volatile struct hv_enlightened_vmcs* evmcs = NULL;
	if (globals->evmcs_enabled[cpu_id][vm_id])
		evmcs = (volatile struct hv_enlightened_vmcs*)X86_SYZOS_ADDR_EVMCS(cpu_id, vm_id);

	// Mark the VM as active on this CPU.
	globals->active_vm_id[cpu_id] = vm_id;

	asm volatile(R"(
		// 1. Red Zone protection.
		sub $128, %%rsp

		// 2. Save L1 RFLAGS (Intel VM-Exit clears RFLAGS to 0x2, disabling IF).
		pushfq

		// 3. Stack Passthrough for Exit Handler.
		push %[cpu_id]
		push %[launch]

		// 4. Save L1 callee-saved registers.
		push %%rbx
		push %%rbp
		push %%r12
		push %%r13
		push %%r14
		push %%r15

		// 4. Update VMCS_HOST_RSP or evmcs->host_rsp with the current stack pointer.
		// Only mark HOST_POINTER dirty in eVMCS if host_rsp actually changed.
		test %[evmcs], %[evmcs]
		jz 4f
		cmp %%rsp, %c[host_rsp_off](%[evmcs])
		je 5f
		mov %%rsp, %c[host_rsp_off](%[evmcs])
		andl $%c[dirty_host_pointer], %c[clean_fields_off](%[evmcs])
		jmp 5f
	4:
		mov %[host_rsp_field], %%r10
		mov %%rsp, %%r11
		vmwrite %%r11, %%r10
	5:

		// 5. Load L2 GPRs from storage.
		// We use RAX as a temporary base pointer.
		mov %[l2_regs], %%rax
		mov 8(%%rax), %%rbx
		mov 16(%%rax), %%rcx
		mov 24(%%rax), %%rdx
		mov 32(%%rax), %%rsi
		mov 40(%%rax), %%rdi
		mov 48(%%rax), %%rbp
		mov 56(%%rax), %%r8
		mov 64(%%rax), %%r9
		mov 72(%%rax), %%r10
		mov 80(%%rax), %%r11
		mov 88(%%rax), %%r12
		mov 96(%%rax), %%r13
		mov 104(%%rax), %%r14
		mov 112(%%rax), %%r15
		// Finally, load RAX (L2 RAX).
		mov 0(%%rax), %%rax

		// 6. Execute Launch or Resume.
		// Check the launch flag on the stack.
		// Stack offset for 'launch': [r15][r14][r13][r12][rbp][rbx] = 6*8 = 48 bytes.
		cmpq $0, 48(%%rsp)
		je 1f
		vmlaunch
		jmp 2f

	1:	vmresume

	2:	// 7. Failure path: preserve CF before stack cleanup clobbers flags.
		mov $2, %[ret]
		jc 6f
		mov $1, %[ret]
	6:
		// Restore L1 registers to return to C.
		pop %%r15
		pop %%r14
		pop %%r13
		pop %%r12
		pop %%rbp
		pop %%rbx
		// pop launch and cpu_id
		add $16, %%rsp
		// restore L1 RFLAGS and Red Zone without clobbering flags.
		popfq
		lea 128(%%rsp), %%rsp
		jmp 3f

		// 8. Success path (L2 Exit).
		.globl after_vmentry_label
	after_vmentry_label:
		xor %[ret], %[ret]

	3:	// Final return to C.
	)"
		     : [ret] "=&a"(fail_flag)
		     : [launch] "r"((uint64)is_launch),
		       [host_rsp_field] "i"(VMCS_HOST_RSP),
		       [cpu_id] "r"(cpu_id),
		       [l2_regs] "r"(l2_regs),
		       [evmcs] "r"(evmcs),
		       [host_rsp_off] "i"(__builtin_offsetof(struct hv_enlightened_vmcs, host_rsp)),
		       [clean_fields_off] "i"(__builtin_offsetof(struct hv_enlightened_vmcs, hv_clean_fields)),
		       [dirty_host_pointer] "i"((int)~HV_VMX_ENLIGHTENED_CLEAN_FIELD_HOST_POINTER)
		     : "cc", "memory", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11");

	if (fail_flag) {
		// Only VMfailValid (fail_flag == 1, ZF=1) stores an instruction error field.
		if (fail_flag == 1)
			vmx_error_code = nested_vmread(cpu_id, vm_id, VMCS_VM_INSTRUCTION_ERROR);
		guest_uexit(0xE2E10000 | (uint32)vmx_error_code);
		return;
	}
}

GUEST_CODE static noinline void
guest_run_amd_vm(uint64 cpu_id, uint64 vm_id)
{
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	globals->active_vm_id[cpu_id] = vm_id;
	struct l2_guest_regs* l2_regs = (struct l2_guest_regs*)&globals->l2_ctx[cpu_id][vm_id];

	// Note: unlike VMLAUNCH/VMRESUME, VMRUN does not report failures in RFLAGS. If the VMCB is
	// invalid, VMRUN exits with VMEXIT_INVALID, which is handled by nested_vm_exit_handler_amd().
	asm volatile(R"(
		// 1. Red Zone protection.
		sub $128, %%rsp

		// 2. Stack Passthrough for Exit Handler.
		push %[cpu_id]
		// Save VMCB address for later use after VMEXIT.
		push %[vmcb_addr]

		// 3. Save L1 callee-saved registers.
		push %%rbx
		push %%rbp
		push %%r12
		push %%r13
		push %%r14
		push %%r15

		// 4. Load L2 GPRs from storage.
		mov %[l2_regs], %%rax
		// Sync RAX to VMCB (guest RAX). Use rdx (clobbered) and 48(rsp) (pushed vmcb_addr)
		// because the compiler may allocate %[vmcb_addr] or %[l2_regs] in rbx.
		mov 0(%%rax), %%rdx
		mov 48(%%rsp), %%rcx
		mov %%rdx, %c[vmcb_rax_off](%%rcx)

		mov 8(%%rax), %%rbx
		mov 16(%%rax), %%rcx
		mov 24(%%rax), %%rdx
		mov 32(%%rax), %%rsi
		mov 40(%%rax), %%rdi
		mov 48(%%rax), %%rbp
		mov 56(%%rax), %%r8
		mov 64(%%rax), %%r9
		mov 72(%%rax), %%r10
		mov 80(%%rax), %%r11
		mov 88(%%rax), %%r12
		mov 96(%%rax), %%r13
		mov 104(%%rax), %%r14
		mov 112(%%rax), %%r15

		// 4.5 Note: Host State (RSP and RIP) is saved automatically by VMRUN
		// to the HSAVE area pointed to by VM_HSAVE_PA.
		// There is no need to manually write it to the VMCB.

		// 5. Execute VMRUN.
		clgi
		// VMCB address MUST be in RAX.
		// It was pushed at Index 6: 6 * 8 = 48.
		mov 48(%%rsp), %%rax
		vmrun
	1:	// Host resumes here.
		// Restore RAX as VMRUN clobbers it.
		mov 48(%%rsp), %%rax

		// 6. Save L2's GPRs.
		// exit_code (it will be at Index 15)
		pushq %c[vmcb_exit_code_off](%%rax)

		// Save L2 GPRs (Index 14 down to 1).
		push %%r15
		push %%r14
		push %%r13
		push %%r12
		push %%r11
		push %%r10
		push %%r9
		push %%r8
		push %%rbp
		push %%rdi
		push %%rsi
		push %%rdx
		push %%rcx
		push %%rbx

		// Save L2 RAX from VMCB (Index 0). VMRUN does not save the guest RAX in a register, it
		// is only stored in the VMCB. RAX still holds vmcb_addr loaded after VMRUN.
		pushq %c[vmcb_rax_off](%%rax)

		// 7. Call the C handler.
		// arg1 (RDI) = exit reason (at Index 15: 15 * 8 = 120 bytes)
		mov 120(%%rsp), %%rdi
		// arg2 (RSI) = pointer to the saved registers
		mov %%rsp, %%rsi
		// Align RSP to 16 bytes for the C call, since RSP depends on the
		// compiler's stack frame around this inline asm.
		mov %%rsp, %%rbp
		andq $-16, %%rsp
		call nested_vm_exit_handler_amd
		mov %%rbp, %%rsp

		// 8. Restore L1 state.
		// Discard L2 GPRs (15 regs) + exit_code = 16 regs in total.
		add $128, %%rsp

		// Restore L1 callee-saved registers.
		pop %%r15
		pop %%r14
		pop %%r13
		pop %%r12
		pop %%rbp
		pop %%rbx

		// 9. Discard vmcb_addr and cpu_id.
		add $16, %%rsp

		// 10. Restore Red Zone.
		add $128, %%rsp

		stgi
		after_vmentry_label_amd:
	)"
		     :
		     : [cpu_id] "r"(cpu_id), [vmcb_addr] "r"(vmcb_addr), [l2_regs] "r"(l2_regs),
		       [vmcb_rax_off] "i"(VMCB_RAX), [vmcb_exit_code_off] "i"(VMCB_EXIT_CODE)
		     : "cc", "memory", "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11");
}

GUEST_CODE static noinline void
guest_handle_nested_vmentry(struct api_call_1* cmd, uint64 cpu_id, bool is_launch)
{
	uint64 vm_id = cmd->arg;
	if (!nested_vm_id_valid(vm_id))
		return;
	if (get_cpu_vendor() == CPU_VENDOR_INTEL) {
		guest_handle_nested_vmentry_intel(vm_id, cpu_id, is_launch);
	} else {
		guest_run_amd_vm(cpu_id, vm_id);
	}
}

// Enable VMCS shadowing if advertised in IA32_VMX_PROCBASED_CTLS2 (KVM always exposes it to
// L1 and emulates shadow VMCS when hardware lacks it).
GUEST_CODE static noinline void enable_shadow_vmcs(uint64 cpu_id, uint64 vm_id)
{
	if ((rdmsr(X86_MSR_IA32_VMX_PROCBASED_CTLS2) >> 32) & SECONDARY_EXEC_SHADOW_VMCS)
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_SECONDARY_VM_EXEC_CONTROL, SECONDARY_EXEC_SHADOW_VMCS);
}

// Point VMCS_EPTP_LIST_ADDRESS at addr and enable VMFUNC[EPTP_SWITCHING] if supported by the CPU.
GUEST_CODE static noinline void enable_eptp_switching(uint64 cpu_id, uint64 vm_id, uint64 addr)
{
	if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_EPTP_LIST_ADDRESS, addr) &&
	    nested_vmcs_field_exists(cpu_id, vm_id, VMCS_VM_FUNCTION_CONTROL)) {
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_SECONDARY_VM_EXEC_CONTROL, SECONDARY_EXEC_ENABLE_VMFUNC);
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_VM_FUNCTION_CONTROL, VMX_VMFUNC_EPTP_SWITCHING);
	}
}

// Install and zero a default SYZOS backing page for an optional VMCS pointer
// field when the field exists and is currently zero. Returns the active GPA
// (existing non-zero value or default_gpa), or 0 if the field does not exist.
GUEST_CODE static noinline uint64 nested_init_vmcs_ptr_if_zero(uint64 cpu_id, uint64 vm_id,
							       uint64 field, uint64 default_gpa,
							       int zero_size)
{
	if (!nested_vmcs_field_exists(cpu_id, vm_id, field))
		return 0;
	uint64 addr = nested_vmread(cpu_id, vm_id, field);
	if (addr == 0) {
		guest_memset((void*)default_gpa, 0, zero_size);
		nested_vmwrite(cpu_id, vm_id, field, default_gpa);
		addr = default_gpa;
	}
	return addr;
}

// Enable the VMCS control bits required for nested APICv / posted interrupts,
// masked against the CPU's allowed-1 VMX capability MSRs, and install a zeroed
// default virtual-APIC page when none is set. Returns secondary procbased allowed-1.
GUEST_CODE static noinline uint32 nested_enable_apicv_pi_controls_intel(uint64 cpu_id, uint64 vm_id)
{
	uint32 pin_allowed = (uint32)(rdmsr(X86_MSR_IA32_VMX_TRUE_PINBASED_CTLS) >> 32);
	uint32 proc_allowed = (uint32)(rdmsr(X86_MSR_IA32_VMX_TRUE_PROCBASED_CTLS) >> 32);
	uint32 proc2_allowed = (uint32)(rdmsr(X86_MSR_IA32_VMX_PROCBASED_CTLS2) >> 32);
	uint32 exit_allowed = (uint32)(rdmsr(X86_MSR_IA32_VMX_TRUE_EXIT_CTLS) >> 32);

	nested_init_vmcs_ptr_if_zero(cpu_id, vm_id, VMCS_VIRTUAL_APIC_PAGE_ADDR,
				     X86_SYZOS_ADDR_VAPIC(cpu_id, vm_id), KVM_PAGE_SIZE);
	if (proc_allowed & CPU_BASED_TPR_SHADOW)
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_CPU_BASED_VM_EXEC_CONTROL, CPU_BASED_TPR_SHADOW);
	uint32 pin_bits = (PIN_BASED_POSTED_INTR | PIN_BASED_EXT_INTR_MASK) & pin_allowed;
	if (pin_bits)
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_PIN_BASED_VM_EXEC_CONTROL, pin_bits);
	if (proc2_allowed & SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY)
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_SECONDARY_VM_EXEC_CONTROL,
				     SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY);
	if (exit_allowed & VM_EXIT_ACK_INTR_ON_EXIT)
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_VM_EXIT_CONTROLS, VM_EXIT_ACK_INTR_ON_EXIT);
	return proc2_allowed;
}

GUEST_CODE static noinline void
nested_set_state_pages_intel(uint64 cpu_id, uint64 vm_id, uint64 page_type, uint64 addr)
{
	if (!nested_select_vm_intel(cpu_id, vm_id))
		return;

	// Prevent the compiler from generating a switch table.
	volatile uint64 type = page_type;
	if (type == NESTED_PAGE_APIC_ACCESS) {
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_APIC_ACCESS_ADDR, addr))
			nested_vmcs_set_bits(cpu_id, vm_id, VMCS_SECONDARY_VM_EXEC_CONTROL, SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES);
	} else if (type == NESTED_PAGE_VAPIC) {
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_VIRTUAL_APIC_PAGE_ADDR, addr))
			nested_vmcs_set_bits(cpu_id, vm_id, VMCS_CPU_BASED_VM_EXEC_CONTROL, CPU_BASED_TPR_SHADOW);
	} else if (type == NESTED_PAGE_MSRPM) {
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_MSR_BITMAP, addr))
			nested_vmcs_set_bits(cpu_id, vm_id, VMCS_CPU_BASED_VM_EXEC_CONTROL, CPU_BASED_USE_MSR_BITMAPS);
	} else if (type == NESTED_PAGE_IOPM) {
		// I/O bitmap B (ports 0x8000-0xffff) is placed right after bitmap A.
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_IO_BITMAP_A, addr) &&
		    nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_IO_BITMAP_B, addr + KVM_PAGE_SIZE))
			nested_vmcs_set_bits(cpu_id, vm_id, VMCS_CPU_BASED_VM_EXEC_CONTROL, CPU_BASED_USE_IO_BITMAPS);
	} else if (type == NESTED_PAGE_POSTED_INTR) {
		// Posted-interrupt processing requires virtual-interrupt delivery (which
		// requires the TPR shadow and a valid virtual-APIC page), external-interrupt
		// exiting, acknowledging interrupts on exit, and a deliverable notification vector.
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_POSTED_INTR_DESC_ADDR, addr)) {
			if (nested_vmcs_field_exists(cpu_id, vm_id, VMCS_POSTED_INTR_NV) &&
			    nested_vmread(cpu_id, vm_id, VMCS_POSTED_INTR_NV) == 0)
				nested_vmwrite(cpu_id, vm_id, VMCS_POSTED_INTR_NV, X86_SYZOS_POSTED_INTR_NV);
			nested_enable_apicv_pi_controls_intel(cpu_id, vm_id);
		}
	} else if (type == NESTED_PAGE_PML) {
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_PML_ADDRESS, addr))
			nested_vmcs_set_bits(cpu_id, vm_id, VMCS_SECONDARY_VM_EXEC_CONTROL, SECONDARY_EXEC_PAGE_MOD_LOGGING);
	} else if (type == NESTED_PAGE_EPTP_LIST) {
		// EPTP switching requires VMFUNC in secondary controls and bit 0 in
		// VM_FUNCTION_CONTROL. Skip on CPUs that do not expose VMFUNC.
		enable_eptp_switching(cpu_id, vm_id, addr);
	} else if (type == NESTED_PAGE_VMREAD_BITMAP) {
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_VMREAD_BITMAP, addr))
			enable_shadow_vmcs(cpu_id, vm_id);
	} else if (type == NESTED_PAGE_VMWRITE_BITMAP) {
		if (nested_vmwrite_if_exists(cpu_id, vm_id, VMCS_VMWRITE_BITMAP, addr))
			enable_shadow_vmcs(cpu_id, vm_id);
	} else if (type == NESTED_PAGE_SHADOW_VMCS) {
		if (nested_vmcs_field_exists(cpu_id, vm_id, VMCS_VMREAD_BITMAP) &&
		    nested_vmcs_field_exists(cpu_id, vm_id, VMCS_VMWRITE_BITMAP)) {
			nested_vmwrite(cpu_id, vm_id, VMCS_LINK_POINTER, addr);
			enable_shadow_vmcs(cpu_id, vm_id);
		}
	}
}

GUEST_CODE static noinline void
nested_set_state_pages_amd(uint64 cpu_id, uint64 vm_id, uint64 page_type, uint64 addr)
{
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);

	// Only the MSR and I/O permission maps exist on AMD, other page types are ignored.
	// Prevent the compiler from generating a switch table.
	volatile uint64 type = page_type;
	if (type == NESTED_PAGE_MSRPM) {
		vmcb_write64(vmcb_addr, VMCB_CTRL_MSRPM_BASE_PA, addr);
		vmcb_update_bits32(vmcb_addr, VMCB_CTRL_INTERCEPT_VEC3, VMCB_INTERCEPT_MSR_PROT, 0);
	} else if (type == NESTED_PAGE_IOPM) {
		vmcb_write64(vmcb_addr, VMCB_CTRL_IOPM_BASE_PA, addr);
		vmcb_update_bits32(vmcb_addr, VMCB_CTRL_INTERCEPT_VEC3, VMCB_INTERCEPT_IOIO_PROT, 0);
	}
}

GUEST_CODE static noinline void
guest_handle_nested_set_state_pages(struct api_call_3* cmd, uint64 cpu_id)
{
	uint64 vm_id = cmd->args[0];
	uint64 page_type = cmd->args[1];
	uint64 addr = cmd->args[2];

	if (!nested_vm_id_valid(vm_id))
		return;
	if (get_cpu_vendor() == CPU_VENDOR_INTEL) {
		nested_set_state_pages_intel(cpu_id, vm_id, page_type, addr);
	} else {
		nested_set_state_pages_amd(cpu_id, vm_id, page_type, addr);
	}
}

GUEST_CODE static noinline void
guest_handle_nested_map_pages(struct api_call_5* cmd, uint64 cpu_id)
{
	uint64 vm_id = cmd->args[0];
	uint64 l2_gpa = cmd->args[1];
	uint64 backing_gpa = cmd->args[2];
	uint64 size = cmd->args[3];
	uint64 flags = cmd->args[4];

	if (!nested_vm_id_valid(vm_id))
		return;

	bool is_huge = (flags & X86_PDE64_PS) != 0;
	uint64 page_size = is_huge ? SZ_2M : KVM_PAGE_SIZE;
	uint64 page_mask = page_size - 1;
	if ((l2_gpa & page_mask) || (backing_gpa & page_mask) ||
	    size == 0 || (size & page_mask))
		return;
	if (size > ~0ULL - l2_gpa || size > ~0ULL - backing_gpa)
		return;

	// Keep L1/L2 private structures below X86_SYZOS_ADDR_UNUSED and IOAPIC above protected.
	uint64 l2_end = l2_gpa + size;
	if (l2_gpa < X86_SYZOS_ADDR_UNUSED || l2_end > X86_SYZOS_ADDR_IOAPIC)
		return;

	uint64 backing_end = backing_gpa + size;
	if (backing_gpa < X86_SYZOS_ADDR_UNUSED)
		return;

	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	unused_lock_acquire(globals);
	uint64 total = get_unused_total_size(globals);
	bool ok = total >= page_size && total <= ~0ULL - X86_SYZOS_ADDR_UNUSED &&
		  backing_end <= X86_SYZOS_ADDR_UNUSED + total &&
		  globals->alloc_offset <= total &&
		  backing_end <= X86_SYZOS_ADDR_UNUSED + (total - globals->alloc_offset);
	if (ok && globals->reserved_unused_end < backing_end)
		globals->reserved_unused_end = backing_end;
	unused_lock_release(globals);
	if (!ok)
		return;

	cpu_vendor_id vendor = get_cpu_vendor();
	uint64 entry_flags = 0;
	if (vendor == CPU_VENDOR_INTEL)
		entry_flags = flags & EPT_ENTRY_FLAGS_MASK;
	else
		entry_flags = flags & NPT_ENTRY_FLAGS_MASK;

	for (uint64 off = 0; off < size; off += page_size) {
		if (is_huge)
			l2_map_huge_page(vendor, cpu_id, vm_id, l2_gpa + off, backing_gpa + off, entry_flags);
		else
			l2_map_page(vendor, cpu_id, vm_id, l2_gpa + off, backing_gpa + off, entry_flags, true);
	}
}

GUEST_CODE static noinline void
guest_handle_nested_intel_vmwrite_mask(struct api_call_5* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 vm_id = cmd->args[0];
	if (!nested_vm_id_valid(vm_id) || !nested_select_vm_intel(cpu_id, vm_id))
		return;
	uint64 field = cmd->args[1];
	uint64 set_mask = cmd->args[2];
	uint64 unset_mask = cmd->args[3];
	uint64 flip_mask = cmd->args[4];

	// The field is chosen by the fuzzer: it may not exist on this CPU, or be read-only.
	// This is not an error in SYZOS, so do not report it as UEXIT_ASSERT.
	if (!nested_vmcs_field_exists(cpu_id, vm_id, field))
		return;
	uint64 current_value = nested_vmread(cpu_id, vm_id, field);
	uint64 new_value = guest_apply_mask(current_value, set_mask, unset_mask, flip_mask);
	(void)nested_vmwrite_noassert(cpu_id, vm_id, field, new_value);
}

// VMX MSR load/store lists, see Intel SDM vol. 3C, "VM-Entry Controls for MSRs"
// and "VM-Exit Controls for MSRs".
typedef enum {
	NESTED_MSR_LIST_ENTRY_LOAD = 0, // MSRs loaded into L2 on VM entry.
	NESTED_MSR_LIST_EXIT_LOAD = 1, // MSRs loaded into L1 on VM exit.
	NESTED_MSR_LIST_EXIT_STORE = 2, // L2 MSRs stored on VM exit.
} nested_msr_list_type;

struct vmx_msr_entry {
	uint32 index;
	uint32 reserved;
	uint64 value;
};

// Append an entry to one of the VMX MSR lists of an L2 VM and point the VMCS at
// the list. The number of entries is kept in the VMCS count field itself, so
// the lists persist across VM entries and can be corrupted with
// nested_intel_vmwrite_mask. Bits 63:32 of msr end up in the reserved field,
// which must be zero for a valid entry.
GUEST_CODE static noinline void
guest_handle_nested_intel_msr_list_add(struct api_call_4* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 vm_id = cmd->args[0];
	uint64 msr = cmd->args[2];
	uint64 value = cmd->args[3];
	if (!nested_vm_id_valid(vm_id))
		return;

	uint64 offset = 0, addr_field = 0, count_field = 0;
	// Prevent the compiler from generating a switch table.
	volatile uint64 type = cmd->args[1];
	if (type == NESTED_MSR_LIST_ENTRY_LOAD) {
		offset = X86_SYZOS_MSR_LIST_OFFSET_ENTRY_LOAD;
		addr_field = VMCS_VM_ENTRY_MSR_LOAD_ADDR;
		count_field = VMCS_VM_ENTRY_MSR_LOAD_COUNT;
	} else if (type == NESTED_MSR_LIST_EXIT_LOAD) {
		offset = X86_SYZOS_MSR_LIST_OFFSET_EXIT_LOAD;
		addr_field = VMCS_VM_EXIT_MSR_LOAD_ADDR;
		count_field = VMCS_VM_EXIT_MSR_LOAD_COUNT;
	} else if (type == NESTED_MSR_LIST_EXIT_STORE) {
		offset = X86_SYZOS_MSR_LIST_OFFSET_EXIT_STORE;
		addr_field = VMCS_VM_EXIT_MSR_STORE_ADDR;
		count_field = VMCS_VM_EXIT_MSR_STORE_COUNT;
	} else {
		return;
	}

	if (!nested_select_vm_intel(cpu_id, vm_id))
		return;
	uint64 count = nested_vmread(cpu_id, vm_id, count_field);
	if (count >= X86_SYZOS_MSR_LIST_MAX_ENTRIES)
		return;
	uint64 list_addr = X86_SYZOS_ADDR_MSR_LISTS(cpu_id, vm_id) + offset;
	volatile struct vmx_msr_entry* entry = (volatile struct vmx_msr_entry*)list_addr + count;
	entry->index = (uint32)msr;
	entry->reserved = (uint32)(msr >> 32);
	entry->value = value;
	nested_vmwrite(cpu_id, vm_id, addr_field, list_addr);
	nested_vmwrite(cpu_id, vm_id, count_field, count + 1);
}

// The 128-bit descriptor of INVEPT (EPTP, reserved) and INVVPID (VPID, linear address).
struct vmx_invalidate_desc {
	uint64 arg;
	uint64 addr;
};

// Execute INVEPT in L1, see Intel SDM vol. 3C, "INVEPT - Invalidate Translations Derived from EPT".
// L0 handles it by dropping the shadow EPT roots that match the EPTP. The type and the EPTP are
// chosen by the fuzzer, so the instruction is allowed to fail.
GUEST_CODE static noinline void
guest_handle_nested_intel_invept(struct api_call_2* cmd)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 type = cmd->args[0];
	volatile struct vmx_invalidate_desc desc = {.arg = cmd->args[1], .addr = 0};
	asm volatile("invept %0, %1" ::"m"(desc), "r"(type) : "cc", "memory");
}

// Execute INVVPID in L1, see Intel SDM vol. 3C, "INVVPID - Invalidate Translations Based on VPID".
// The type, the VPID and the address are chosen by the fuzzer, so the instruction is allowed to
// fail.
GUEST_CODE static noinline void
guest_handle_nested_intel_invvpid(struct api_call_3* cmd)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 type = cmd->args[0];
	volatile struct vmx_invalidate_desc desc = {.arg = cmd->args[1], .addr = cmd->args[2]};
	asm volatile("invvpid %0, %1" ::"m"(desc), "r"(type) : "cc", "memory");
}

// Populate an entry of an L2 VM's VMFUNC EPTP list, point VMCS_EPTP_LIST_ADDRESS at the list,
// and enable VMFUNC[EPTP_SWITCHING] if supported by the CPU.
GUEST_CODE static noinline void
guest_handle_nested_intel_eptp_list_set(struct api_call_3* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 vm_id = cmd->args[0];
	uint64 index = cmd->args[1];
	uint64 eptp = cmd->args[2];
	if (!nested_vm_id_valid(vm_id) || index >= VMX_VMFUNC_EPTP_ENTRIES ||
	    !nested_select_vm_intel(cpu_id, vm_id))
		return;

	uint64 list_addr = X86_SYZOS_ADDR_EPTP_LIST(cpu_id, vm_id);
	((volatile uint64*)list_addr)[index] = eptp;
	enable_eptp_switching(cpu_id, vm_id, list_addr);
}

// Execute VMFUNC in L1 or L2, see Intel SDM vol. 3C, "VMFUNC - Invoke VM Function".
// Leaf (RAX) >= 64 raises #UD; disabled leaves, invalid EPTP list entries, or execution in L1 fail
// with #UD or a VM exit, which is expected during fuzzing.
GUEST_CODE static noinline void
guest_handle_nested_intel_vmfunc(struct api_call_2* cmd)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 func = cmd->args[0];
	uint64 index = cmd->args[1];
	asm volatile("vmfunc" : : "a"(func), "c"(index) : "memory");
}

// Execute VMREAD on the current VMCS (or L2 shadow VMCS) without switching VMPTRLD.
// Fails (CF/ZF) or causes #UD / VM exit when no VMCS is active or when trapped by the bitmap.
GUEST_CODE static noinline void
guest_handle_nested_intel_vmread(struct api_call_1* cmd)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 field = cmd->arg;
	uint64 value = 0;
	asm volatile("vmread %%rbx, %%rax" : "=a"(value) : "b"(field) : "cc");
	(void)value;
}

// Execute VMWRITE on the current VMCS (or L2 shadow VMCS) without switching VMPTRLD.
// Fails (CF/ZF) or causes #UD / VM exit when no VMCS is active or when trapped by the bitmap.
GUEST_CODE static noinline void
guest_handle_nested_intel_vmwrite(struct api_call_2* cmd)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 field = cmd->args[0];
	uint64 value = cmd->args[1];
	asm volatile("vmwrite %%rax, %%rbx" : : "a"(value), "b"(field) : "cc", "memory");
}

GUEST_CODE static noinline void
guest_handle_nested_intel_evmcs_enable(struct api_call_2* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 vm_id = cmd->args[0];
	uint64 flags = cmd->args[1];
	if (!nested_vm_id_valid(vm_id) ||
	    !(flags & (NESTED_EVMCS_FLAG_ENABLE | NESTED_EVMCS_FLAG_NESTED_FLUSH)))
		return;

	// Writing Hyper-V MSRs causes a #GP if Hyper-V leaves are absent in CPUID.
	if ((cpuid_eax(HV_CPUID_VENDOR_AND_MAX_FUNCTIONS) < HV_CPUID_FEATURES) ||
	    (cpuid_eax(HV_CPUID_INTERFACE) != HV_CPUID_INTERFACE_SIGNATURE) ||
	    !(cpuid_eax(HV_CPUID_FEATURES) & HV_MSR_APIC_ACCESS_AVAILABLE))
		return;

	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	uint64 vp_assist_gpa = X86_SYZOS_ADDR_HV_VP_ASSIST(cpu_id);
	volatile struct hv_vp_assist_page* vp_assist =
	    (volatile struct hv_vp_assist_page*)vp_assist_gpa;

	if (!globals->hv_vp_assist_enabled[cpu_id]) {
		guest_memset((void*)vp_assist_gpa, 0, KVM_PAGE_SIZE);
		vp_assist->current_nested_vmcs = ~0ULL;
		wrmsr(HV_X64_MSR_VP_ASSIST_PAGE, vp_assist_gpa | HV_X64_MSR_VP_ASSIST_PAGE_ENABLE);
		globals->hv_vp_assist_enabled[cpu_id] = 1;
	}

	uint64 evmcs_gpa = X86_SYZOS_ADDR_EVMCS(cpu_id, vm_id);
	volatile struct hv_enlightened_vmcs* evmcs =
	    (volatile struct hv_enlightened_vmcs*)evmcs_gpa;

	if (!globals->evmcs_enabled[cpu_id][vm_id]) {
		// Mirror all configured VMCS fields from this VM's regular VMCS12.
		nested_deactivate_evmcs_intel(cpu_id);
		if (!nested_vmptrld(cpu_id, vm_id))
			return;
		guest_memset((void*)evmcs_gpa, 0, KVM_PAGE_SIZE);
		evmcs->revision_id = KVM_EVMCS_VERSION;
		for (uint32 width = 0; width < 4; width++) {
			for (uint32 type = 0; type < 4; type++) {
				for (uint32 idx = 0; idx < 32; idx++) {
					uint64 field = ((uint64)width << 13) | ((uint64)type << 10) | ((uint64)idx << 1);
					uint32 desc = evmcs_field_desc(field);
					if (desc && vmcs_field_exists(field))
						evmcs_write(evmcs_gpa, field, desc, vmread(field));
				}
			}
		}
		uint64 vmcs_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
		asm volatile("vmclear %0" : : "m"(vmcs_addr) : "memory", "cc");
		globals->evmcs_enabled[cpu_id][vm_id] = 1;
	}

	if (flags & NESTED_EVMCS_FLAG_NESTED_FLUSH) {
		// Direct L2 TLB flush hypercalls require KVM's hypercall MSR interface to be enabled.
		if (rdmsr(HV_X64_MSR_GUEST_OS_ID) == 0)
			wrmsr(HV_X64_MSR_GUEST_OS_ID, HV_LINUX_VENDOR_ID << 48);
		uint64 pa_gpa = X86_SYZOS_ADDR_HV_PARTITION_ASSIST(cpu_id);
		if (evmcs->partition_assist_page != pa_gpa)
			guest_memset((void*)pa_gpa, 0, KVM_PAGE_SIZE);
		evmcs->partition_assist_page = pa_gpa;
		evmcs->hv_vm_id = 1;
		evmcs->hv_vp_id = (uint32)cpu_id;
		evmcs->hv_enlightenments_control.nested_flush_hypercall = 1;
		evmcs->hv_clean_fields &= ~HV_VMX_ENLIGHTENED_CLEAN_FIELD_ENLIGHTENMENTSCONTROL;
		vp_assist->nested_control.features.directhypercall = 1;
	}

	(void)nested_select_vm_intel(cpu_id, vm_id);
}

GUEST_CODE static noinline void
guest_handle_nested_intel_evmcs_write_mask(struct api_call_5* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 vm_id = cmd->args[0];
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (!nested_vm_id_valid(vm_id) || !globals->evmcs_enabled[cpu_id][vm_id] ||
	    !nested_select_vm_intel(cpu_id, vm_id))
		return;

	// Prevent the compiler from generating a switch table.
	volatile uint64 field = cmd->args[1];
	volatile struct hv_enlightened_vmcs* evmcs =
	    (volatile struct hv_enlightened_vmcs*)X86_SYZOS_ADDR_EVMCS(cpu_id, vm_id);
	volatile struct hv_vp_assist_page* vp_assist =
	    (volatile struct hv_vp_assist_page*)X86_SYZOS_ADDR_HV_VP_ASSIST(cpu_id);

	uint64 addr = 0;
	uint64 width = 4;
	bool clear_enlightenments = false;
	if (field == NESTED_EVMCS_FIELD_REVISION_ID)
		addr = (uint64)&evmcs->revision_id;
	else if (field == NESTED_EVMCS_FIELD_ABORT)
		addr = (uint64)&evmcs->abort;
	else if (field == NESTED_EVMCS_FIELD_HV_CLEAN_FIELDS)
		addr = (uint64)&evmcs->hv_clean_fields;
	else if (field == NESTED_EVMCS_FIELD_HV_SYNTHETIC_CONTROLS)
		addr = (uint64)&evmcs->hv_synthetic_controls;
	else if (field == NESTED_EVMCS_FIELD_HV_ENLIGHTENMENTS_CONTROL)
		addr = (uint64)&evmcs->hv_enlightenments_control.as_uint32;
	else if (field == NESTED_EVMCS_FIELD_HV_VP_ID) {
		addr = (uint64)&evmcs->hv_vp_id;
		clear_enlightenments = true;
	} else if (field == NESTED_EVMCS_FIELD_HV_VM_ID) {
		addr = (uint64)&evmcs->hv_vm_id;
		width = 8;
		clear_enlightenments = true;
	} else if (field == NESTED_EVMCS_FIELD_PARTITION_ASSIST_PAGE) {
		addr = (uint64)&evmcs->partition_assist_page;
		width = 8;
		clear_enlightenments = true;
	} else if (field == NESTED_EVMCS_FIELD_VP_ASSIST_ENLIGHTEN_VMENTRY) {
		addr = (uint64)&vp_assist->enlighten_vmentry;
		width = 1;
	} else if (field == NESTED_EVMCS_FIELD_VP_ASSIST_CURRENT_NESTED_VMCS) {
		addr = (uint64)&vp_assist->current_nested_vmcs;
		width = 8;
	} else if (field == NESTED_EVMCS_FIELD_VP_ASSIST_NESTED_CONTROL)
		addr = (uint64)&vp_assist->nested_control.features.as_uint32;
	else if (field == NESTED_EVMCS_FIELD_PA_TLB_LOCK_COUNT)
		addr = X86_SYZOS_ADDR_HV_PARTITION_ASSIST(cpu_id);
	if (!addr)
		return;

	uint64 cur = (width == 1) ? *(volatile uint8*)addr : (width == 8) ? *(volatile uint64*)addr
									  : *(volatile uint32*)addr;
	uint64 val = guest_apply_mask(cur, cmd->args[2], cmd->args[3], cmd->args[4]);
	if (width == 1)
		*(volatile uint8*)addr = (uint8)val;
	else if (width == 8)
		*(volatile uint64*)addr = val;
	else
		*(volatile uint32*)addr = (uint32)val;
	if (clear_enlightenments)
		evmcs->hv_clean_fields &= ~HV_VMX_ENLIGHTENED_CLEAN_FIELD_ENLIGHTENMENTSCONTROL;
}

// Transition L1's LAPIC to x2APIC mode, software-enable it, and clear IF so a
// subsequent self-IPI/NMI remains pending across VMLAUNCH/VMRUN.
GUEST_CODE static noinline void enable_l1_x2apic_and_cli(void)
{
	// Intel SDM Vol. 3A 10.12.5.1 (and KVM kvm_apic_set_base()) forbid jumping
	// directly from DISABLED to x2APIC in one WRMSR (#GP); transition through
	// xAPIC (ENABLE=1, X2APIC=0) first when the LAPIC is currently disabled.
	uint64 apic_base = rdmsr(X86_MSR_IA32_APIC_BASE);
	if (!(apic_base & X86_APIC_BASE_ENABLE)) {
		apic_base |= X86_APIC_BASE_ENABLE;
		wrmsr(X86_MSR_IA32_APIC_BASE, apic_base);
	}
	if (!(apic_base & X86_APIC_BASE_X2APIC)) {
		apic_base |= X86_APIC_BASE_X2APIC;
		wrmsr(X86_MSR_IA32_APIC_BASE, apic_base);
	}
	// Software-enable the LAPIC (SVR bit 8) with spurious vector 0xff.
	uint64 svr = rdmsr(X86_MSR_X2APIC_SVR);
	if (!(svr & X86_APIC_SVR_SW_ENABLE))
		wrmsr(X86_MSR_X2APIC_SVR, svr | X86_APIC_SVR_SW_ENABLE | X86_APIC_SVR_SPURIOUS_VEC);
	// L1 starts with RFLAGS.IF=1; clear IF so a self-IPI remains pending in L1 LAPIC IRR
	// across VMLAUNCH/VMRUN for nested event evaluation while running L2.
	asm volatile("cli" ::: "memory");
}

// Transition L1 to x2APIC with IF=0 and deliver a self-IPI and/or self-NMI
// when an in-kernel irqchip and x2APIC are available.
GUEST_CODE static noinline void guest_send_l1_x2apic_event(bool send_ipi, uint64 vector, bool send_nmi)
{
	bool do_ipi = send_ipi && vector >= 0x10;
	if (!do_ipi && !send_nmi)
		return;
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (!globals->has_irqchip || !(cpuid_ecx(1) & X86_CPUID_1_ECX_X2APIC))
		return;
	enable_l1_x2apic_and_cli();
	if (do_ipi)
		wrmsr(X86_MSR_X2APIC_SELF_IPI, vector);
	if (send_nmi)
		wrmsr(X86_MSR_X2APIC_ICR, X86_APIC_ICR_SELF_NMI);
}

// Configure Intel nested APICv / posted-interrupt state for an L2 VM, post a vector
// into its posted-interrupt descriptor, and optionally send an L1 x2APIC self-IPI
// with the notification vector so KVM morphs it on the next L2 VMLAUNCH/VMRESUME.
GUEST_CODE static noinline void
guest_handle_nested_intel_post_intr(struct api_call_4* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 vm_id = cmd->args[0];
	uint64 vector = cmd->args[1] & 0xff;
	uint64 nv = cmd->args[2] & 0xffff;
	uint64 flags = cmd->args[3];
	if (!nested_vm_id_valid(vm_id) || !nested_select_vm_intel(cpu_id, vm_id))
		return;

	uint32 proc2_allowed = nested_enable_apicv_pi_controls_intel(cpu_id, vm_id);

	uint64 default_pi = X86_SYZOS_ADDR_PI_DESC(cpu_id, vm_id);
	uint64 pi_addr = nested_init_vmcs_ptr_if_zero(cpu_id, vm_id, VMCS_POSTED_INTR_DESC_ADDR,
						      default_pi, X86_PI_DESC_SIZE);
	if (nested_vmcs_field_exists(cpu_id, vm_id, VMCS_POSTED_INTR_NV))
		nested_vmwrite(cpu_id, vm_id, VMCS_POSTED_INTR_NV, nv);

	if (flags & NESTED_PI_FLAG_VIRT_X2APIC) {
		uint32 x2_bits = (SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE |
				  SECONDARY_EXEC_APIC_REGISTER_VIRT) &
				 proc2_allowed;
		if (x2_bits)
			nested_vmcs_set_bits(cpu_id, vm_id, VMCS_SECONDARY_VM_EXEC_CONTROL, x2_bits);
	}
	if (flags & NESTED_PI_FLAG_APIC_ACCESS) {
		nested_init_vmcs_ptr_if_zero(cpu_id, vm_id, VMCS_APIC_ACCESS_ADDR,
					     X86_SYZOS_ADDR_APIC_ACCESS(cpu_id), KVM_PAGE_SIZE);
		if (proc2_allowed & SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES)
			nested_vmcs_set_bits(cpu_id, vm_id, VMCS_SECONDARY_VM_EXEC_CONTROL,
					     SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES);
	}

	// Only write the descriptor when it points to our known-mapped SYZOS page.
	if (pi_addr == default_pi) {
		volatile uint64* pi_words = (volatile uint64*)pi_addr;
		pi_words[vector >> 6] |= 1ULL << (vector & 63);
		if (flags & NESTED_PI_FLAG_SET_ON)
			pi_words[4] |= 1ULL;
	}

	guest_send_l1_x2apic_event((flags & NESTED_PI_FLAG_SEND_SELF_IPI) != 0, nv & 0xff, false);
}

// Inject a VM-entry event (interrupt, NMI, exception, or MTF) into an Intel L2 VM
// via VMCS_VM_ENTRY_INTR_INFO_FIELD, and optionally configure L2 RFLAGS.IF, exception
// interception, or interruptibility blocking state.
GUEST_CODE static noinline void
guest_handle_nested_intel_inject_event(struct api_call_nested_intel_inject_event* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_INTEL)
		return;
	uint64 vm_id = cmd->vm_id;
	if (!nested_vm_id_valid(vm_id) || !nested_select_vm_intel(cpu_id, vm_id))
		return;

	// Intel SDM Vol. 3C 24.8.3: bits [7:0] = vector, [10:8] = type,
	// bit 11 = deliver error code, bit 31 = valid.
	uint32 intr_info = ((uint32)(cmd->vector & 0xff)) | (((uint32)(cmd->type & 0x7)) << 8);
	if (cmd->flags & NESTED_INTEL_INJECT_ERRCODE)
		intr_info |= VMX_INTR_INFO_ERRCODE;
	if (cmd->flags & NESTED_INTEL_INJECT_VALID)
		intr_info |= VMX_INTR_INFO_VALID;

	nested_vmwrite(cpu_id, vm_id, VMCS_VM_ENTRY_INTR_INFO_FIELD, intr_info);
	nested_vmwrite(cpu_id, vm_id, VMCS_VM_ENTRY_EXCEPTION_ERROR_CODE, (uint32)cmd->error_code);
	nested_vmwrite(cpu_id, vm_id, VMCS_VM_ENTRY_INSTRUCTION_LEN, (uint32)cmd->insn_len);

	if ((cmd->flags & NESTED_INTEL_INJECT_TRAP_EXC) && (cmd->vector < 32))
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_EXCEPTION_BITMAP, 1ULL << cmd->vector);

	if (cmd->flags & NESTED_INTEL_INJECT_SET_IF)
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_GUEST_RFLAGS, X86_RFLAGS_IF);

	// Apply interruptibility blocking flags (bit 0 = STI, bit 1 = MOV SS, bit 3 = NMI)
	// while preserving any bits already set via VMWRITE_MASK.
	uint64 intr_state = 0;
	if (cmd->flags & NESTED_INTEL_INJECT_BLOCK_STI)
		intr_state |= VMX_INTR_STATE_BLOCK_STI;
	if (cmd->flags & NESTED_INTEL_INJECT_BLOCK_MOV_SS)
		intr_state |= VMX_INTR_STATE_BLOCK_MOV_SS;
	if (cmd->flags & NESTED_INTEL_INJECT_BLOCK_NMI)
		intr_state |= VMX_INTR_STATE_BLOCK_NMI;
	if (intr_state)
		nested_vmcs_set_bits(cpu_id, vm_id, VMCS_GUEST_INTERRUPTIBILITY_INFO, intr_state);
}

GUEST_CODE static noinline void
guest_handle_nested_amd_vmcb_write_mask(struct api_call_5* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	uint64 vm_id = cmd->args[0];
	if (!nested_vm_id_valid(vm_id))
		return;
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint64 offset = cmd->args[1];
	uint64 set_mask = cmd->args[2];
	uint64 unset_mask = cmd->args[3];
	uint64 flip_mask = cmd->args[4];

	// Do not let the fuzzer write past the VMCB page.
	if (offset > KVM_PAGE_SIZE - sizeof(uint64))
		return;

	uint64 current_value = vmcb_read64((volatile uint8*)vmcb_addr, offset);
	uint64 new_value = guest_apply_mask(current_value, set_mask, unset_mask, flip_mask);
	vmcb_write64(vmcb_addr, offset, new_value);
}

GUEST_CODE static noinline void
guest_handle_nested_amd_invlpga(struct api_call_2* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;

	uint64 linear_addr = cmd->args[0];
	// ASID (Address Space ID) - only lower 16 bits matter usually, but register is 32-bit.
	uint32 asid = (uint32)cmd->args[1];

	asm volatile("invlpga" : : "a"(linear_addr), "c"(asid) : "memory");
}

GUEST_CODE static noinline void
guest_handle_nested_amd_stgi()
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	asm volatile("stgi" ::: "memory");
}

GUEST_CODE static noinline void
guest_handle_nested_amd_clgi()
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	asm volatile("clgi" ::: "memory");
}

GUEST_CODE static noinline void
guest_handle_nested_amd_inject_event(struct api_call_5* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;

	uint64 vm_id = cmd->args[0];
	if (!nested_vm_id_valid(vm_id))
		return;
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);

	uint64 vector = cmd->args[1] & 0xFF;
	uint64 type = cmd->args[2] & 0x7;
	uint64 error_code = cmd->args[3] & 0xFFFFFFFF;
	uint64 flags = cmd->args[4];

	// Flags bit 0: Valid (V)
	// Flags bit 1: Error Code Valid (EV)
	uint64 event_inj = vector | (type << 8);
	if (flags & SVM_EVENTINJ_FLAG_ERRCODE)
		event_inj |= SVM_EVENTINJ_EV;
	if (flags & SVM_EVENTINJ_FLAG_VALID)
		event_inj |= SVM_EVENTINJ_V;
	event_inj |= (error_code << 32);

	// EVENTINJ is at VMCB offset 0xa8, the error code (EVENTINJ_ERR) is in the upper 32 bits.
	vmcb_write64(vmcb_addr, VMCB_CTRL_EVENT_INJ, event_inj);
}

GUEST_CODE static noinline void
guest_handle_nested_amd_set_intercept(struct api_call_4* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;

	uint64 vm_id = cmd->args[0];
	if (!nested_vm_id_valid(vm_id))
		return;
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint64 offset = cmd->args[1];
	uint32 bit_mask = (uint32)cmd->args[2];
	uint64 action = cmd->args[3]; // 1 = Set, 0 = Clear

	// Only the intercept vectors can be changed: do not let the fuzzer write to the rest of the
	// VMCB or past it.
	if (offset > VMCB_CTRL_INTERCEPT_VEC5)
		return;

	// Offsets 0x00 - 0x14 are all 32-bit intercept vectors.
	if (action == 1)
		vmcb_update_bits32(vmcb_addr, (uint16)offset, bit_mask, 0);
	else
		vmcb_update_bits32(vmcb_addr, (uint16)offset, 0, bit_mask);
}

GUEST_CODE static noinline void
guest_handle_nested_amd_vmload(struct api_call_1* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	uint64 vm_id = cmd->arg;
	if (!nested_vm_id_valid(vm_id))
		return;
	uint64 vmcb_pa = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);

	asm volatile("vmload %%rax" ::"a"(vmcb_pa) : "memory");
}

GUEST_CODE static noinline void
guest_handle_nested_amd_vmsave(struct api_call_1* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	uint64 vm_id = cmd->arg;
	if (!nested_vm_id_valid(vm_id))
		return;
	uint64 vmcb_pa = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);

	asm volatile("vmsave %%rax" ::"a"(vmcb_pa) : "memory");
}

// Return cached CPUID.8000000A:EDX AMD SVM feature flags (VGIF, GMET, VNMI).
GUEST_CODE static uint32 amd_svm_features_edx()
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (!globals->svm_features_valid) {
		uint32 edx = 0;
		if (cpuid_eax(X86_CPUID_EXT_MAX_LEAF) >= X86_CPUID_SVM_FEATURES)
			edx = cpuid_edx(X86_CPUID_SVM_FEATURES);
		globals->svm_features_edx = edx;
		globals->svm_features_valid = 1;
	}
	return globals->svm_features_edx;
}

// Configure AMD SVM nested virtual interrupt controls (V_IRQ, V_INTR_MASKING,
// vGIF, vNMI) in VMCB12 and optionally trigger an L1 x2APIC self-IPI or
// self-NMI with RFLAGS.IF=0 so KVM evaluates svm_check_nested_events() on VMRUN.
GUEST_CODE static noinline void
guest_handle_nested_amd_virt_intr(struct api_call_5* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	uint64 vm_id = cmd->args[0];
	if (!nested_vm_id_valid(vm_id))
		return;

	uint64 vector = cmd->args[1] & 0xff;
	uint32 v_tpr = (uint32)(cmd->args[2] & VMCB_INT_CTL_V_TPR_MASK);
	uint32 v_prio = (uint32)((cmd->args[3] & 0xf) << VMCB_INT_CTL_V_INTR_PRIO_SHIFT);
	uint64 flags = cmd->args[4];

	uint32 svm_edx = amd_svm_features_edx();

	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	uint32 int_ctl = vmcb_read32(vmcb_addr, VMCB_CTRL_INT_CTL);
	int_ctl &= ~(VMCB_INT_CTL_V_TPR_MASK | VMCB_INT_CTL_V_INTR_PRIO_MASK);
	int_ctl |= v_tpr | v_prio;

	if (flags & NESTED_AMD_VINTR_V_IRQ)
		int_ctl |= VMCB_INT_CTL_V_IRQ;
	if (flags & NESTED_AMD_VINTR_IGN_TPR)
		int_ctl |= VMCB_INT_CTL_V_IGN_TPR;
	if (flags & NESTED_AMD_VINTR_MASKING)
		int_ctl |= VMCB_INT_CTL_V_INTR_MASKING;

	// Mask vGIF and vNMI bits against CPUID SVM capability flags.
	if (svm_edx & X86_CPUID_SVM_EDX_VGIF) {
		if (flags & NESTED_AMD_VINTR_VGIF_ENABLE)
			int_ctl |= VMCB_INT_CTL_V_GIF_ENABLE;
		if (flags & NESTED_AMD_VINTR_VGIF_SET)
			int_ctl |= VMCB_INT_CTL_V_GIF;
	}
	uint32 vec3_set = 0;
	uint32 vec3_clear = 0;
	if (svm_edx & X86_CPUID_SVM_EDX_VNMI) {
		if (flags & NESTED_AMD_VINTR_VNMI_ENABLE) {
			int_ctl |= VMCB_INT_CTL_V_NMI_ENABLE;
			// KVM nested_vmcb_check_controls() rejects V_NMI_ENABLE without INTERCEPT_NMI.
			vec3_set |= VMCB_INTERCEPT_NMI;
		}
		if (flags & NESTED_AMD_VINTR_VNMI_PENDING)
			int_ctl |= VMCB_INT_CTL_V_NMI_PENDING;
	}

	vmcb_write32(vmcb_addr, VMCB_CTRL_INT_CTL, int_ctl);
	vmcb_write32(vmcb_addr, VMCB_CTRL_INT_VECTOR, (uint32)vector);

	if (flags & NESTED_AMD_VINTR_INTERCEPT_VINTR)
		vec3_set |= VMCB_INTERCEPT_VINTR;
	if (flags & NESTED_AMD_VINTR_CLEAR_INTERCEPT_INTR)
		vec3_clear |= VMCB_INTERCEPT_INTR;
	if (vec3_set || vec3_clear)
		vmcb_update_bits32(vmcb_addr, VMCB_CTRL_INTERCEPT_VEC3, vec3_set, vec3_clear);

	guest_send_l1_x2apic_event((flags & NESTED_AMD_VINTR_SEND_SELF_IPI) != 0, vector,
				   (flags & NESTED_AMD_VINTR_SEND_SELF_NMI) != 0);
}

#define L2_PA32_MASK 0xfffff000U

#if (X86_SYZOS_ADDR_UNUSED & (SZ_4M - 1)) != 0
#error "X86_SYZOS_ADDR_UNUSED must be 4 MiB aligned for 32-bit PSE NPT"
#endif
#if X86_SYZOS_ADDR_UNUSED + KVM_GUEST_MEM_SIZE > X86_SYZOS_L1_32BIT_MAP_LIMIT || \
    X86_SYZOS_L1_32BIT_MAP_LIMIT > (1ULL << 30)
#error "X86_SYZOS_L1_32BIT_MAP_LIMIT must cover guest RAM and stay below 1 GiB"
#endif
#if X86_SYZOS_L1_VCPU_OFFSET_NPT32_PAGES + X86_SYZOS_NPT32_PAGES_PER_VCPU * KVM_PAGE_SIZE > \
    X86_SYZOS_L1_VCPU_REGION_SIZE
#error "Per-vCPU NPT32 page pool exceeds X86_SYZOS_L1_VCPU_REGION_SIZE"
#endif
#if SYZOS_ADDR_EXECUTOR_CODE + X86_SYZOS_EXECUTOR_CODE_PAGES * KVM_PAGE_SIZE > X86_SYZOS_ADDR_GLOBALS
#error "SYZOS_ADDR_EXECUTOR_CODE overlaps X86_SYZOS_ADDR_GLOBALS"
#endif

struct amd_npt32_ctx {
	uint64 saved_rsp;
	uint64 saved_cr3;
	uint64 saved_cr4;
	uint64 saved_cr0;
	uint64 saved_efer;
	uint64 ret64_rip;
	uint64 l2_regs;
	uint32 l1_cr3_32;
	uint32 new_cr0;
	uint32 new_cr4;
	uint32 new_efer_lo;
	uint32 vmcb_gpa;
};

struct npt32_page_pool {
	uint64 next_page;
	uint64 end_page;
};

GUEST_CODE static uint64 npt32_pool_alloc(struct npt32_page_pool* pool)
{
	if (pool->next_page >= pool->end_page)
		return 0;
	uint64 page = pool->next_page;
	pool->next_page += KVM_PAGE_SIZE;
	guest_memset((void*)page, 0, KVM_PAGE_SIZE);
	return page;
}

GUEST_CODE static void amd_npt32_map_nonpae_4k(struct npt32_page_pool* pool, volatile uint32* pd,
					       uint64 gpa, uint64 pa, uint32 flags)
{
	if (gpa >= (1ULL << 32) || pa >= (1ULL << 32))
		return;
	uint64 pde_idx = (gpa >> 22) & 0x3FFULL;
	uint64 pte_idx = (gpa >> 12) & 0x3FFULL;
	uint32 pde = pd[pde_idx];
	if ((pde & X86_PDE32_PRESENT) == 0) {
		uint64 pt_page = npt32_pool_alloc(pool);
		if (!pt_page || pt_page >= (1ULL << 32))
			return;
		pde = (uint32)pt_page | X86_PDE32_PRESENT | X86_PDE32_RW | X86_PDE32_USER;
		pd[pde_idx] = pde;
	}
	if (pde & X86_PDE32_PS)
		return;
	volatile uint32* pt = (volatile uint32*)(uint64)(pde & L2_PA32_MASK);
	pt[pte_idx] = ((uint32)pa & L2_PA32_MASK) | flags;
}

GUEST_CODE static void amd_npt32_map_pae_4k(struct npt32_page_pool* pool, volatile uint64* pd,
					    uint64 gpa, uint64 pa, uint64 flags)
{
	if (gpa >= (1ULL << 30))
		return;
	uint64 pde_idx = (gpa >> 21) & L2_PT_INDEX_MASK;
	uint64 pte_idx = (gpa >> 12) & L2_PT_INDEX_MASK;
	uint64 pde = pd[pde_idx];
	if ((pde & X86_PDE64_PRESENT) == 0) {
		uint64 pt_page = npt32_pool_alloc(pool);
		if (!pt_page)
			return;
		pde = pt_page | L2_PT_NONLEAF_FLAGS;
		pd[pde_idx] = pde;
	}
	if (pde & X86_PDE64_PS)
		return;
	volatile uint64* pt = (volatile uint64*)(pde & L2_PA_MASK);
	pt[pte_idx] = (pa & L2_PA_MASK) | flags;
}

// Lazily populate the static L1 32-bit non-PAE and PAE identity tables in the top 3 pages of
// X86_SYZOS_ADDR_PT_POOL (outside UNUSED) once per VM, mapping [0, X86_SYZOS_L1_32BIT_MAP_LIMIT).
GUEST_CODE static noinline uint64 setup_l1_paging32_tables(bool is_pae)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (!globals->l1_paging32_init) {
		unused_lock_acquire(globals);
		if (!globals->l1_paging32_init) {
			volatile uint32* pd32 = (volatile uint32*)X86_SYZOS_ADDR_L1_PD32;
			for (uint32 i = 0; i < (uint32)(X86_SYZOS_L1_32BIT_MAP_LIMIT / SZ_4M); i++)
				pd32[i] = (i << 22) | X86_PDE32_PRESENT | X86_PDE32_RW | X86_PDE32_PS;

			volatile uint64* pdpt = (volatile uint64*)X86_SYZOS_ADDR_L1_PAE_PDPT;
			volatile uint64* pae_pd = (volatile uint64*)X86_SYZOS_ADDR_L1_PAE_PD;
			// PAE PDPTR entries reserve bits 1..2 (RW/USER); set PRESENT only.
			pdpt[0] = X86_SYZOS_ADDR_L1_PAE_PD | X86_PDE64_PRESENT;
			for (uint64 i = 0; i < X86_SYZOS_L1_32BIT_MAP_LIMIT / SZ_2M; i++)
				pae_pd[i] = (i << 21) | X86_PDE64_PRESENT | X86_PDE64_RW | X86_PDE64_PS;

			globals->l1_paging32_init = 1;
		}
		unused_lock_release(globals);
	}
	return is_pae ? X86_SYZOS_ADDR_L1_PAE_PDPT : X86_SYZOS_ADDR_L1_PD32;
}

// Build (or reuse from per-vCPU tail pages) 32-bit non-PAE or PAE L2 NPT tables without consuming
// UNUSED bump-allocator pages. Returns 0 if the VM lacks an L2 globals page.
GUEST_CODE static noinline uint64 setup_l2_npt_32bit(uint64 cpu_id, uint64 vm_id, uint64 mode,
						     uint64 flags, bool is_pae, bool gmet_active)
{
	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	uint64 l2_globals_pa = l2_gpa_to_pa(cpu_id, vm_id, X86_SYZOS_ADDR_GLOBALS);
	if (!l2_globals_pa)
		return 0;

	bool use_huge = (mode == NESTED_AMD_NPT_MODE_32BIT_4M) || (mode == NESTED_AMD_NPT_MODE_PAE_2M);
	bool pae_2m_rw = false;
	if (use_huge && is_pae) {
		// Reserve [UNUSED, UNUSED + 2 MiB) so L1 bump allocations cannot collide with L2's
		// writable 2 MiB hugepage; fall back to read-only if bump allocations already entered it.
		unused_lock_acquire(globals);
		uint64 total = get_unused_total_size(globals);
		uint64 huge_end = X86_SYZOS_ADDR_UNUSED + SZ_2M;
		if (total >= SZ_2M && globals->alloc_offset <= total - SZ_2M) {
			if (globals->reserved_unused_end < huge_end)
				globals->reserved_unused_end = huge_end;
			pae_2m_rw = true;
		}
		unused_lock_release(globals);
	}

	uint64 cache_key = (flags & (NESTED_AMD_NPT32_RO_SCRATCH | NESTED_AMD_NPT32_MAP_EXIT)) |
			   (gmet_active ? (1ULL << 62) : 0) |
			   (pae_2m_rw ? (1ULL << 63) : 0);
	uint64 pool_base = X86_SYZOS_ADDR_NPT32_PAGES(cpu_id);
	if (globals->npt32_valid[cpu_id] && globals->npt32_vm_id[cpu_id] == vm_id &&
	    globals->npt32_mode[cpu_id] == mode && globals->npt32_flags[cpu_id] == cache_key)
		return pool_base;

	struct npt32_page_pool pool = {
	    .next_page = pool_base,
	    .end_page = pool_base + X86_SYZOS_NPT32_PAGES_PER_VCPU * KVM_PAGE_SIZE,
	};
	uint64 root_page = npt32_pool_alloc(&pool);
	volatile uint64* pae_pd = NULL;
	volatile uint32* nonpae_pd = NULL;
	if (is_pae) {
		uint64 pd_page = npt32_pool_alloc(&pool);
		volatile uint64* pdpt = (volatile uint64*)root_page;
		// PAE PDPTR entries reserve bits 1..2 (RW/USER); set PRESENT only.
		pdpt[0] = pd_page | X86_PDE64_PRESENT;
		pae_pd = (volatile uint64*)pd_page;
	} else {
		nonpae_pd = (volatile uint32*)root_page;
	}

	if (use_huge) {
		// Map UNUSED (at 16 MiB) as a 4 MiB PSE / 2 MiB PAE hugepage so KVM's paging32
		// (non-PAE) and paging64 (PAE) walkers exercise hugepage NPT mappings alongside 4 KiB
		// low pages. Live L1 trampoline state (stack ctx, static GDT, PT_POOL L1 tables, and
		// per-vCPU NPT32 tables) all live outside UNUSED so 4 MiB PSE cannot corrupt them.
		if (is_pae) {
			uint64 pde_flags = X86_PDE64_PRESENT | X86_PDE64_USER | X86_PDE64_PS |
					   (pae_2m_rw ? X86_PDE64_RW : 0);
			pae_pd[X86_SYZOS_ADDR_UNUSED >> 21] = X86_SYZOS_ADDR_UNUSED | pde_flags;
		} else {
			nonpae_pd[X86_SYZOS_ADDR_UNUSED >> 22] = (uint32)X86_SYZOS_ADDR_UNUSED |
								 X86_PDE32_PRESENT | X86_PDE32_RW |
								 X86_PDE32_USER | X86_PDE32_PS;
		}
	}

	volatile struct syzos_boot_args* args = (volatile struct syzos_boot_args*)X86_SYZOS_ADDR_BOOT_ARGS;
	uint32 region_count = args->region_count;
	const uint32 max_regions = (KVM_PAGE_SIZE - sizeof(struct syzos_boot_args)) / sizeof(struct mem_region);
	if (region_count > max_regions)
		region_count = max_regions;

	for (uint32 i = 0; i < region_count; i++) {
		uint64 reg_gpa = args->regions[i].gpa;
		int pages = args->regions[i].pages;
		uint32 reg_flags = args->regions[i].flags;

		// Skip unbacked regions (e.g. EXIT page for L2 uexit #NPF) unless MAP_EXIT is set.
		if (reg_flags & MEM_REGION_FLAG_NO_HOST_MEM) {
			if (!((flags & NESTED_AMD_NPT32_MAP_EXIT) && reg_gpa == X86_SYZOS_ADDR_EXIT))
				continue;
			if (pages <= 0)
				pages = 1;
		}
		// Map only the initial X86_SYZOS_L2_UNUSED_PAGES in 4 KiB modes; huge modes use the PDE above.
		if (reg_flags & MEM_REGION_FLAG_REMAINING) {
			if (use_huge)
				continue;
			pages = X86_SYZOS_L2_UNUSED_PAGES;
		}
		// Skip high MMIO regions (such as IOAPIC at 0xfec00000) above the 32 MiB L1 identity map.
		if (reg_gpa >= X86_SYZOS_L1_32BIT_MAP_LIMIT)
			continue;

		// Under AMD GMET, CPL=0 instruction fetches trap on U=1 NPT leaf PTEs (SMEP semantics),
		// so clear USER on L2's code regions when GMET is active.
		bool is_code_region = (reg_gpa == SYZOS_ADDR_EXECUTOR_CODE) ||
				      (reg_gpa == X86_SYZOS_ADDR_USER_CODE) ||
				      (reg_gpa == X86_SYZOS_ADDR_SCRATCH_CODE);

		for (int p = 0; p < pages; p++) {
			uint64 gpa = reg_gpa + (uint64)p * KVM_PAGE_SIZE;
			if (gpa >= X86_SYZOS_L1_32BIT_MAP_LIMIT)
				break;
			uint64 backing = 0;
			if (!l2_region_backing_pa(cpu_id, vm_id, gpa, reg_gpa, p, l2_globals_pa, &backing))
				continue;
			uint64 pte_flags = X86_PDE64_PRESENT | X86_PDE64_RW | X86_PDE64_USER;
			if (gmet_active && is_code_region)
				pte_flags &= ~X86_PDE64_USER;
			if ((flags & NESTED_AMD_NPT32_RO_SCRATCH) && gpa == X86_SYZOS_ADDR_SCRATCH_CODE)
				pte_flags &= ~X86_PDE64_RW;
			if (is_pae)
				amd_npt32_map_pae_4k(&pool, pae_pd, gpa, backing, pte_flags);
			else
				amd_npt32_map_nonpae_4k(&pool, nonpae_pd, gpa, backing, (uint32)pte_flags);
		}
	}

	globals->npt32_vm_id[cpu_id] = (uint8)vm_id;
	globals->npt32_mode[cpu_id] = (uint8)mode;
	globals->npt32_flags[cpu_id] = cache_key;
	globals->npt32_valid[cpu_id] = 1;
	return root_page;
}

SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, rax) == 0, "l2_guest_regs.rax offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, rbx) == 8, "l2_guest_regs.rbx offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, rcx) == 16, "l2_guest_regs.rcx offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, rdx) == 24, "l2_guest_regs.rdx offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, rsi) == 32, "l2_guest_regs.rsi offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, rdi) == 40, "l2_guest_regs.rdi offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, rbp) == 48, "l2_guest_regs.rbp offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r8) == 56, "l2_guest_regs.r8 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r9) == 64, "l2_guest_regs.r9 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r10) == 72, "l2_guest_regs.r10 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r11) == 80, "l2_guest_regs.r11 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r12) == 88, "l2_guest_regs.r12 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r13) == 96, "l2_guest_regs.r13 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r14) == 104, "l2_guest_regs.r14 offset");
SYZOS_STATIC_ASSERT(__builtin_offsetof(struct l2_guest_regs, r15) == 112, "l2_guest_regs.r15 offset");

// Switch temporarily to 32-bit compatibility/protected mode via an inline .code32 trampoline
// inside GUEST_CODE (mapped at SYZOS_ADDR_EXECUTOR_CODE < 32 MiB, identity-mapped by l1_cr3_32).
// Keep all .code32 memory operands register-relative (no disp32 absolute addressing) and maintain
// identical 32-bit/64-bit instruction lengths so 64-bit objdump in tools/check-syzos.sh stays in
// sync and never decodes a spurious (%rip) reference.
GUEST_CODE static noinline void amd_vmrun_paging32_trampoline(struct amd_npt32_ctx* ctx)
{
	asm volatile(R"(
		// Protect the x86-64 ABI 128-byte Red Zone across pushes.
		sub $128, %%rsp
		// Save L1 RFLAGS, then clear IF and TF (+ DF/AC) and GIF because IDTR still
		// points to the 64-bit IDT while executing in .code32.
		pushfq
		pushq $2
		popfq
		clgi
		push %%rbx
		push %%rbp
		push %%r12
		push %%r13
		push %%r14
		push %%r15

		// Save L1 RSP and 64-bit return RIP; copy ctx into %%rsi before overwriting
		// callee-saved registers with L2 GPRs.
		mov %%rsp, %c[saved_rsp_off](%[ctx])
		leaq 2f(%%rip), %%rax
		mov %%rax, %c[ret64_rip_off](%[ctx])
		mov %[ctx], %%rsi
		leaq 1f(%%rip), %%rcx

		// Load L2 GPRs (rbx, rdi, rbp, r8..r15); rcx/rdx/rsi are loaded in .code32.
		// Upper 32 bits of rcx/rdx/rsi are zero-extended on return; upper halves of
		// rbx/rdi/rbp and r8..r15 are best-effort across EFER.LMA=0.
		mov %c[l2_regs_off](%%rsi), %%rax
		mov 8(%%rax), %%rbx
		mov 40(%%rax), %%rdi
		mov 48(%%rax), %%rbp
		mov 56(%%rax), %%r8
		mov 64(%%rax), %%r9
		mov 72(%%rax), %%r10
		mov 80(%%rax), %%r11
		mov 88(%%rax), %%r12
		mov 96(%%rax), %%r13
		mov 104(%%rax), %%r14
		mov 112(%%rax), %%r15

		pushq $%c[sel_code32]
		pushq %%rcx
		lretq

		.code32
	1:
		// Reload flat 32-bit data/stack selectors in case prior @code left them null.
		movl $%c[sel_data], %%eax
		mov %%ax, %%ds
		mov %%ax, %%es
		mov %%ax, %%ss

		// Disable paging (CR0.PG=0) to drop from IA-32e compatibility mode to 32-bit protected mode.
		movl %c[saved_cr0_off](%%esi), %%eax
		andl $%c[cr0_pg_mask], %%eax
		movl %%eax, %%cr0

		// Load target 32-bit EFER (LME=0, SVME=1) and CR4/CR3/CR0.
		movl $%c[msr_efer], %%ecx
		xorl %%edx, %%edx
		movl %c[new_efer_lo_off](%%esi), %%eax
		wrmsr
		movl %c[new_cr4_off](%%esi), %%eax
		cmpl %c[saved_cr4_off](%%esi), %%eax
		je 3f
		movl %%eax, %%cr4
	3:
		movl %c[l1_cr3_32_off](%%esi), %%eax
		movl %%eax, %%cr3
		movl %c[new_cr0_off](%%esi), %%eax
		movl %%eax, %%cr0

		// Save ctx on L1's stack (ESP is preserved in HSAVE by VMRUN), load L2 ECX/EDX/ESI
		// (xchg swaps EAX=l2_rsi with ESI=ctx so ESI=l2_rsi and EAX=ctx), run VMRUN, then
		// swap ESI back with (%%esp) so ESI=ctx and (%%esp)=L2 exit ESI.
		pushl %%esi
		movl %c[l2_regs_off](%%esi), %%eax
		movl 16(%%eax), %%ecx
		movl 24(%%eax), %%edx
		movl 32(%%eax), %%eax
		xchgl %%eax, %%esi
		movl %c[vmcb_gpa_off](%%eax), %%eax
		vmrun
		xchgl %%esi, (%%esp)
		movl %c[l2_regs_off](%%esi), %%eax
		movl %%ecx, 16(%%eax)
		movl $0, 20(%%eax)
		movl %%edx, 24(%%eax)
		movl $0, 28(%%eax)
		popl %%edx
		movl %%edx, 32(%%eax)
		movl $0, 36(%%eax)

		// Restore 64-bit paging/EFER and far-return to 64-bit CS:ret64_rip.
		movl %c[new_cr0_off](%%esi), %%eax
		andl $%c[cr0_pg_mask], %%eax
		movl %%eax, %%cr0
		movl %c[saved_cr4_off](%%esi), %%eax
		cmpl %c[new_cr4_off](%%esi), %%eax
		je 4f
		movl %%eax, %%cr4
	4:
		movl %c[saved_cr3_off](%%esi), %%eax
		movl %%eax, %%cr3
		movl $%c[msr_efer], %%ecx
		movl %c[saved_efer_off]+4(%%esi), %%edx
		movl %c[saved_efer_off](%%esi), %%eax
		wrmsr
		movl %c[saved_cr0_off](%%esi), %%eax
		movl %%eax, %%cr0
		pushl $%c[sel_code64]
		pushl %c[ret64_rip_off](%%esi)
		lretl

		.code64
	2:
		// Zero-extend %%esi -> %%rsi because legacy 32-bit xchgl does not guarantee
		// clearing RSI[63:32] after exiting a 64-bit L2 guest.
		movl %%esi, %%esi
		// Restore L1 RSP and persist L2 GPRs before popping L1 callee-saved registers.
		mov %c[saved_rsp_off](%%rsi), %%rsp
		mov %c[l2_regs_off](%%rsi), %%rax
		mov %%rbx, 8(%%rax)
		mov %%rdi, 40(%%rax)
		mov %%rbp, 48(%%rax)
		mov %%r8, 56(%%rax)
		mov %%r9, 64(%%rax)
		mov %%r10, 72(%%rax)
		mov %%r11, 80(%%rax)
		mov %%r12, 88(%%rax)
		mov %%r13, 96(%%rax)
		mov %%r14, 104(%%rax)
		mov %%r15, 112(%%rax)

		pop %%r15
		pop %%r14
		pop %%r13
		pop %%r12
		pop %%rbp
		pop %%rbx
		// Unconditionally re-enable GIF (matching guest_run_amd_vm()) and restore L1 RFLAGS.
		stgi
		popfq
		add $128, %%rsp
	)"
		     :
		     : [ctx] "r"(ctx),
		       [saved_rsp_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, saved_rsp)),
		       [saved_cr3_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, saved_cr3)),
		       [saved_cr4_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, saved_cr4)),
		       [saved_cr0_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, saved_cr0)),
		       [saved_efer_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, saved_efer)),
		       [ret64_rip_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, ret64_rip)),
		       [l1_cr3_32_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, l1_cr3_32)),
		       [new_cr0_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, new_cr0)),
		       [new_cr4_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, new_cr4)),
		       [new_efer_lo_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, new_efer_lo)),
		       [vmcb_gpa_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, vmcb_gpa)),
		       [l2_regs_off] "i"(__builtin_offsetof(struct amd_npt32_ctx, l2_regs)),
		       [msr_efer] "i"(X86_MSR_IA32_EFER),
		       [sel_code64] "i"(X86_SYZOS_SEL_CODE),
		       [sel_code32] "i"(X86_SYZOS_SEL_CODE32),
		       [sel_data] "i"(X86_SYZOS_SEL_DATA),
		       [cr0_pg_mask] "i"((int)~(uint32)X86_CR0_PG)
		     : "cc", "memory", "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11");
}

// Run VMRUN from 32-bit non-PAE or 32-bit PAE L1 paging mode with a 32-bit/PAE L2 NPT table so
// KVM initializes guest_mmu via paging32_init_context() / PT32E_ROOT_LEVEL shadowing.
GUEST_CODE static noinline void
guest_handle_nested_amd_vmrun_paging32(struct api_call_3* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	uint64 vm_id = cmd->args[0];
	uint64 mode = cmd->args[1];
	uint64 flags = cmd->args[2];
	if (!nested_vm_id_valid(vm_id) || mode > NESTED_AMD_NPT_MODE_PAE_2M)
		return;

	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (!globals->vm_created[cpu_id][vm_id])
		return;

	// Validate L1 CPU state before temporarily disabling paging with a 64-bit IDT active:
	// CR4.PCIDE forbids clearing CR0.PG, CR4.CET forbids CR0.WP=0, and 32-bit CR restores
	// require zero upper halves and addresses inside the 32 MiB L1 identity map.
	uint64 saved_efer = rdmsr(X86_MSR_IA32_EFER);
	uint64 saved_cr0 = read_cr0();
	uint64 saved_cr3 = read_cr3();
	uint64 saved_cr4 = read_cr4();
	if (!(saved_efer & X86_EFER_SVME) || !(saved_efer & X86_EFER_LMA) || !rdmsr(X86_MSR_VM_HSAVE_PA))
		return;
	if ((saved_cr4 & (X86_CR4_PCIDE | X86_CR4_CET)) ||
	    ((saved_cr0 | saved_cr3 | saved_cr4) >> 32) ||
	    saved_cr3 >= X86_SYZOS_L1_32BIT_MAP_LIMIT)
		return;

	struct amd_npt32_ctx ctx;
	uint64 vmcb_addr = X86_SYZOS_ADDR_VMCS_VMCB(cpu_id, vm_id);
	if ((uint64)&ctx >= X86_SYZOS_L1_32BIT_MAP_LIMIT ||
	    vmcb_addr >= X86_SYZOS_L1_32BIT_MAP_LIMIT)
		return;

	bool is_pae = (mode == NESTED_AMD_NPT_MODE_PAE_4K) || (mode == NESTED_AMD_NPT_MODE_PAE_2M);
	// Gate GMET on CPUID.8000000A:EDX[17] so pre-Zen2 CPUs do not see an unsupported bit.
	bool gmet_active = (flags & NESTED_AMD_NPT32_GMET) &&
			   (amd_svm_features_edx() & X86_CPUID_SVM_EDX_GMET);
	uint64 npt_root = setup_l2_npt_32bit(cpu_id, vm_id, mode, flags, is_pae, gmet_active);
	if (!npt_root)
		return;
	uint64 l1_root = setup_l1_paging32_tables(is_pae);

	// Gate EFER.NXE on current EFER or CPUID.80000001:EDX[20] so wrmsr cannot #GP(0).
	bool nxe_supported = (saved_efer & X86_EFER_NXE) ||
			     ((cpuid_eax(X86_CPUID_EXT_MAX_LEAF) >= X86_CPUID_EXT_FEATURES_LEAF) &&
			      (cpuid_edx(X86_CPUID_EXT_FEATURES_LEAF) & X86_CPUID_EXT_EDX_NX));

	ctx.saved_cr3 = saved_cr3;
	ctx.saved_cr4 = saved_cr4;
	ctx.saved_cr0 = saved_cr0;
	ctx.saved_efer = saved_efer & ~X86_EFER_LMA;
	ctx.l1_cr3_32 = (uint32)l1_root;
	// Note: AMD NPT ignores L1 CR0.WP for nested page walks, so NESTED_AMD_NPT32_CR0_WP
	// only varies L1's own CR0.WP state during the 32-bit VMRUN window.
	ctx.new_cr0 = (uint32)(X86_CR0_PE | X86_CR0_NE | X86_CR0_PG |
			       ((flags & NESTED_AMD_NPT32_CR0_WP) ? X86_CR0_WP : 0));
	ctx.new_cr4 = (uint32)(is_pae ? (X86_CR4_PAE | X86_CR4_OSFXSR)
				      : (X86_CR4_PSE | X86_CR4_OSFXSR));
	ctx.new_efer_lo = (uint32)(X86_EFER_SVME |
				   (((flags & NESTED_AMD_NPT32_EFER_NXE) && nxe_supported) ? X86_EFER_NXE : 0));
	ctx.vmcb_gpa = (uint32)vmcb_addr;

	uint64 orig_ncr3 = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_CTRL_N_CR3);
	uint64 orig_misc = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_CTRL_NP_ENABLE);
	uint64 misc = (orig_misc | (1ULL << VMCB_CTRL_NPT_ENABLE_BIT)) &
		      ~(1ULL << VMCB_CTRL_GMET_ENABLE_BIT);
	if (gmet_active)
		misc |= (1ULL << VMCB_CTRL_GMET_ENABLE_BIT);
	vmcb_write64(vmcb_addr, VMCB_CTRL_N_CR3, npt_root);
	vmcb_write64(vmcb_addr, VMCB_CTRL_NP_ENABLE, misc);
	// Clear VMCB_CLEAN_NP so KVM reloads N_CR3 and NP_ENABLE/GMET from vmcb12.
	vmcb_write32(vmcb_addr, VMCB_CTRL_CLEAN, vmcb_read32(vmcb_addr, VMCB_CTRL_CLEAN) & ~VMCB_CLEAN_NP);

	globals->active_vm_id[cpu_id] = vm_id;
	volatile struct l2_guest_regs* l2_regs = (volatile struct l2_guest_regs*)&globals->l2_ctx[cpu_id][vm_id];
	ctx.l2_regs = (uint64)l2_regs;
	vmcb_write64(vmcb_addr, VMCB_RAX, l2_regs->rax);

	amd_vmrun_paging32_trampoline(&ctx);

	l2_regs->rax = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_RAX);

	// Restore the VM's original 64-bit NPT fields so subsequent @nested_vmresume stays valid.
	vmcb_write64(vmcb_addr, VMCB_CTRL_N_CR3, orig_ncr3);
	vmcb_write64(vmcb_addr, VMCB_CTRL_NP_ENABLE, orig_misc);
	vmcb_write32(vmcb_addr, VMCB_CTRL_CLEAN, vmcb_read32(vmcb_addr, VMCB_CTRL_CLEAN) & ~VMCB_CLEAN_NP);

	uint64 exit_code = vmcb_read64((volatile uint8*)vmcb_addr, VMCB_EXIT_CODE);
	amd_report_vmexit(cpu_id, vm_id, exit_code, l2_regs->rax);
}

GUEST_CODE static bool
npt32_reserve_unused_page(volatile struct syzos_globals* globals, uint64 pa)
{
	if (pa < X86_SYZOS_ADDR_UNUSED || pa >= X86_SYZOS_L1_32BIT_MAP_LIMIT ||
	    (pa & (KVM_PAGE_SIZE - 1)))
		return false;
	unused_lock_acquire(globals);
	uint64 total = get_unused_total_size(globals);
	uint64 end = pa + KVM_PAGE_SIZE;
	bool ok = total >= KVM_PAGE_SIZE && total <= ~0ULL - X86_SYZOS_ADDR_UNUSED &&
		  globals->alloc_offset <= total &&
		  end <= X86_SYZOS_ADDR_UNUSED + (total - globals->alloc_offset);
	if (ok && globals->reserved_unused_end < end)
		globals->reserved_unused_end = end;
	unused_lock_release(globals);
	return ok;
}

GUEST_CODE static bool
npt32_apply_pte_patch(volatile struct syzos_globals* globals, uint64 old_pte,
		      struct api_call_nested_amd_npt32_patch* cmd, uint64 pa_mask,
		      uint64* new_pte_out)
{
	uint64 masked = guest_apply_mask(old_pte, cmd->set_mask, cmd->unset_mask, cmd->flip_mask);
	uint64 old_pa = old_pte & pa_mask;
	uint64 new_pa = masked & pa_mask;
	if (new_pa != old_pa) {
		if (!npt32_reserve_unused_page(globals, new_pa))
			new_pa = old_pa;
	}
	if (!(old_pte & X86_PDE64_PRESENT) && new_pa == 0 && (masked & X86_PDE64_PRESENT))
		return false;
	*new_pte_out = new_pa | (masked & ~pa_mask);
	return true;
}

// Patch an existing 4 KiB leaf entry in the cached 32-bit/PAE L2 NPT tables without
// rebuilding root_page, so L0 TDP write-protection marks the shadowed PT page unsync
// and the next VMRUN exercises paging32_sync_spte()/paging64_sync_spte().
GUEST_CODE static noinline void
guest_handle_nested_amd_npt32_patch_pte(struct api_call_nested_amd_npt32_patch* cmd, uint64 cpu_id)
{
	if (get_cpu_vendor() != CPU_VENDOR_AMD)
		return;
	uint64 vm_id = cmd->vm_id;
	if (!nested_vm_id_valid(vm_id))
		return;

	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	if (!globals->npt32_valid[cpu_id] || globals->npt32_vm_id[cpu_id] != vm_id)
		return;
	uint8 mode = globals->npt32_mode[cpu_id];
	if (mode != NESTED_AMD_NPT_MODE_32BIT_4K && mode != NESTED_AMD_NPT_MODE_PAE_4K)
		return;

	uint64 gpa = cmd->gpa & ~(uint64)(KVM_PAGE_SIZE - 1);
	if (gpa >= X86_SYZOS_L1_32BIT_MAP_LIMIT)
		return;

	uint64 pool_base = X86_SYZOS_ADDR_NPT32_PAGES(cpu_id);
	uint64 pool_end = pool_base + X86_SYZOS_NPT32_PAGES_PER_VCPU * KVM_PAGE_SIZE;
	bool unlink_pde = (cmd->flags & NESTED_AMD_NPT32_PATCH_UNLINK_PDE) != 0;
	uint64 new_pte = 0;

	if (mode == NESTED_AMD_NPT_MODE_32BIT_4K) {
		volatile uint32* pd = (volatile uint32*)pool_base;
		uint64 pde_idx = (gpa >> 22) & 0x3FFULL;
		uint64 pte_idx = (gpa >> 12) & 0x3FFULL;
		uint32 pde = pd[pde_idx];
		if (!(pde & X86_PDE32_PRESENT) || (pde & X86_PDE32_PS))
			return;
		uint64 pt_addr = (uint64)(pde & L2_PA32_MASK);
		if (pt_addr < pool_base + KVM_PAGE_SIZE || pt_addr + KVM_PAGE_SIZE > pool_end ||
		    (pt_addr & (KVM_PAGE_SIZE - 1)))
			return;
		volatile uint32* pt = (volatile uint32*)pt_addr;
		if (!npt32_apply_pte_patch(globals, (uint64)pt[pte_idx], cmd, L2_PA32_MASK, &new_pte))
			return;
		pt[pte_idx] = (uint32)new_pte;
		// Rewriting pd[pde_idx] after pt[pte_idx] hits KVM's write-tracked root_sp, invoking
		// kvm_mmu_pte_write() -> mmu_page_zap_pte() to drop/zap the child PT shadow page.
		if (unlink_pde)
			pd[pde_idx] = pde;
		return;
	}

	volatile uint64* pdpt = (volatile uint64*)pool_base;
	uint64 pdpt_idx = (gpa >> 30) & 0x3ULL;
	uint64 pdpte = pdpt[pdpt_idx];
	uint64 pd_addr = pdpte & L2_PA_MASK;
	if (!(pdpte & X86_PDE64_PRESENT) || pd_addr < pool_base + KVM_PAGE_SIZE ||
	    pd_addr + KVM_PAGE_SIZE > pool_end || (pd_addr & (KVM_PAGE_SIZE - 1)))
		return;
	volatile uint64* pd = (volatile uint64*)pd_addr;
	uint64 pde_idx = (gpa >> 21) & L2_PT_INDEX_MASK;
	uint64 pte_idx = (gpa >> 12) & L2_PT_INDEX_MASK;
	uint64 pde = pd[pde_idx];
	if (!(pde & X86_PDE64_PRESENT) || (pde & X86_PDE64_PS))
		return;
	uint64 pt_addr = pde & L2_PA_MASK;
	if (pt_addr < pool_base + KVM_PAGE_SIZE || pt_addr + KVM_PAGE_SIZE > pool_end ||
	    (pt_addr & (KVM_PAGE_SIZE - 1)))
		return;
	volatile uint64* pt = (volatile uint64*)pt_addr;
	if (!npt32_apply_pte_patch(globals, pt[pte_idx], cmd, L2_PA_MASK, &new_pte))
		return;
	pt[pte_idx] = new_pte;
	if (unlink_pde)
		pd[pde_idx] = pde;
}

GUEST_CODE static noinline void
guest_handle_smm_state_write_mask(struct api_call_4* cmd)
{
	uint64 offset = cmd->args[0];
	if (offset > X86_SYZOS_SMM_STATE_SIZE - sizeof(uint64))
		return;

	volatile struct syzos_globals* globals = (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
	globals->smm_patch.state_offset = (uint32)(X86_SYZOS_SMM_STATE_OFFSET + offset);
	globals->smm_patch.reserved = 0;
	globals->smm_patch.set_mask = cmd->args[1];
	globals->smm_patch.and_mask = ~cmd->args[2];
	globals->smm_patch.flip_mask = cmd->args[3];

	uint64 stub_start = 0;
	uint64 stub_end = 0;
	// Copy a real-mode 16-bit SMM stub into SMRAM at SMBASE + 0x8000.
	// enter_smm() sets CS.base = SMBASE, CS.selector = SMBASE >> 4, and DS.base = 0
	// with a 4 GiB limit, so 32-bit register-relative [ebx]/[esi] operands access
	// linear RAM directly without 16-bit [di] ModRM (0x05), which 64-bit objdump
	// in tools/check-syzos.sh decodes as (%rip).
	asm volatile(R"(
		leaq 1f(%%rip), %[start]
		leaq 2f(%%rip), %[end]
		jmp 2f
		.code16
	1:
		movw %%cs, %%ax
		movzwl %%ax, %%ebx
		shll $4, %%ebx
		movl $%c[patch_addr], %%esi
		addl %c[off_state](%%esi), %%ebx
		movl (%%ebx), %%eax
		andl %c[off_and_lo](%%esi), %%eax
		orl %c[off_set_lo](%%esi), %%eax
		xorl %c[off_flip_lo](%%esi), %%eax
		movl %%eax, (%%ebx)
		movl 4(%%ebx), %%eax
		andl %c[off_and_hi](%%esi), %%eax
		orl %c[off_set_hi](%%esi), %%eax
		xorl %c[off_flip_hi](%%esi), %%eax
		movl %%eax, 4(%%ebx)
		rsm
		.code64
	2:
	)"
		     : [start] "=r"(stub_start), [end] "=r"(stub_end)
		     : [patch_addr] "i"(X86_SYZOS_ADDR_GLOBALS +
					__builtin_offsetof(struct syzos_globals, smm_patch)),
		       [off_state] "i"(__builtin_offsetof(struct syzos_smm_state_patch, state_offset)),
		       [off_set_lo] "i"(__builtin_offsetof(struct syzos_smm_state_patch, set_mask)),
		       [off_set_hi] "i"(__builtin_offsetof(struct syzos_smm_state_patch, set_mask) + 4),
		       [off_and_lo] "i"(__builtin_offsetof(struct syzos_smm_state_patch, and_mask)),
		       [off_and_hi] "i"(__builtin_offsetof(struct syzos_smm_state_patch, and_mask) + 4),
		       [off_flip_lo] "i"(__builtin_offsetof(struct syzos_smm_state_patch, flip_mask)),
		       [off_flip_hi] "i"(__builtin_offsetof(struct syzos_smm_state_patch, flip_mask) + 4)
		     : "memory");

	if (stub_end <= stub_start)
		return;
	uint64 stub_size = stub_end - stub_start;
	if (stub_size > X86_SYZOS_SMM_STATE_OFFSET - X86_SYZOS_SMM_ENTRY_OFFSET)
		return;

	volatile uint8* entry =
	    (volatile uint8*)(X86_SYZOS_ADDR_SMRAM + X86_SYZOS_SMM_ENTRY_OFFSET);
	guest_memcpy((void*)entry, (void*)stub_start, (int)stub_size);
}

#define SYZOS_TASK_SWITCH_GDT_ENTRIES 10
// Selectors 0x30 and 0x38 exist only in the per-vCPU 32-bit scratch GDT (not the L1 GDT).
#define X86_SYZOS_SEL_TSS32_1 0x30
#define X86_SYZOS_SEL_TSS32_2 0x38
#define SYZOS_TASK_SWITCH_IDT_ENTRIES 64
#define SYZOS_TASK_SWITCH_IDT_VEC 0x20
#define SYZOS_TASK_SWITCH_BAD_SELECTOR 0x100
#define SYZOS_TASK_SWITCH_STACK_SIZE 0x500

struct syzos_gdt_entry32 {
	uint16 limit_low;
	uint16 base_low;
	uint8 base_mid;
	uint8 access;
	uint8 limit_high_and_flags;
	uint8 base_high;
} __attribute__((packed));

struct syzos_idt_entry32 {
	uint16 offset_low;
	uint16 selector;
	uint8 zero;
	uint8 type_attr;
	uint16 offset_high;
} __attribute__((packed));

struct syzos_tss32 {
	uint16 prev_task_link, prev_rsvd;
	uint32 esp0;
	uint16 ss0, ss0_rsvd;
	uint32 esp1;
	uint16 ss1, ss1_rsvd;
	uint32 esp2;
	uint16 ss2, ss2_rsvd;
	uint32 cr3;
	uint32 eip;
	uint32 eflags;
	uint32 eax;
	uint32 ecx;
	uint32 edx;
	uint32 ebx;
	uint32 esp;
	uint32 ebp;
	uint32 esi;
	uint32 edi;
	uint16 es, es_rsvd;
	uint16 cs, cs_rsvd;
	uint16 ss, ss_rsvd;
	uint16 ds, ds_rsvd;
	uint16 fs, fs_rsvd;
	uint16 gs, gs_rsvd;
	uint16 ldt_selector, ldt_rsvd;
	uint16 trace;
	uint16 iomap_base;
} __attribute__((packed));

struct syzos_dtable_64 {
	uint16 limit;
	uint64 base;
} __attribute__((packed));

struct syzos_dtable_32 {
	uint16 limit;
	uint32 base;
} __attribute__((packed));

struct syzos_far_ptr32 {
	uint32 offset;
	uint16 sel;
} __attribute__((packed));

struct syzos_task_switch_ctx {
	uint64 saved_rsp;
	uint64 saved_cr3;
	uint64 saved_cr4;
	uint64 saved_cr0;
	uint64 saved_efer;
	uint64 ret64_rip;
	struct syzos_dtable_64 saved_gdtr;
	struct syzos_dtable_64 saved_idtr;
	struct syzos_dtable_32 gdt32_ptr;
	struct syzos_dtable_32 idt32_ptr;
	struct syzos_far_ptr32 far_ptr;
	uint32 mode;
};

struct syzos_task_switch_page {
	struct syzos_gdt_entry32 gdt[SYZOS_TASK_SWITCH_GDT_ENTRIES];
	struct syzos_tss32 tss1;
	struct syzos_tss32 tss2;
	struct syzos_task_switch_ctx ctx;
	struct syzos_idt_entry32 idt[SYZOS_TASK_SWITCH_IDT_ENTRIES];
	uint8 stack1[SYZOS_TASK_SWITCH_STACK_SIZE];
	uint8 stack2[SYZOS_TASK_SWITCH_STACK_SIZE];
} __attribute__((packed));

SYZOS_STATIC_ASSERT(sizeof(struct syzos_tss32) == 0x68, "syzos_tss32 must be 104 bytes");
SYZOS_STATIC_ASSERT(sizeof(struct syzos_task_switch_page) <= KVM_PAGE_SIZE,
		    "syzos_task_switch_page must fit in one page");
SYZOS_STATIC_ASSERT(X86_SYZOS_ADDR_TASK_SWITCH_BASE + KVM_MAX_VCPU * KVM_PAGE_SIZE <=
			X86_SYZOS_ADDR_BOOT_ARGS,
		    "task-switch pages must fit before X86_SYZOS_ADDR_BOOT_ARGS");

GUEST_CODE static void setup_gdt_entry32(volatile struct syzos_gdt_entry32* desc, uint32 base,
					 uint16 limit, uint8 access, uint8 limit_high_and_flags)
{
	desc->limit_low = limit;
	desc->base_low = (uint16)(base & 0xffff);
	desc->base_mid = (uint8)((base >> 16) & 0xff);
	desc->access = access;
	desc->limit_high_and_flags = limit_high_and_flags;
	desc->base_high = (uint8)((base >> 24) & 0xff);
}

// Execute a 32-bit hardware task switch (CALL, JMP, or IDT Task Gate) by temporarily
// dropping out of long mode (CR0.PG=0, EFER.LME=0) inside the < 32 MiB identity map.
// Keeping CR0.PG=0 is required because x86-64 raises #GP on any task switch while
// IA32_EFER.LMA=1, and keeps all 32-bit memory operands register-relative (%esi).
GUEST_CODE static noinline void task_switch_trampoline(struct syzos_task_switch_page* page)
{
	asm volatile(R"(
		sub $128, %%rsp
		pushfq
		pushq $2
		popfq
		push %%rbx
		push %%rbp
		push %%r12
		push %%r13
		push %%r14
		push %%r15

		mov %%rsp, %c[saved_rsp_off](%[page])
		sgdt %c[saved_gdtr_off](%[page])
		sidt %c[saved_idtr_off](%[page])

		leaq 2f(%%rip), %%rax
		mov %%rax, %c[ret64_rip_off](%[page])
		leaq 3f(%%rip), %%rax
		movl %%eax, %c[tss2_eip_off](%[page])

		// Populate 32-bit IDT exception vectors 0..31 with the fault recovery stub.
		leaq 4f(%%rip), %%rax
		movl %%eax, %%edx
		shrl $16, %%eax
		xorl %%ecx, %%ecx
	10:
		movw %%dx, %c[idt_off](%[page], %%rcx, 8)
		movw %%ax, %c[idt_off]+6(%[page], %%rcx, 8)
		incq %%rcx
		cmpq $32, %%rcx
		jb 10b

		mov %[page], %%rsi
		leaq 1f(%%rip), %%rcx
		pushq $%c[sel_code32]
		pushq %%rcx
		lretq

		.code32
	1:
		movw $%c[sel_data], %%ax
		movw %%ax, %%ds
		movw %%ax, %%es
		movw %%ax, %%ss
		movw %%ax, %%fs
		movw %%ax, %%gs

		// Disable paging then clear EFER.LME so hardware/KVM allows 32-bit task switches.
		movl %%cr0, %%eax
		andl $%c[cr0_pg_mask], %%eax
		movl %%eax, %%cr0

		movl $%c[msr_efer], %%ecx
		rdmsr
		andl $%c[efer_lme_mask], %%eax
		wrmsr

		lgdtl %c[gdt32_ptr_off](%%esi)
		lidtl %c[idt32_ptr_off](%%esi)
		leal %c[stack1_top_off](%%esi), %%esp
		movw $%c[sel_tss1], %%ax
		ltr %%ax

		movl %c[mode_off](%%esi), %%eax
		cmpl $0, %%eax
		je 6f
		cmpl $1, %%eax
		je 7f
		int $%c[idt_vec]
		jmp 5f
	6:
		lcalll *%c[far_ptr_off](%%esi)
		jmp 5f
	7:
		ljmpl *%c[far_ptr_off](%%esi)
		jmp 5f

	3:
		// Task 2 entry: in JMP mode (1) NT=0 so jump to recovery; in CALL/GATE iretl
		// exercises TASK_SWITCH_IRET back to TSS1.
		cmpl $1, %c[mode_off](%%esi)
		je 5f
		iretl
		jmp 5f

	4:
		// Fault stub for #TS/#GP/#NP/#SS/#UD/#PF injected during negative task-switch tests.
	5:
		movw $%c[sel_data], %%ax
		movw %%ax, %%ds
		movw %%ax, %%es
		movw %%ax, %%ss
		movw %%ax, %%fs
		movw %%ax, %%gs

		movl %c[saved_cr4_off](%%esi), %%eax
		movl %%eax, %%cr4
		movl %c[saved_cr3_off](%%esi), %%eax
		movl %%eax, %%cr3
		movl $%c[msr_efer], %%ecx
		movl %c[saved_efer_off]+4(%%esi), %%edx
		movl %c[saved_efer_off](%%esi), %%eax
		wrmsr
		movl %c[saved_cr0_off](%%esi), %%eax
		movl %%eax, %%cr0

		leal %c[stack1_top_off](%%esi), %%esp
		pushl $%c[sel_code64]
		pushl %c[ret64_rip_off](%%esi)
		lretl

		.code64
	2:
		movl %%esi, %%esi
		lgdt %c[saved_gdtr_off](%%rsi)
		lidt %c[saved_idtr_off](%%rsi)
		movw $%c[sel_data], %%ax
		movw %%ax, %%ds
		movw %%ax, %%es
		movw %%ax, %%ss
		movw %%ax, %%fs
		movw %%ax, %%gs
		mov %c[saved_rsp_off](%%rsi), %%rsp

		pop %%r15
		pop %%r14
		pop %%r13
		pop %%r12
		pop %%rbp
		pop %%rbx
		popfq
		add $128, %%rsp
	)"
		     :
		     : [page] "r"(page),
		       [saved_rsp_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.saved_rsp)),
		       [saved_cr3_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.saved_cr3)),
		       [saved_cr4_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.saved_cr4)),
		       [saved_cr0_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.saved_cr0)),
		       [saved_efer_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.saved_efer)),
		       [ret64_rip_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.ret64_rip)),
		       [saved_gdtr_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.saved_gdtr)),
		       [saved_idtr_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.saved_idtr)),
		       [gdt32_ptr_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.gdt32_ptr)),
		       [idt32_ptr_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.idt32_ptr)),
		       [far_ptr_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.far_ptr)),
		       [mode_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, ctx.mode)),
		       [tss2_eip_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, tss2.eip)),
		       [idt_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, idt)),
		       [stack1_top_off] "i"(__builtin_offsetof(struct syzos_task_switch_page, stack1) +
					    SYZOS_TASK_SWITCH_STACK_SIZE - 16),
		       [msr_efer] "i"(X86_MSR_IA32_EFER),
		       [sel_code64] "i"(X86_SYZOS_SEL_CODE),
		       [sel_code32] "i"(X86_SYZOS_SEL_CODE32),
		       [sel_data] "i"(X86_SYZOS_SEL_DATA),
		       [sel_tss1] "i"(X86_SYZOS_SEL_TSS32_1),
		       [idt_vec] "i"(SYZOS_TASK_SWITCH_IDT_VEC),
		       [cr0_pg_mask] "i"((int)~(uint32)X86_CR0_PG),
		       [efer_lme_mask] "i"((int)~(uint32)X86_EFER_LME)
		     : "cc", "memory", "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11");
}

GUEST_CODE static noinline void
guest_handle_task_switch(struct api_call_2* cmd, uint64 cpu_id)
{
	uint64 mode = cmd->args[0];
	uint64 flags = cmd->args[1];
	if (mode > SYZOS_TASK_SWITCH_GATE || cpu_id >= KVM_MAX_VCPU)
		return;

	// Guard against dirty L1 control-register state from prior fuzzed commands.
	uint64 saved_efer = rdmsr(X86_MSR_IA32_EFER);
	uint64 saved_cr0 = read_cr0();
	uint64 saved_cr3 = read_cr3();
	uint64 saved_cr4 = read_cr4();
	if (!(saved_efer & X86_EFER_LMA) || !(saved_cr0 & X86_CR0_PE) || !(saved_cr0 & X86_CR0_PG))
		return;
	if ((saved_cr4 & (X86_CR4_PCIDE | X86_CR4_CET | X86_CR4_VMXE)) ||
	    ((saved_cr0 | saved_cr3 | saved_cr4) >> 32))
		return;

	uint64 page_addr = X86_SYZOS_ADDR_TASK_SWITCH(cpu_id);
	struct syzos_task_switch_page* page = (struct syzos_task_switch_page*)page_addr;
	guest_memset(page, 0, KVM_PAGE_SIZE);

	// 64-bit CS (0x08), flat 32/64-bit DS (0x10), and flat 32-bit CS (0x28).
	// Write GDT/IDT fields explicitly so Clang does not vectorize constant stores into .rodata movaps.
	setup_gdt_entry32(&page->gdt[X86_SYZOS_SEL_CODE >> 3], 0, 0xffff, 0x9a, 0xaf);
	setup_gdt_entry32(&page->gdt[X86_SYZOS_SEL_DATA >> 3], 0, 0xffff, 0x92, 0xcf);
	setup_gdt_entry32(&page->gdt[X86_SYZOS_SEL_CODE32 >> 3], 0, 0xffff, 0x9b, 0xcf);

	uint32 tss1_base = (uint32)(page_addr + __builtin_offsetof(struct syzos_task_switch_page, tss1));
	uint32 tss2_base = (uint32)(page_addr + __builtin_offsetof(struct syzos_task_switch_page, tss2));
	uint16 tss2_limit = (flags & SYZOS_TASK_SWITCH_BAD_LIMIT) ? 0x20 : (sizeof(struct syzos_tss32) - 1);
	uint8 tss2_access = (flags & SYZOS_TASK_SWITCH_NOT_PRESENT) ? 0x09 : 0x89;
	setup_gdt_entry32(&page->gdt[X86_SYZOS_SEL_TSS32_1 >> 3], tss1_base,
			  sizeof(struct syzos_tss32) - 1, 0x89, 0);
	setup_gdt_entry32(&page->gdt[X86_SYZOS_SEL_TSS32_2 >> 3], tss2_base,
			  tss2_limit, tss2_access, 0);

	page->tss1.iomap_base = sizeof(struct syzos_tss32);
	page->tss2.esp = (uint32)(page_addr + __builtin_offsetof(struct syzos_task_switch_page, stack2) +
				  SYZOS_TASK_SWITCH_STACK_SIZE - 16);
	page->tss2.esi = (uint32)page_addr;
	page->tss2.eflags = RFLAGS_1_BIT;
	page->tss2.cs = X86_SYZOS_SEL_CODE32;
	page->tss2.es = X86_SYZOS_SEL_DATA;
	page->tss2.ss = X86_SYZOS_SEL_DATA;
	page->tss2.ds = X86_SYZOS_SEL_DATA;
	page->tss2.fs = X86_SYZOS_SEL_DATA;
	page->tss2.gs = X86_SYZOS_SEL_DATA;
	page->tss2.iomap_base = sizeof(struct syzos_tss32);

	volatile struct syzos_idt_entry32* idt = page->idt;
	for (uint32 i = 0; i < 32; i++) {
		idt[i].selector = X86_SYZOS_SEL_CODE32;
		idt[i].type_attr = 0x8e;
	}

	uint16 target_sel = X86_SYZOS_SEL_TSS32_2;
	if (flags & SYZOS_TASK_SWITCH_BAD_SEL)
		target_sel = SYZOS_TASK_SWITCH_BAD_SELECTOR;
	else if (flags & SYZOS_TASK_SWITCH_BAD_DPL)
		target_sel |= 3;

	if (mode == SYZOS_TASK_SWITCH_GATE) {
		page->idt[SYZOS_TASK_SWITCH_IDT_VEC].selector = target_sel;
		page->idt[SYZOS_TASK_SWITCH_IDT_VEC].type_attr = 0x85; // Present, DPL=0, 32-bit Task Gate.
	}

	page->ctx.saved_cr3 = saved_cr3;
	page->ctx.saved_cr4 = saved_cr4;
	page->ctx.saved_cr0 = saved_cr0;
	page->ctx.saved_efer = saved_efer & ~X86_EFER_LMA;
	page->ctx.gdt32_ptr.limit = sizeof(page->gdt) - 1;
	page->ctx.gdt32_ptr.base = (uint32)page_addr;
	page->ctx.idt32_ptr.limit = sizeof(page->idt) - 1;
	page->ctx.idt32_ptr.base = (uint32)(page_addr + __builtin_offsetof(struct syzos_task_switch_page, idt));
	page->ctx.far_ptr.offset = 0;
	page->ctx.far_ptr.sel = target_sel;
	page->ctx.mode = (uint32)mode;

	task_switch_trampoline(page);

	// Restore L1's 64-bit TSS selector in TR after switching back to the original GDT.
	// Serialize shared X86_SYZOS_ADDR_GDT busy-bit clear + ltr across concurrent L1 vCPUs.
	if (page->ctx.saved_gdtr.base == X86_SYZOS_ADDR_GDT &&
	    page->ctx.saved_gdtr.limit >= X86_SYZOS_SEL_TSS64 + 15) {
		volatile struct syzos_globals* globals =
		    (volatile struct syzos_globals*)X86_SYZOS_ADDR_GLOBALS;
		unused_lock_acquire(globals);
		volatile uint8* tss64_desc =
		    (volatile uint8*)(X86_SYZOS_ADDR_GDT + X86_SYZOS_SEL_TSS64);
		// Clear the busy bit (bit 1 of access byte at +5) before reloading TR.
		tss64_desc[5] = 0x89;
		uint16 tss64_sel = X86_SYZOS_SEL_TSS64;
		asm volatile("ltr %w0" : : "r"(tss64_sel) : "memory");
		unused_lock_release(globals);
	}
}

#endif // EXECUTOR_COMMON_KVM_AMD64_SYZOS_H
