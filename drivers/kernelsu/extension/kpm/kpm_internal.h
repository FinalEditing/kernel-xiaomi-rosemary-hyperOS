/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_KPM_INTERNAL_H
#define __KSU_KPM_INTERNAL_H

/*
 * Native Linux 4.14 ARM64 KPM (Kernel Patch Module) Runtime.
 *
 * Implements the KernelPatch v0.14.0 + SukiSU KPM ABI natively in-kernel
 * without requiring kpimg/kptools boot.img patching or exposing APatch
 * supercalls.
 */

/* Assembly-visible offset into struct kpm_hook_chain */
#define KPM_CHAIN_ARGNO_OFF 0

#ifndef __ASSEMBLY__

#include <linux/types.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/stddef.h>

/* KernelPatch v0.14.0 compatibility version constants */
#define KPM_KP_VERSION_MAJOR 0
#define KPM_KP_VERSION_MINOR 14
#define KPM_KP_VERSION_PATCH 0
#define KPM_KP_VERSION_CODE \
	((KPM_KP_VERSION_MAJOR << 16) | (KPM_KP_VERSION_MINOR << 8) | KPM_KP_VERSION_PATCH)
#define KPM_KP_VERSION_STR "0.14.0"

/* Hook error codes (negative for both != 0 and < 0 compatibility) */
typedef int32_t kpm_hook_err_t;
#define KPM_HOOK_NO_ERR          0
#define KPM_HOOK_BAD_ADDRESS    -4095
#define KPM_HOOK_DUPLICATED     -4094
#define KPM_HOOK_NO_MEM         -4093
#define KPM_HOOK_BAD_RELO       -4092
#define KPM_HOOK_TRANSIT_NO_MEM -4091
#define KPM_HOOK_CHAIN_FULL     -4090
#define KPM_HOOK_INPUT_NULL     -4089
#define KPM_HOOK_BAD_ARGNO      -4088
#define KPM_HOOK_NOT_HOOK       -4087

#define KPM_HOOK_MAX_ARGS       12
#define KPM_HOOK_CHAIN_MAX      16

/*
 * Exact binary layout matching KernelPatch v0.14.0 hook_local_t and
 * hook_fargs0_t..hook_fargs12_t:
 *   +0x00: void *chain
 *   +0x08: int32_t skip_origin (+ 4-byte pad)
 *   +0x10: hook_local_t local (8 x u64 = 64 bytes -> 0x10..0x4f)
 *   +0x50: u64 ret
 *   +0x58: u64 args[12] (arg0..arg11)
 */
struct kpm_hook_local {
	union {
		struct {
			u64 data0;
			u64 data1;
			u64 data2;
			u64 data3;
			u64 data4;
			u64 data5;
			u64 data6;
			u64 data7;
		};
		u64 data[8];
	};
};

struct kpm_hook_fargs {
	void *chain;
	int32_t skip_origin;
	int32_t _pad;
	struct kpm_hook_local local;
	u64 ret;
	u64 args[KPM_HOOK_MAX_ARGS];
};

typedef void (*kpm_chain_cb_t)(void *fargs, void *udata);

struct kpm_hook_item {
	kpm_chain_cb_t before;
	kpm_chain_cb_t after;
	void *udata;
	bool active;
};

struct kpm_hook_chain {
	/* Offset 0 MUST remain argno (read by kpm_transit.S) */
	int32_t argno;
	int32_t is_fp;
	void *target;          /* func addr (inline) or &fp (fp_hook) */
	void *origin_fn;       /* callable original (trampoline or saved fp) */
	void *stub_addr;       /* 32-byte RX trampoline calling kpm_transit_entry */
	struct kpm_hook_item items[KPM_HOOK_CHAIN_MAX];
	struct list_head list;
	struct rcu_head rcu;
};

/* KernelPatch raw hook_t layout for hook_prepare/install/uninstall */
struct kpm_raw_hook {
	u64 func_addr;
	u64 origin_addr;
	u64 replace_addr;
	u64 relo_addr;
	int32_t tramp_insts_num;
	int32_t relo_insts_num;
	u32 origin_insts[4];
	u32 tramp_insts[4];
	u32 relo_insts[32];
};

/* Assembly helpers in kpm_transit.S */
extern void kpm_transit_entry(void);
extern u64 kpm_call_origin_12(void *fn, const u64 *args, int argno);

/* C dispatcher called by kpm_transit.S */
asmlinkage u64 kpm_hook_chain_dispatch(struct kpm_hook_chain *chain,
				       struct kpm_hook_fargs *fargs);

/* Hook engine API (kpm_hook.c) */
kpm_hook_err_t kpm_hook_inline(void *func, void *replace, void **backup);
void kpm_unhook_inline(void *func);
kpm_hook_err_t kpm_hook_prepare(struct kpm_raw_hook *h);
void kpm_hook_install(struct kpm_raw_hook *h);
void kpm_hook_uninstall(struct kpm_raw_hook *h);
kpm_hook_err_t kpm_hook_wrap(void *func, int32_t argno, void *before,
			     void *after, void *udata);
void kpm_hook_unwrap_remove(void *func, void *before, void *after, int remove);
void kpm_hook_unwrap(void *func, void *before, void *after);
kpm_hook_err_t kpm_hook_chain_add(struct kpm_hook_chain *chain, void *before,
				  void *after, void *udata);
void kpm_hook_chain_remove(struct kpm_hook_chain *chain, void *before,
			   void *after);

void kpm_fp_hook(uintptr_t fp_addr, void *replace, void **backup);
void kpm_fp_unhook(uintptr_t fp_addr, void *backup);
kpm_hook_err_t kpm_fp_hook_wrap(uintptr_t fp_addr, int32_t argno, void *before,
				void *after, void *udata);
void kpm_fp_hook_unwrap(uintptr_t fp_addr, void *before, void *after);

int kpm_hotpatch(void *addr, u32 insn);
int kpm_hotpatch_nosync(void *addr, u32 insn);
int kpm_branch_relative(u32 *buf, u64 src_addr, u64 dst_addr);
int kpm_branch_absolute(u32 *buf, u64 addr);
int kpm_ret_absolute(u32 *buf, u64 addr);

uintptr_t kpm_syscalln_addr(int nr, bool is_compat);
kpm_hook_err_t kpm_fp_wrap_syscalln(int nr, int narg, bool is_compat,
				    void *before, void *after, void *udata);
void kpm_fp_unwrap_syscalln(int nr, bool is_compat, void *before, void *after);
kpm_hook_err_t kpm_inline_wrap_syscalln(int nr, int narg, bool is_compat,
					void *before, void *after, void *udata);
void kpm_inline_unwrap_syscalln(int nr, bool is_compat, void *before,
				void *after);
kpm_hook_err_t kpm_hook_syscalln(int nr, int narg, void *before, void *after,
				 void *udata);
void kpm_unhook_syscalln(int nr, void *before, void *after);
kpm_hook_err_t kpm_hook_compat_syscalln(int nr, int narg, void *before,
					void *after, void *udata);
void kpm_unhook_compat_syscalln(int nr, void *before, void *after);

long kpm_raw_syscall0(long nr);
long kpm_raw_syscall1(long nr, long a0);
long kpm_raw_syscall2(long nr, long a0, long a1);
long kpm_raw_syscall3(long nr, long a0, long a1, long a2);
long kpm_raw_syscall4(long nr, long a0, long a1, long a2, long a3);
long kpm_raw_syscall5(long nr, long a0, long a1, long a2, long a3, long a4);
long kpm_raw_syscall6(long nr, long a0, long a1, long a2, long a3, long a4,
		      long a5);

/* KernelPatch v0.14.0 compatibility symbol layer (kp_compat.c) */
void kp_compat_init(void);
unsigned long kp_compat_lookup_symbol(const char *name);
unsigned long kp_compat_lookup_by_suffix(const char *name);

/* ELF64 KPM loader & runtime bridge (kpm_loader.c) */
long kpm_runtime_dispatch(unsigned long op, unsigned long a1, unsigned long a2,
			  unsigned long a3, unsigned long a4);
long kpm_runtime_control1(const char *name, void *a1, void *a2, void *a3);

/* Memory patching helper safe across .text, .rodata (huge pages), and modules */
int kpm_patch_bytes_atomic(void *dst, const void *src, size_t len,
			   bool flush_icache);

#endif /* !__ASSEMBLY__ */
#endif /* __KSU_KPM_INTERNAL_H */
