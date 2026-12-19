/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Native Linux 4.14 ARM64 KPM Hook Engine.
 *
 * Provides KernelPatch v0.14.0 compatible:
 *   - Inline hooks (hook / unhook / hook_prepare / hook_install / hook_uninstall)
 *   - Wrapped hook chains (hook_wrap / hook_unwrap_remove / hook_chain_add/remove)
 *   - Function-pointer hooks (fp_hook / fp_unhook / fp_hook_wrap / fp_hook_unwrap)
 *   - Syscall table hooks (hook_syscalln / hook_compat_syscalln / raw_syscall0..6)
 *   - Low-level patch helpers (hotpatch / hotpatch_nosync / branch_relative / ...)
 *
 * Uses phys_from_virt() + FIX_TEXT_POKE0 + stop_machine() so patching works
 * uniformly across kernel .text, huge-page .rodata (sys_call_table), and
 * module_alloc() memory under CONFIG_STRICT_KERNEL_RWX=y & CONFIG_STRICT_MODULE_RWX=y.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/rcupdate.h>
#include <linux/stop_machine.h>
#include <linux/moduleloader.h>
#include <linux/set_memory.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/version.h>
#include <linux/errno.h>
#include <linux/bug.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm/insn.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>

#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "kpm_internal.h"

#define KPM_TRAMP_SLOT_SIZE   256
#define KPM_TRAMP_SLOTS_PAGE  (PAGE_SIZE / KPM_TRAMP_SLOT_SIZE)
#define KPM_NOP_INSN          0xD503201FU

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0) || defined(KSU_COMPAT_HAS_COPY_FROM_KERNEL_NOFAULT)
#define kpm_kernel_read(dst, src, sz)   copy_from_kernel_nofault((dst), (src), (sz))
#else
#define kpm_kernel_read(dst, src, sz)   probe_kernel_read((dst), (src), (sz))
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0) || defined(KSU_COMPAT_HAS_COPY_TO_KERNEL_NOFAULT)
#define kpm_kernel_write(dst, src, sz)  copy_to_kernel_nofault((dst), (src), (sz))
#else
#define kpm_kernel_write(dst, src, sz)  probe_kernel_write((dst), (src), (sz))
#endif

struct kpm_tramp_page {
	void *base;
	unsigned long bitmap;
	struct list_head list;
};

struct kpm_inline_entry {
	void *func;
	void *replace;
	void *relo_buf;        /* RX trampoline slot executing relocated prologue */
	u32 orig_insns[4];
	int patch_cnt;         /* 1 (B rel26) or 4 (LDR+BR+quad) */
	struct list_head list;
};

static DEFINE_MUTEX(kpm_hook_lock);
static DEFINE_RAW_SPINLOCK(kpm_poke_lock);
static LIST_HEAD(kpm_tramp_pages);
static LIST_HEAD(kpm_inline_list);
static LIST_HEAD(kpm_chain_list);

/* --------------------------------------------------------------------------
 * Atomic & fixmap memory patching (page-boundary and huge-page .rodata safe)
 * -------------------------------------------------------------------------- */

struct kpm_patch_ctx {
	void *dst;
	const void *src;
	size_t len;
	bool flush_icache;
	atomic_t cpu_count;
};

static int kpm_write_via_fixmap(void *dst, const void *src, size_t len,
				bool flush_icache)
{
	unsigned long cur = (unsigned long)dst;
	unsigned long end = cur + len;
	const u8 *s = (const u8 *)src;
	int ret = 0;

	while (cur < end) {
		unsigned long next_page = (cur & PAGE_MASK) + PAGE_SIZE;
		size_t chunk = min_t(size_t, end - cur, next_page - cur);
		int phy_err = 0;
		unsigned long phy = phys_from_virt(cur, &phy_err);
		void *map;

		if (phy_err)
			return phy_err;

		map = (void *)set_fixmap_offset(FIX_TEXT_POKE0, phy);
		ret = (int)kpm_kernel_write(map, s, chunk);
		clear_fixmap(FIX_TEXT_POKE0);
		if (ret)
			return ret;

		cur += chunk;
		s += chunk;
	}

	if (flush_icache)
		flush_icache_range((unsigned long)dst, (unsigned long)dst + len);
	else
		__flush_dcache_area(dst, len);

	return 0;
}

static int kpm_patch_stop_cb(void *arg)
{
	struct kpm_patch_ctx *ctx = arg;
	int ret = 0;

	if (atomic_inc_return(&ctx->cpu_count) == num_online_cpus()) {
		ret = kpm_write_via_fixmap(ctx->dst, ctx->src, ctx->len,
					   ctx->flush_icache);
		atomic_inc(&ctx->cpu_count);
	} else {
		while (atomic_read(&ctx->cpu_count) <= num_online_cpus())
			cpu_relax();
		isb();
	}

	return ret;
}

int kpm_patch_bytes_atomic(void *dst, const void *src, size_t len,
			   bool flush_icache)
{
	struct kpm_patch_ctx ctx = {
		.dst = dst,
		.src = src,
		.len = len,
		.flush_icache = flush_icache,
		.cpu_count = ATOMIC_INIT(0),
	};

	if (!dst || !src || !len)
		return -EINVAL;

	return stop_machine(kpm_patch_stop_cb, &ctx, cpu_online_mask);
}

int kpm_hotpatch_nosync(void *addr, u32 insn)
{
	unsigned long flags;
	__le32 val = cpu_to_le32(insn);
	int ret;

	if (!addr || ((unsigned long)addr & 3))
		return -EINVAL;

	raw_spin_lock_irqsave(&kpm_poke_lock, flags);
	ret = kpm_write_via_fixmap(addr, &val, sizeof(val), true);
	raw_spin_unlock_irqrestore(&kpm_poke_lock, flags);
	return ret;
}

int kpm_hotpatch(void *addr, u32 insn)
{
	__le32 val = cpu_to_le32(insn);

	if (!addr || ((unsigned long)addr & 3))
		return -EINVAL;

	return kpm_patch_bytes_atomic(addr, &val, sizeof(val), true);
}

/* --------------------------------------------------------------------------
 * Permanent R-X Trampoline Pool (never W+X; populated via FIX_TEXT_POKE0)
 * -------------------------------------------------------------------------- */

static void *kpm_tramp_alloc_locked(void)
{
	struct kpm_tramp_page *pg;
	int bit;

	list_for_each_entry(pg, &kpm_tramp_pages, list) {
		bit = find_first_zero_bit(&pg->bitmap, KPM_TRAMP_SLOTS_PAGE);
		if (bit < KPM_TRAMP_SLOTS_PAGE) {
			__set_bit(bit, &pg->bitmap);
			return (u8 *)pg->base + bit * KPM_TRAMP_SLOT_SIZE;
		}
	}

	pg = kzalloc(sizeof(*pg), GFP_KERNEL);
	if (!pg)
		return NULL;

	pg->base = module_alloc(PAGE_SIZE);
	if (!pg->base) {
		kfree(pg);
		return NULL;
	}

	memset(pg->base, 0, PAGE_SIZE);
	flush_icache_range((unsigned long)pg->base,
			   (unsigned long)pg->base + PAGE_SIZE);
	set_memory_ro((unsigned long)pg->base, 1);
	set_memory_x((unsigned long)pg->base, 1);

	__set_bit(0, &pg->bitmap);
	list_add(&pg->list, &kpm_tramp_pages);
	return pg->base;
}

static void kpm_tramp_free_locked(void *slot)
{
	struct kpm_tramp_page *pg;

	if (!slot)
		return;

	list_for_each_entry(pg, &kpm_tramp_pages, list) {
		unsigned long base = (unsigned long)pg->base;
		unsigned long addr = (unsigned long)slot;

		if (addr >= base && addr < base + PAGE_SIZE) {
			int bit = (addr - base) / KPM_TRAMP_SLOT_SIZE;

			__clear_bit(bit, &pg->bitmap);
			return;
		}
	}
}

static int kpm_write_rx_slot(void *slot, const void *buf, size_t len)
{
	unsigned long flags;
	int ret;

	if (len > KPM_TRAMP_SLOT_SIZE)
		return -ENOSPC;

	raw_spin_lock_irqsave(&kpm_poke_lock, flags);
	ret = kpm_write_via_fixmap(slot, buf, len, true);
	raw_spin_unlock_irqrestore(&kpm_poke_lock, flags);
	return ret;
}

/* --------------------------------------------------------------------------
 * AArch64 Instruction Encoding & Prologue Relocation
 * -------------------------------------------------------------------------- */

static inline s64 kpm_sign_extend(u64 val, int bits)
{
	return (s64)(val << (64 - bits)) >> (64 - bits);
}

static inline bool kpm_in_b26_range(u64 src, u64 dst)
{
	s64 diff = (s64)(dst - src);

	return !(diff & 3) && diff >= -(1LL << 27) && diff < (1LL << 27);
}

static inline u32 kpm_encode_b(u64 src, u64 dst, bool link)
{
	s64 diff = (s64)(dst - src);
	u32 op = link ? 0x94000000U : 0x14000000U;

	return op | (((u32)(diff >> 2)) & 0x03FFFFFFU);
}

static inline u32 kpm_encode_ldr_lit64(u32 rt, s64 byte_off)
{
	return 0x58000000U | ((((u32)(byte_off >> 2)) & 0x7FFFFU) << 5) | (rt & 31);
}

static inline u32 kpm_encode_br(u32 rn)
{
	return 0xD61F0000U | ((rn & 31) << 5);
}

int kpm_branch_relative(u32 *buf, u64 src_addr, u64 dst_addr)
{
	if (!buf || !kpm_in_b26_range(src_addr, dst_addr))
		return 0;

	buf[0] = kpm_encode_b(src_addr, dst_addr, false);
	return 1;
}

int kpm_branch_absolute(u32 *buf, u64 addr)
{
	if (!buf)
		return 0;

	/* ldr x16, #8; br x16; .quad addr */
	buf[0] = kpm_encode_ldr_lit64(16, 8);
	buf[1] = kpm_encode_br(16);
	buf[2] = (u32)(addr & 0xFFFFFFFFU);
	buf[3] = (u32)(addr >> 32);
	return 4;
}

int kpm_ret_absolute(u32 *buf, u64 addr)
{
	if (!buf)
		return 0;

	/* ldr x16, #8; ret x16; .quad addr */
	buf[0] = kpm_encode_ldr_lit64(16, 8);
	buf[1] = 0xD65F0000U | (16U << 5);
	buf[2] = (u32)(addr & 0xFFFFFFFFU);
	buf[3] = (u32)(addr >> 32);
	return 4;
}

struct kpm_relo_writer {
	u32 *buf;
	u64 base_pc;
	int pos;
	int cap;
};

static int rw_emit32(struct kpm_relo_writer *w, u32 insn)
{
	if (w->pos >= w->cap)
		return KPM_HOOK_NO_MEM;
	w->buf[w->pos++] = insn;
	return 0;
}

static int rw_emit_quad(struct kpm_relo_writer *w, u64 val)
{
	if (w->pos + 2 > w->cap)
		return KPM_HOOK_NO_MEM;
	w->buf[w->pos++] = (u32)(val & 0xFFFFFFFFU);
	w->buf[w->pos++] = (u32)(val >> 32);
	return 0;
}

static inline u64 rw_pc(const struct kpm_relo_writer *w)
{
	return w->base_pc + (u64)w->pos * 4;
}

/* Emit an unconditional jump to target using x16 (or B if in +/-128MB range) */
static int rw_emit_jump(struct kpm_relo_writer *w, u64 target)
{
	u64 ldr_pc, quad_pc;
	int ldr_idx;

	if (kpm_in_b26_range(rw_pc(w), target))
		return rw_emit32(w, kpm_encode_b(rw_pc(w), target, false));

	ldr_idx = w->pos;
	ldr_pc = rw_pc(w);
	if (rw_emit32(w, 0))
		return KPM_HOOK_NO_MEM;
	if (rw_emit32(w, kpm_encode_br(16)))
		return KPM_HOOK_NO_MEM;
	if (rw_pc(w) & 4) {
		if (rw_emit32(w, KPM_NOP_INSN))
			return KPM_HOOK_NO_MEM;
	}
	quad_pc = rw_pc(w);
	if (rw_emit_quad(w, target))
		return KPM_HOOK_NO_MEM;

	w->buf[ldr_idx] = kpm_encode_ldr_lit64(16, (s64)(quad_pc - ldr_pc));
	return 0;
}

/* Load a 64-bit constant into register rd without clobbering any other reg */
static int rw_emit_load_u64(struct kpm_relo_writer *w, u32 rd, u64 val)
{
	u64 ldr_pc, b_pc, quad_pc, after_pc;
	int ldr_idx, b_idx;

	if (rd == 31)
		return rw_emit32(w, KPM_NOP_INSN);

	ldr_idx = w->pos;
	ldr_pc = rw_pc(w);
	if (rw_emit32(w, 0))
		return KPM_HOOK_NO_MEM;
	b_idx = w->pos;
	b_pc = rw_pc(w);
	if (rw_emit32(w, 0))
		return KPM_HOOK_NO_MEM;
	if (rw_pc(w) & 4) {
		if (rw_emit32(w, KPM_NOP_INSN))
			return KPM_HOOK_NO_MEM;
	}
	quad_pc = rw_pc(w);
	if (rw_emit_quad(w, val))
		return KPM_HOOK_NO_MEM;
	after_pc = rw_pc(w);

	w->buf[ldr_idx] = kpm_encode_ldr_lit64(rd, (s64)(quad_pc - ldr_pc));
	w->buf[b_idx] = kpm_encode_b(b_pc, after_pc, false);
	return 0;
}

/* Emit a call (BL) to target; sets x30 to instruction right after sequence */
static int rw_emit_call(struct kpm_relo_writer *w, u64 target)
{
	u64 adr_pc, ldr_pc, quad_pc, after_pc;
	int adr_idx, ldr_idx;
	s64 adr_off;

	if (kpm_in_b26_range(rw_pc(w), target))
		return rw_emit32(w, kpm_encode_b(rw_pc(w), target, true));

	adr_idx = w->pos;
	adr_pc = rw_pc(w);
	if (rw_emit32(w, 0))
		return KPM_HOOK_NO_MEM;
	ldr_idx = w->pos;
	ldr_pc = rw_pc(w);
	if (rw_emit32(w, 0))
		return KPM_HOOK_NO_MEM;
	if (rw_emit32(w, kpm_encode_br(16)))
		return KPM_HOOK_NO_MEM;
	if (rw_pc(w) & 4) {
		if (rw_emit32(w, KPM_NOP_INSN))
			return KPM_HOOK_NO_MEM;
	}
	quad_pc = rw_pc(w);
	if (rw_emit_quad(w, target))
		return KPM_HOOK_NO_MEM;
	after_pc = rw_pc(w);

	adr_off = (s64)(after_pc - adr_pc);
	w->buf[adr_idx] = 0x1000001EU |
			  (((u32)(adr_off & 0x3)) << 29) |
			  ((((u32)(adr_off >> 2)) & 0x7FFFFU) << 5);
	w->buf[ldr_idx] = kpm_encode_ldr_lit64(16, (s64)(quad_pc - ldr_pc));
	return 0;
}

static int kpm_relocate_insn(struct kpm_relo_writer *w, u32 insn, u64 orig_pc)
{
	/* 1. B imm26 / BL imm26 */
	if ((insn & 0x7C000000U) == 0x14000000U) {
		bool is_bl = (insn & 0x80000000U) != 0;
		s64 off = kpm_sign_extend(insn & 0x03FFFFFFU, 26) << 2;
		u64 target = orig_pc + off;

		return is_bl ? rw_emit_call(w, target) : rw_emit_jump(w, target);
	}

	/* 2. B.cond imm19 */
	if ((insn & 0xFF000010U) == 0x54000000U) {
		u32 cond = insn & 0xFU;
		s64 off = kpm_sign_extend((insn >> 5) & 0x7FFFFU, 19) << 2;
		u64 target = orig_pc + off;
		int br_idx;
		u64 br_pc, after_pc;
		s64 skip_off;

		if (cond >= 14)
			return rw_emit_jump(w, target);

		br_idx = w->pos;
		br_pc = rw_pc(w);
		if (rw_emit32(w, 0))
			return KPM_HOOK_NO_MEM;
		if (rw_emit_jump(w, target))
			return KPM_HOOK_NO_MEM;
		after_pc = rw_pc(w);
		skip_off = (s64)(after_pc - br_pc);
		w->buf[br_idx] = 0x54000000U |
				 ((((u32)(skip_off >> 2)) & 0x7FFFFU) << 5) |
				 (cond ^ 1U);
		return 0;
	}

	/* 3. CBZ / CBNZ */
	if ((insn & 0x7E000000U) == 0x34000000U) {
		s64 off = kpm_sign_extend((insn >> 5) & 0x7FFFFU, 19) << 2;
		u64 target = orig_pc + off;
		int br_idx;
		u64 br_pc, after_pc;
		s64 skip_off;

		br_idx = w->pos;
		br_pc = rw_pc(w);
		if (rw_emit32(w, 0))
			return KPM_HOOK_NO_MEM;
		if (rw_emit_jump(w, target))
			return KPM_HOOK_NO_MEM;
		after_pc = rw_pc(w);
		skip_off = (s64)(after_pc - br_pc);
		w->buf[br_idx] = ((insn ^ (1U << 24)) & 0xFF00001FU) |
				 ((((u32)(skip_off >> 2)) & 0x7FFFFU) << 5);
		return 0;
	}

	/* 4. TBZ / TBNZ */
	if ((insn & 0x7E000000U) == 0x36000000U) {
		s64 off = kpm_sign_extend((insn >> 5) & 0x3FFFU, 14) << 2;
		u64 target = orig_pc + off;
		int br_idx;
		u64 br_pc, after_pc;
		s64 skip_off;

		br_idx = w->pos;
		br_pc = rw_pc(w);
		if (rw_emit32(w, 0))
			return KPM_HOOK_NO_MEM;
		if (rw_emit_jump(w, target))
			return KPM_HOOK_NO_MEM;
		after_pc = rw_pc(w);
		skip_off = (s64)(after_pc - br_pc);
		w->buf[br_idx] = ((insn ^ (1U << 24)) & 0xFFF8001FU) |
				 ((((u32)(skip_off >> 2)) & 0x3FFFU) << 5);
		return 0;
	}

	/* 5. ADR / ADRP */
	if ((insn & 0x1F000000U) == 0x10000000U) {
		bool is_adrp = (insn & 0x80000000U) != 0;
		u32 rd = insn & 0x1FU;
		u64 immlo = (insn >> 29) & 0x3U;
		u64 immhi = (insn >> 5) & 0x7FFFFU;
		s64 imm21 = kpm_sign_extend((immhi << 2) | immlo, 21);
		u64 target = is_adrp ? ((orig_pc & ~0xFFFULL) + ((u64)imm21 << 12))
				     : (orig_pc + (u64)imm21);

		return rw_emit_load_u64(w, rd, target);
	}

	/* 6. LDR / LDRSW / PRFM (literal, V=0) */
	if ((insn & 0x3F000000U) == 0x18000000U) {
		u32 opc = (insn >> 30) & 3U;
		u32 rt = insn & 0x1FU;
		s64 off = kpm_sign_extend((insn >> 5) & 0x7FFFFU, 19) << 2;
		u64 target = orig_pc + off;
		u32 deref_insn;
		int ldr_idx, b_idx;
		u64 ldr_pc, b_pc, quad_pc, after_pc;

		if (opc == 3 || rt == 31)
			return rw_emit32(w, KPM_NOP_INSN);

		if (opc == 0)
			deref_insn = 0xB9400000U | (rt << 5) | rt; /* ldr Wt, [Xt] */
		else if (opc == 1)
			deref_insn = 0xF9400000U | (rt << 5) | rt; /* ldr Xt, [Xt] */
		else
			deref_insn = 0xB9800000U | (rt << 5) | rt; /* ldrsw Xt, [Xt] */

		ldr_idx = w->pos;
		ldr_pc = rw_pc(w);
		if (rw_emit32(w, 0))
			return KPM_HOOK_NO_MEM;
		if (rw_emit32(w, deref_insn))
			return KPM_HOOK_NO_MEM;
		b_idx = w->pos;
		b_pc = rw_pc(w);
		if (rw_emit32(w, 0))
			return KPM_HOOK_NO_MEM;
		if (rw_pc(w) & 4) {
			if (rw_emit32(w, KPM_NOP_INSN))
				return KPM_HOOK_NO_MEM;
		}
		quad_pc = rw_pc(w);
		if (rw_emit_quad(w, target))
			return KPM_HOOK_NO_MEM;
		after_pc = rw_pc(w);

		w->buf[ldr_idx] = kpm_encode_ldr_lit64(rt, (s64)(quad_pc - ldr_pc));
		w->buf[b_idx] = kpm_encode_b(b_pc, after_pc, false);
		return 0;
	}

	/* 7. SIMD/FP literal load is unsupported in prologues */
	if ((insn & 0x3F000000U) == 0x1C000000U)
		return KPM_HOOK_BAD_RELO;

	/* 8. Non-PC-relative instruction: copy verbatim */
	return rw_emit32(w, insn);
}

static int kpm_build_relo_tramp(void *func, int patch_cnt, u32 *orig_insns,
				void *relo_slot)
{
	u32 tmp[KPM_TRAMP_SLOT_SIZE / 4];
	struct kpm_relo_writer w = {
		.buf = tmp,
		.base_pc = (u64)relo_slot,
		.pos = 0,
		.cap = KPM_TRAMP_SLOT_SIZE / 4,
	};
	int i, err;

	for (i = 0; i < patch_cnt; i++) {
		u64 orig_pc = (u64)func + (u64)i * 4;

		err = kpm_relocate_insn(&w, orig_insns[i], orig_pc);
		if (err)
			return err;
	}

	err = rw_emit_jump(&w, (u64)func + (u64)patch_cnt * 4);
	if (err)
		return err;

	return kpm_write_rx_slot(relo_slot, tmp, (size_t)w.pos * 4);
}

/* Build a 32-byte RX stub: x16 = chain; x17 = kpm_transit_entry; br x17 */
static int kpm_build_chain_stub(void *stub_slot, struct kpm_hook_chain *chain)
{
	u32 stub[8];
	u64 c_addr = (u64)chain;
	u64 t_addr = (u64)kpm_transit_entry;

	stub[0] = kpm_encode_ldr_lit64(16, 16); /* +0x00 -> +0x10 */
	stub[1] = kpm_encode_ldr_lit64(17, 20); /* +0x04 -> +0x18 */
	stub[2] = kpm_encode_br(17);            /* +0x08 */
	stub[3] = KPM_NOP_INSN;                 /* +0x0C */
	stub[4] = (u32)(c_addr & 0xFFFFFFFFU);  /* +0x10 */
	stub[5] = (u32)(c_addr >> 32);          /* +0x14 */
	stub[6] = (u32)(t_addr & 0xFFFFFFFFU);  /* +0x18 */
	stub[7] = (u32)(t_addr >> 32);          /* +0x1C */

	return kpm_write_rx_slot(stub_slot, stub, sizeof(stub));
}

/* --------------------------------------------------------------------------
 * Inline Hook Core (hook / unhook / hook_prepare / hook_install / uninstall)
 * -------------------------------------------------------------------------- */

static struct kpm_inline_entry *kpm_find_inline_locked(void *func)
{
	struct kpm_inline_entry *e;

	list_for_each_entry(e, &kpm_inline_list, list) {
		if (e->func == func)
			return e;
	}
	return NULL;
}

static kpm_hook_err_t kpm_hook_inline_locked(void *func, void *replace,
					     void **backup)
{
	struct kpm_inline_entry *e;
	u32 patch_insns[4];
	int patch_cnt;
	int i, err;

	if (!func || !replace)
		return KPM_HOOK_INPUT_NULL;
	if (((unsigned long)func & 3) || ((unsigned long)replace & 3))
		return KPM_HOOK_BAD_ADDRESS;
	if (kpm_find_inline_locked(func))
		return KPM_HOOK_DUPLICATED;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return KPM_HOOK_NO_MEM;

	e->func = func;
	e->replace = replace;
	e->relo_buf = kpm_tramp_alloc_locked();
	if (!e->relo_buf) {
		kfree(e);
		return KPM_HOOK_TRANSIT_NO_MEM;
	}

	/* Prefer single 4-byte B instruction when target is within +/-128 MB */
	if (kpm_in_b26_range((u64)func, (u64)replace)) {
		patch_cnt = kpm_branch_relative(patch_insns, (u64)func, (u64)replace);
	} else {
		patch_cnt = kpm_branch_absolute(patch_insns, (u64)replace);
	}
	e->patch_cnt = patch_cnt;

	for (i = 0; i < patch_cnt; i++) {
		if (kpm_kernel_read(&e->orig_insns[i],
				    (u32 *)func + i, sizeof(u32))) {
			kpm_tramp_free_locked(e->relo_buf);
			kfree(e);
			return KPM_HOOK_BAD_ADDRESS;
		}
	}

	err = kpm_build_relo_tramp(func, patch_cnt, e->orig_insns, e->relo_buf);
	if (err) {
		kpm_tramp_free_locked(e->relo_buf);
		kfree(e);
		return err;
	}

	if (backup)
		*backup = e->relo_buf;

	err = kpm_patch_bytes_atomic(func, patch_insns,
				     (size_t)patch_cnt * sizeof(u32), true);
	if (err) {
		kpm_tramp_free_locked(e->relo_buf);
		kfree(e);
		return KPM_HOOK_BAD_ADDRESS;
	}

	list_add(&e->list, &kpm_inline_list);
	return KPM_HOOK_NO_ERR;
}

static void kpm_unhook_inline_locked(void *func)
{
	struct kpm_inline_entry *e;

	e = kpm_find_inline_locked(func);
	if (!e)
		return;

	kpm_patch_bytes_atomic(e->func, e->orig_insns,
			       (size_t)e->patch_cnt * sizeof(u32), true);
	list_del(&e->list);
	synchronize_rcu();
	kpm_tramp_free_locked(e->relo_buf);
	kfree(e);
}

kpm_hook_err_t kpm_hook_inline(void *func, void *replace, void **backup)
{
	kpm_hook_err_t err;

	mutex_lock(&kpm_hook_lock);
	err = kpm_hook_inline_locked(func, replace, backup);
	mutex_unlock(&kpm_hook_lock);
	return err;
}

void kpm_unhook_inline(void *func)
{
	mutex_lock(&kpm_hook_lock);
	kpm_unhook_inline_locked(func);
	mutex_unlock(&kpm_hook_lock);
}

/* Raw hook_t compatibility helpers */
kpm_hook_err_t kpm_hook_prepare(struct kpm_raw_hook *h)
{
	int i;

	if (!h || !h->func_addr || !h->replace_addr)
		return KPM_HOOK_INPUT_NULL;

	if (kpm_in_b26_range(h->func_addr, h->replace_addr))
		h->tramp_insts_num = kpm_branch_relative(h->tramp_insts,
							 h->func_addr,
							 h->replace_addr);
	else
		h->tramp_insts_num = kpm_branch_absolute(h->tramp_insts,
							 h->replace_addr);

	for (i = 0; i < h->tramp_insts_num; i++) {
		if (kpm_kernel_read(&h->origin_insts[i],
				    (u32 *)(uintptr_t)h->func_addr + i,
				    sizeof(u32)))
			return KPM_HOOK_BAD_ADDRESS;
	}

	if (!h->relo_addr) {
		mutex_lock(&kpm_hook_lock);
		h->relo_addr = (u64)kpm_tramp_alloc_locked();
		mutex_unlock(&kpm_hook_lock);
		if (!h->relo_addr)
			return KPM_HOOK_TRANSIT_NO_MEM;
	}

	h->origin_addr = h->func_addr;
	return kpm_build_relo_tramp((void *)(uintptr_t)h->func_addr,
				    h->tramp_insts_num, h->origin_insts,
				    (void *)(uintptr_t)h->relo_addr);
}

void kpm_hook_install(struct kpm_raw_hook *h)
{
	if (!h || !h->func_addr || h->tramp_insts_num <= 0)
		return;
	kpm_patch_bytes_atomic((void *)(uintptr_t)h->func_addr,
			       h->tramp_insts,
			       (size_t)h->tramp_insts_num * sizeof(u32), true);
}

void kpm_hook_uninstall(struct kpm_raw_hook *h)
{
	if (!h || !h->func_addr || h->tramp_insts_num <= 0)
		return;
	kpm_patch_bytes_atomic((void *)(uintptr_t)h->func_addr,
			       h->origin_insts,
			       (size_t)h->tramp_insts_num * sizeof(u32), true);
	synchronize_rcu();
	if (h->relo_addr) {
		mutex_lock(&kpm_hook_lock);
		kpm_tramp_free_locked((void *)(uintptr_t)h->relo_addr);
		mutex_unlock(&kpm_hook_lock);
		h->relo_addr = 0;
	}
}

/* --------------------------------------------------------------------------
 * Function Pointer Hooks (safe for .rodata & huge-page sys_call_table)
 * -------------------------------------------------------------------------- */

void kpm_fp_hook(uintptr_t fp_addr, void *replace, void **backup)
{
	void *orig = NULL;

	if (!fp_addr || !replace)
		return;
	if (kpm_kernel_read(&orig, (void *)fp_addr, sizeof(orig)))
		return;
	if (backup)
		*backup = orig;

	kpm_patch_bytes_atomic((void *)fp_addr, &replace, sizeof(replace), false);
}

void kpm_fp_unhook(uintptr_t fp_addr, void *backup)
{
	if (!fp_addr || !backup)
		return;
	kpm_patch_bytes_atomic((void *)fp_addr, &backup, sizeof(backup), false);
}

/* --------------------------------------------------------------------------
 * Hook Chain Dispatcher & Wrap/Unwrap API
 * -------------------------------------------------------------------------- */

asmlinkage u64 __nocfi kpm_hook_chain_dispatch(struct kpm_hook_chain *chain,
					       struct kpm_hook_fargs *fargs)
{
	struct kpm_hook_item snap[KPM_HOOK_CHAIN_MAX];
	int count = 0;
	int i;
	void *origin_fn;
	int argno;

	/* ABI layout invariants verified at compile time */
	BUILD_BUG_ON(offsetof(struct kpm_hook_chain, argno) != KPM_CHAIN_ARGNO_OFF);
	BUILD_BUG_ON(offsetof(struct kpm_hook_fargs, chain) != 0x00);
	BUILD_BUG_ON(offsetof(struct kpm_hook_fargs, skip_origin) != 0x08);
	BUILD_BUG_ON(offsetof(struct kpm_hook_fargs, local) != 0x10);
	BUILD_BUG_ON(offsetof(struct kpm_hook_fargs, ret) != 0x50);
	BUILD_BUG_ON(offsetof(struct kpm_hook_fargs, args) != 0x58);

	/* Snapshot active chain items under RCU so callbacks & origin can sleep */
	rcu_read_lock();
	origin_fn = READ_ONCE(chain->origin_fn);
	argno = READ_ONCE(chain->argno);
	for (i = 0; i < KPM_HOOK_CHAIN_MAX; i++) {
		if (READ_ONCE(chain->items[i].active)) {
			snap[count].before = READ_ONCE(chain->items[i].before);
			snap[count].after = READ_ONCE(chain->items[i].after);
			snap[count].udata = READ_ONCE(chain->items[i].udata);
			snap[count].active = true;
			count++;
		}
	}
	rcu_read_unlock();

	/* 1. Run before callbacks in registration order */
	for (i = 0; i < count; i++) {
		if (snap[i].before)
			snap[i].before(fargs, snap[i].udata);
	}

	/* 2. Invoke original function unless skip_origin is set */
	if (!fargs->skip_origin && origin_fn)
		fargs->ret = kpm_call_origin_12(origin_fn, fargs->args, argno);

	/* 3. Run after callbacks in reverse order (matching KernelPatch) */
	for (i = count - 1; i >= 0; i--) {
		if (snap[i].after)
			snap[i].after(fargs, snap[i].udata);
	}

	return fargs->ret;
}

static struct kpm_hook_chain *kpm_find_chain_locked(void *target, int is_fp)
{
	struct kpm_hook_chain *c;

	list_for_each_entry(c, &kpm_chain_list, list) {
		if (c->target == target && c->is_fp == is_fp)
			return c;
	}
	return NULL;
}

static int kpm_chain_active_count(struct kpm_hook_chain *chain)
{
	int i, n = 0;

	for (i = 0; i < KPM_HOOK_CHAIN_MAX; i++) {
		if (chain->items[i].active)
			n++;
	}
	return n;
}

kpm_hook_err_t kpm_hook_chain_add(struct kpm_hook_chain *chain, void *before,
				  void *after, void *udata)
{
	int i;

	if (!chain)
		return KPM_HOOK_INPUT_NULL;

	for (i = 0; i < KPM_HOOK_CHAIN_MAX; i++) {
		if (!chain->items[i].active) {
			WRITE_ONCE(chain->items[i].before, (kpm_chain_cb_t)before);
			WRITE_ONCE(chain->items[i].after, (kpm_chain_cb_t)after);
			WRITE_ONCE(chain->items[i].udata, udata);
			smp_wmb();
			WRITE_ONCE(chain->items[i].active, true);
			return KPM_HOOK_NO_ERR;
		}
	}
	return KPM_HOOK_CHAIN_FULL;
}

void kpm_hook_chain_remove(struct kpm_hook_chain *chain, void *before,
			   void *after)
{
	int i;

	if (!chain)
		return;

	for (i = 0; i < KPM_HOOK_CHAIN_MAX; i++) {
		if (chain->items[i].active &&
		    chain->items[i].before == (kpm_chain_cb_t)before &&
		    chain->items[i].after == (kpm_chain_cb_t)after) {
			WRITE_ONCE(chain->items[i].active, false);
			smp_wmb();
			WRITE_ONCE(chain->items[i].before, NULL);
			WRITE_ONCE(chain->items[i].after, NULL);
			WRITE_ONCE(chain->items[i].udata, NULL);
			break;
		}
	}
}

static kpm_hook_err_t kpm_wrap_common(void *target, int is_fp, int32_t argno,
				      void *before, void *after, void *udata)
{
	struct kpm_hook_chain *chain;
	kpm_hook_err_t err;

	if (!target)
		return KPM_HOOK_INPUT_NULL;
	if (argno < 0 || argno > KPM_HOOK_MAX_ARGS)
		return KPM_HOOK_BAD_ARGNO;

	mutex_lock(&kpm_hook_lock);

	chain = kpm_find_chain_locked(target, is_fp);
	if (chain) {
		if (argno > chain->argno)
			WRITE_ONCE(chain->argno, argno);
		err = kpm_hook_chain_add(chain, before, after, udata);
		mutex_unlock(&kpm_hook_lock);
		return err;
	}

	chain = kzalloc(sizeof(*chain), GFP_KERNEL);
	if (!chain) {
		mutex_unlock(&kpm_hook_lock);
		return KPM_HOOK_NO_MEM;
	}

	chain->argno = argno;
	chain->is_fp = is_fp;
	chain->target = target;
	chain->stub_addr = kpm_tramp_alloc_locked();
	if (!chain->stub_addr) {
		kfree(chain);
		mutex_unlock(&kpm_hook_lock);
		return KPM_HOOK_TRANSIT_NO_MEM;
	}

	err = kpm_build_chain_stub(chain->stub_addr, chain);
	if (err) {
		kpm_tramp_free_locked(chain->stub_addr);
		kfree(chain);
		mutex_unlock(&kpm_hook_lock);
		return KPM_HOOK_BAD_ADDRESS;
	}

	kpm_hook_chain_add(chain, before, after, udata);

	if (is_fp) {
		void *orig = NULL;

		if (kpm_kernel_read(&orig, target, sizeof(orig))) {
			kpm_tramp_free_locked(chain->stub_addr);
			kfree(chain);
			mutex_unlock(&kpm_hook_lock);
			return KPM_HOOK_BAD_ADDRESS;
		}
		chain->origin_fn = orig;
		err = kpm_patch_bytes_atomic(target, &chain->stub_addr,
					     sizeof(chain->stub_addr), false);
		if (err) {
			kpm_tramp_free_locked(chain->stub_addr);
			kfree(chain);
			mutex_unlock(&kpm_hook_lock);
			return KPM_HOOK_BAD_ADDRESS;
		}
	} else {
		err = kpm_hook_inline_locked(target, chain->stub_addr,
					     &chain->origin_fn);
		if (err) {
			kpm_tramp_free_locked(chain->stub_addr);
			kfree(chain);
			mutex_unlock(&kpm_hook_lock);
			return err;
		}
	}

	list_add(&chain->list, &kpm_chain_list);
	mutex_unlock(&kpm_hook_lock);
	return KPM_HOOK_NO_ERR;
}

static void kpm_unwrap_common(void *target, int is_fp, void *before,
			      void *after, int remove)
{
	struct kpm_hook_chain *chain;

	if (!target)
		return;

	mutex_lock(&kpm_hook_lock);
	chain = kpm_find_chain_locked(target, is_fp);
	if (!chain) {
		mutex_unlock(&kpm_hook_lock);
		return;
	}

	kpm_hook_chain_remove(chain, before, after);
	synchronize_rcu();

	if (remove && kpm_chain_active_count(chain) == 0) {
		if (is_fp) {
			kpm_patch_bytes_atomic(chain->target, &chain->origin_fn,
					       sizeof(chain->origin_fn), false);
		} else {
			kpm_unhook_inline_locked(chain->target);
		}
		list_del(&chain->list);
		synchronize_rcu();
		kpm_tramp_free_locked(chain->stub_addr);
		kfree(chain);
	}

	mutex_unlock(&kpm_hook_lock);
}

kpm_hook_err_t kpm_hook_wrap(void *func, int32_t argno, void *before,
			     void *after, void *udata)
{
	return kpm_wrap_common(func, 0, argno, before, after, udata);
}

void kpm_hook_unwrap_remove(void *func, void *before, void *after, int remove)
{
	kpm_unwrap_common(func, 0, before, after, remove);
}

void kpm_hook_unwrap(void *func, void *before, void *after)
{
	kpm_unwrap_common(func, 0, before, after, 1);
}

kpm_hook_err_t kpm_fp_hook_wrap(uintptr_t fp_addr, int32_t argno, void *before,
				void *after, void *udata)
{
	return kpm_wrap_common((void *)fp_addr, 1, argno, before, after, udata);
}

void kpm_fp_hook_unwrap(uintptr_t fp_addr, void *before, void *after)
{
	kpm_unwrap_common((void *)fp_addr, 1, before, after, 1);
}

/* --------------------------------------------------------------------------
 * Syscall Table Hooking (4.14 direct args / 4.19+ pt_regs syscall wrapper)
 * -------------------------------------------------------------------------- */

static void **kpm_get_syscall_table(bool is_compat)
{
	static void **native_tbl;
	static void **compat_tbl;

	if (is_compat) {
		if (!compat_tbl)
			compat_tbl = (void **)find_kernel_symbol_exact("compat_sys_call_table");
		return compat_tbl;
	}
	if (!native_tbl)
		native_tbl = (void **)find_kernel_symbol_exact("sys_call_table");
	return native_tbl;
}

static inline int kpm_max_syscalls(bool is_compat)
{
#ifdef CONFIG_COMPAT
	if (is_compat)
		return __NR_compat_syscalls;
#endif
	return __NR_syscalls;
}

uintptr_t kpm_syscalln_addr(int nr, bool is_compat)
{
	void **tbl = kpm_get_syscall_table(is_compat);
	void *fn = NULL;

	if (!tbl || nr < 0 || nr >= kpm_max_syscalls(is_compat))
		return 0;
	if (kpm_kernel_read(&fn, &tbl[nr], sizeof(fn)))
		return 0;
	return (uintptr_t)fn;
}

kpm_hook_err_t kpm_fp_wrap_syscalln(int nr, int narg, bool is_compat,
				    void *before, void *after, void *udata)
{
	void **tbl = kpm_get_syscall_table(is_compat);

	if (!tbl || nr < 0 || nr >= kpm_max_syscalls(is_compat))
		return KPM_HOOK_BAD_ADDRESS;

	return kpm_fp_hook_wrap((uintptr_t)&tbl[nr], narg, before, after, udata);
}

void kpm_fp_unwrap_syscalln(int nr, bool is_compat, void *before, void *after)
{
	void **tbl = kpm_get_syscall_table(is_compat);

	if (!tbl || nr < 0 || nr >= kpm_max_syscalls(is_compat))
		return;

	kpm_fp_hook_unwrap((uintptr_t)&tbl[nr], before, after);
}

kpm_hook_err_t kpm_inline_wrap_syscalln(int nr, int narg, bool is_compat,
					void *before, void *after, void *udata)
{
	uintptr_t addr = kpm_syscalln_addr(nr, is_compat);

	if (!addr)
		return KPM_HOOK_BAD_ADDRESS;

	return kpm_hook_wrap((void *)addr, narg, before, after, udata);
}

void kpm_inline_unwrap_syscalln(int nr, bool is_compat, void *before,
				void *after)
{
	uintptr_t addr = kpm_syscalln_addr(nr, is_compat);

	if (!addr)
		return;

	kpm_hook_unwrap((void *)addr, before, after);
}

kpm_hook_err_t kpm_hook_syscalln(int nr, int narg, void *before, void *after,
				 void *udata)
{
	return kpm_fp_wrap_syscalln(nr, narg, false, before, after, udata);
}

void kpm_unhook_syscalln(int nr, void *before, void *after)
{
	kpm_fp_unwrap_syscalln(nr, false, before, after);
}

kpm_hook_err_t kpm_hook_compat_syscalln(int nr, int narg, void *before,
					void *after, void *udata)
{
	return kpm_fp_wrap_syscalln(nr, narg, true, before, after, udata);
}

void kpm_unhook_compat_syscalln(int nr, void *before, void *after)
{
	kpm_fp_unwrap_syscalln(nr, true, before, after);
}

#ifdef CONFIG_ARCH_HAS_SYSCALL_WRAPPER
typedef long (*kpm_sysfn_regs_t)(const struct pt_regs *regs);

long __nocfi kpm_raw_syscall6(long nr, long a0, long a1, long a2, long a3,
			      long a4, long a5)
{
	uintptr_t addr = kpm_syscalln_addr((int)nr, false);
	struct pt_regs regs = { 0 };

	if (!addr)
		return -ENOSYS;
	regs.regs[0] = (u64)a0;
	regs.regs[1] = (u64)a1;
	regs.regs[2] = (u64)a2;
	regs.regs[3] = (u64)a3;
	regs.regs[4] = (u64)a4;
	regs.regs[5] = (u64)a5;
	regs.regs[8] = (u64)nr;
	return ((kpm_sysfn_regs_t)addr)(&regs);
}
#else
typedef long (*kpm_sysfn6_t)(long, long, long, long, long, long);

long __nocfi kpm_raw_syscall6(long nr, long a0, long a1, long a2, long a3,
			      long a4, long a5)
{
	uintptr_t addr = kpm_syscalln_addr((int)nr, false);

	if (!addr)
		return -ENOSYS;
	return ((kpm_sysfn6_t)addr)(a0, a1, a2, a3, a4, a5);
}
#endif

long kpm_raw_syscall0(long nr)
{
	return kpm_raw_syscall6(nr, 0, 0, 0, 0, 0, 0);
}

long kpm_raw_syscall1(long nr, long a0)
{
	return kpm_raw_syscall6(nr, a0, 0, 0, 0, 0, 0);
}

long kpm_raw_syscall2(long nr, long a0, long a1)
{
	return kpm_raw_syscall6(nr, a0, a1, 0, 0, 0, 0);
}

long kpm_raw_syscall3(long nr, long a0, long a1, long a2)
{
	return kpm_raw_syscall6(nr, a0, a1, a2, 0, 0, 0);
}

long kpm_raw_syscall4(long nr, long a0, long a1, long a2, long a3)
{
	return kpm_raw_syscall6(nr, a0, a1, a2, a3, 0, 0);
}

long kpm_raw_syscall5(long nr, long a0, long a1, long a2, long a3, long a4)
{
	return kpm_raw_syscall6(nr, a0, a1, a2, a3, a4, 0);
}
