/* SPDX-License-Identifier: GPL-2.0 */
/*
 * AArch64 transit trampolines for KPM hook_wrap / fp_hook_wrap.
 *
 * Shadow Call Stack (CONFIG_SHADOW_CALL_STACK) safe:
 *   x18 is never modified here; C callees (kpm_hook_chain_dispatch and the
 *   original kernel function) maintain x18 symmetrically on their own frames.
 *
 * Fully SMP / preemption reentrant: all hook_fargs state lives on the
 * current thread's kernel stack.
 */

#include <linux/linkage.h>
#include "kpm_internal.h"

	.text
	.align 2

/*
 * kpm_transit_entry:
 *   Entered from a per-chain 32-byte RX stub with:
 *     x16 = struct kpm_hook_chain *chain
 *     x0..x7 = original function arguments 0..7
 *     [sp + 0..24] = caller's stack arguments 8..11 (valid only if argno > 8)
 *
 * Stack frame (0xe0 = 224 bytes, 16-byte aligned):
 *   [sp + 0x00] : saved x29, x30
 *   [sp + 0x10] : saved x19, x20
 *   [sp + 0x20] : struct kpm_hook_fargs (184 bytes, 0x20..0xd7)
 *                 +0x00 (0x20): chain
 *                 +0x08 (0x28): skip_origin + pad
 *                 +0x10 (0x30): local.data[0..7] (64 bytes)
 *                 +0x50 (0x70): ret
 *                 +0x58 (0x78): args[0..7]  (64 bytes -> 0x78..0xb7)
 *                 +0x98 (0xb8): args[8..11] (32 bytes -> 0xb8..0xd7)
 *   [sp + 0xd8] : 8-byte alignment pad
 */
ENTRY(kpm_transit_entry)
	sub	sp, sp, #0xe0
	stp	x29, x30, [sp, #0x00]
	mov	x29, sp
	stp	x19, x20, [sp, #0x10]

	/* Capture register arguments x0..x7 */
	stp	x0, x1, [sp, #0x78]
	stp	x2, x3, [sp, #0x88]
	stp	x4, x5, [sp, #0x98]
	stp	x6, x7, [sp, #0xa8]

	/* Initialize fargs header, local storage, ret, and stack-arg slots */
	str	x16, [sp, #0x20]
	str	xzr, [sp, #0x28]
	stp	xzr, xzr, [sp, #0x30]
	stp	xzr, xzr, [sp, #0x40]
	stp	xzr, xzr, [sp, #0x50]
	stp	xzr, xzr, [sp, #0x60]
	str	xzr, [sp, #0x70]
	stp	xzr, xzr, [sp, #0xb8]
	stp	xzr, xzr, [sp, #0xc8]

	/* Copy stack args 8..11 only up to chain->argno */
	ldr	w9, [x16, #KPM_CHAIN_ARGNO_OFF]
	cmp	w9, #8
	b.le	1f
	add	x10, sp, #0xe0
	ldr	x11, [x10, #0x00]
	str	x11, [sp, #0xb8]
	cmp	w9, #9
	b.le	1f
	ldr	x11, [x10, #0x08]
	str	x11, [sp, #0xc0]
	cmp	w9, #10
	b.le	1f
	ldr	x11, [x10, #0x10]
	str	x11, [sp, #0xc8]
	cmp	w9, #11
	b.le	1f
	ldr	x11, [x10, #0x18]
	str	x11, [sp, #0xd0]
1:
	mov	x0, x16
	add	x1, sp, #0x20
	bl	kpm_hook_chain_dispatch

	/* Return fargs.ret in x0 */
	ldr	x0, [sp, #0x70]
	ldp	x19, x20, [sp, #0x10]
	ldp	x29, x30, [sp, #0x00]
	add	sp, sp, #0xe0
	ret
ENDPROC(kpm_transit_entry)

/*
 * u64 kpm_call_origin_12(void *fn, const u64 *args, int argno)
 *   x0 = origin function pointer
 *   x1 = pointer to args[0..11]
 *   w2 = argno
 */
ENTRY(kpm_call_origin_12)
	sub	sp, sp, #48
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32

	mov	x16, x0
	mov	x17, x1

	cmp	w2, #8
	b.le	1f
	ldp	x9, x10, [x17, #64]
	stp	x9, x10, [sp, #0]
	ldp	x11, x12, [x17, #80]
	stp	x11, x12, [sp, #16]
1:
	ldp	x0, x1, [x17, #0]
	ldp	x2, x3, [x17, #16]
	ldp	x4, x5, [x17, #32]
	ldp	x6, x7, [x17, #48]
	blr	x16

	ldp	x29, x30, [sp, #32]
	add	sp, sp, #48
	ret
ENDPROC(kpm_call_origin_12)
