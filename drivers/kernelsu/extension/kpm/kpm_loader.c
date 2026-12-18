/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Native Linux 4.14 ARM64 ELF64 KPM (Kernel Patch Module) Loader & Runtime.
 *
 * Loads standard KernelPatch / SukiSU .kpm relocatable ELF64 AArch64 objects
 * directly inside the kernel with:
 *   - Strict bounds validation of ELF headers, section headers, and symtab
 *   - 3-region page-aligned layout (RX / RO / RW) under CONFIG_STRICT_MODULE_RWX
 *   - Automatic PLT veneers for out-of-range CALL26/JUMP26 (KASLR / vmalloc)
 *   - Complete AArch64 SHT_RELA relocation support + SHN_COMMON + GOT fallback
 *   - Dual-style symbol linking (KP SDK DATA pointers + direct CALL26 functions)
 *   - Full SUKISU_KPM_* runtime dispatch (PROBE, LOAD, LOAD_EVENT, UNLOAD,
 *     NUM, LIST, INFO, CONTROL, VERSION)
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/elf.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/rcupdate.h>
#include <linux/moduleloader.h>
#include <linux/set_memory.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <asm/cacheflush.h>
#include <asm/elf.h>
#include <asm/insn.h>

#include "compat/kernel_compat.h"
#include "infra/symbol_resolver.h"
#include "uapi/extension.h"
#include "bridge.h"
#include "compact.h"
#include "kpm_internal.h"

#define KPM_MAX_FILE_SIZE    (16UL * 1024 * 1024)
#define KPM_MAX_SECTIONS     4096
#define KPM_PLT_ENTRY_SIZE   16
#define KPM_GOT_ENTRY_SIZE   8

#ifndef R_AARCH64_ADR_GOT_PAGE
#define R_AARCH64_ADR_GOT_PAGE    311
#endif
#ifndef R_AARCH64_LD64_GOT_LO12_NC
#define R_AARCH64_LD64_GOT_LO12_NC 312
#endif

typedef long (*kpm_init_fn_t)(const char *args, const char *event, void *reserved);
typedef long (*kpm_exit_fn_t)(void *reserved);
typedef long (*kpm_ctl0_fn_t)(const char *args, char __user *out_msg, int outlen);
typedef long (*kpm_ctl1_fn_t)(void *a1, void *a2, void *a3);

struct kpm_module {
	struct list_head list;
	char name[64];
	char version[64];
	char license[64];
	char author[64];
	char description[256];
	char args[256];

	void *mem;
	size_t total_size;
	size_t rx_size;
	size_t ro_size;
	size_t rw_size;

	kpm_init_fn_t init_fn;
	kpm_exit_fn_t exit_fn;
	kpm_ctl0_fn_t ctl0_fn;
	kpm_ctl1_fn_t ctl1_fn;
};

static DEFINE_MUTEX(kpm_mod_lock);
static LIST_HEAD(kpm_mod_list);

/* --------------------------------------------------------------------------
 * File reader helper
 * -------------------------------------------------------------------------- */

static int kpm_read_file(const char *path, void **out_buf, size_t *out_size)
{
	struct file *fp;
	struct inode *inode;
	loff_t i_size;
	loff_t pos = 0;
	u8 *buf;
	ssize_t n;

	if (!path || !path[0])
		return -EINVAL;

	fp = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(fp))
		return PTR_ERR(fp);

	inode = file_inode(fp);
	if (!S_ISREG(inode->i_mode)) {
		filp_close(fp, NULL);
		return -EINVAL;
	}

	i_size = i_size_read(inode);
	if (i_size < (loff_t)sizeof(Elf64_Ehdr) || i_size > (loff_t)KPM_MAX_FILE_SIZE) {
		filp_close(fp, NULL);
		return -ENOEXEC;
	}

	buf = vmalloc((size_t)i_size);
	if (!buf) {
		filp_close(fp, NULL);
		return -ENOMEM;
	}

	while (pos < i_size) {
		n = ksu_kernel_read_compat(fp, buf + pos, (size_t)(i_size - pos), &pos);
		if (n < 0) {
			vfree(buf);
			filp_close(fp, NULL);
			return (int)n;
		}
		if (n == 0)
			break;
	}

	filp_close(fp, NULL);
	if (pos != i_size) {
		vfree(buf);
		return -EIO;
	}

	*out_buf = buf;
	*out_size = (size_t)i_size;
	return 0;
}

/* --------------------------------------------------------------------------
 * .kpm.info key=value parser
 * -------------------------------------------------------------------------- */

static void kpm_parse_info(struct kpm_module *mod, const char *data, size_t size)
{
	size_t pos = 0;

	while (pos < size) {
		size_t start, len;
		const char *eq;
		char key[32];
		size_t klen;

		while (pos < size && data[pos] == '\0')
			pos++;
		if (pos >= size)
			break;

		start = pos;
		while (pos < size && data[pos] != '\0')
			pos++;
		len = pos - start;

		eq = memchr(data + start, '=', len);
		if (!eq)
			continue;

		klen = (size_t)(eq - (data + start));
		if (klen == 0 || klen >= sizeof(key))
			continue;

		memcpy(key, data + start, klen);
		key[klen] = '\0';

		{
			const char *val = eq + 1;
			size_t vlen = len - klen - 1;
			char *dst = NULL;
			size_t dst_sz = 0;

			if (strcmp(key, "name") == 0) {
				dst = mod->name;
				dst_sz = sizeof(mod->name);
			} else if (strcmp(key, "version") == 0) {
				dst = mod->version;
				dst_sz = sizeof(mod->version);
			} else if (strcmp(key, "license") == 0) {
				dst = mod->license;
				dst_sz = sizeof(mod->license);
			} else if (strcmp(key, "author") == 0) {
				dst = mod->author;
				dst_sz = sizeof(mod->author);
			} else if (strcmp(key, "description") == 0) {
				dst = mod->description;
				dst_sz = sizeof(mod->description);
			}

			if (dst && dst_sz > 1) {
				size_t cp = min_t(size_t, vlen, dst_sz - 1);

				memcpy(dst, val, cp);
				dst[cp] = '\0';
			}
		}
	}
}

/* --------------------------------------------------------------------------
 * AArch64 Relocation Engine + PLT/GOT Emission
 * -------------------------------------------------------------------------- */

enum kpm_reloc_op {
	KPM_RELOC_NONE,
	KPM_RELOC_ABS,
	KPM_RELOC_PREL,
	KPM_RELOC_PAGE,
};

struct kpm_plt_state {
	u8 *base;
	u32 used;
	u32 max;
};

struct kpm_got_state {
	u64 *base;
	u32 used;
	u32 max;
};

static u64 kpm_do_reloc(enum kpm_reloc_op op, void *place, u64 val)
{
	switch (op) {
	case KPM_RELOC_ABS:
		return val;
	case KPM_RELOC_PREL:
		return val - (u64)place;
	case KPM_RELOC_PAGE:
		return (val & ~0xFFFULL) - ((u64)place & ~0xFFFULL);
	case KPM_RELOC_NONE:
	default:
		return 0;
	}
}

static int kpm_reloc_data(enum kpm_reloc_op op, void *place, u64 val, int bits)
{
	s64 sval = (s64)kpm_do_reloc(op, place, val);

	switch (bits) {
	case 16:
		*(s16 *)place = (s16)sval;
		if (sval < S16_MIN || sval > U16_MAX)
			return -ERANGE;
		break;
	case 32:
		*(s32 *)place = (s32)sval;
		if (sval < S32_MIN || sval > U32_MAX)
			return -ERANGE;
		break;
	case 64:
		*(s64 *)place = sval;
		break;
	default:
		return -EINVAL;
	}
	return 0;
}

static int kpm_reloc_movw(enum kpm_reloc_op op, __le32 *place, u64 val,
			  int lsb, bool is_signed)
{
	u64 imm;
	s64 sval = (s64)kpm_do_reloc(op, place, val);
	u32 insn = le32_to_cpu(*place);

	imm = (u64)sval >> lsb;
	if (is_signed) {
		insn &= ~(3U << 29);
		if (sval >= 0) {
			insn |= (2U << 29); /* MOVZ */
		} else {
			imm = ~imm;         /* MOVN */
		}
	}

	insn = aarch64_insn_encode_immediate(AARCH64_INSN_IMM_16, insn, imm);
	*place = cpu_to_le32(insn);

	if (imm > U16_MAX)
		return -ERANGE;
	return 0;
}

static int kpm_reloc_imm(enum kpm_reloc_op op, __le32 *place, u64 val,
			 int lsb, int len, enum aarch64_insn_imm_type imm_type)
{
	u64 imm, imm_mask;
	s64 sval;
	u32 insn = le32_to_cpu(*place);

	sval = (s64)kpm_do_reloc(op, place, val);
	sval >>= lsb;

	imm_mask = (BIT_ULL(lsb + len) - 1) >> lsb;
	imm = (u64)sval & imm_mask;

	insn = aarch64_insn_encode_immediate(imm_type, insn, imm);
	*place = cpu_to_le32(insn);

	sval = (s64)((u64)sval & ~(imm_mask >> 1)) >> (len - 1);
	if ((u64)(sval + 1) >= 2)
		return -ERANGE;

	return 0;
}

static u64 kpm_emit_plt(struct kpm_plt_state *plt, u64 target)
{
	u32 i;
	u32 *slot;

	for (i = 0; i < plt->used; i++) {
		u32 *e = (u32 *)(plt->base + (size_t)i * KPM_PLT_ENTRY_SIZE);
		u64 existing = ((u64)e[3] << 32) | (u64)e[2];

		if (existing == target)
			return (u64)e;
	}

	if (plt->used >= plt->max)
		return 0;

	slot = (u32 *)(plt->base + (size_t)plt->used * KPM_PLT_ENTRY_SIZE);
	plt->used++;
	/* ldr x16, #8; br x16; .quad target */
	kpm_branch_absolute(slot, target);
	return (u64)slot;
}

static u64 kpm_emit_got(struct kpm_got_state *got, u64 target)
{
	u32 i;

	for (i = 0; i < got->used; i++) {
		if (got->base[i] == target)
			return (u64)&got->base[i];
	}
	if (got->used >= got->max)
		return 0;

	got->base[got->used] = target;
	return (u64)&got->base[got->used++];
}

/*
 * Dual-style symbol helper: KP SDK declares printk / kallsyms_lookup_name /
 * kallsyms_on_each_symbol as DATA function pointers, whereas plain C modules
 * may invoke them via direct BL (R_AARCH64_CALL26 / JUMP26). If a CALL26/JUMP26
 * targets one of these pointer wrappers, dereference to the actual function.
 */
static bool kpm_is_dual_ptr_sym(const char *name)
{
	if (!name)
		return false;
	return strcmp(name, "printk") == 0 ||
	       strcmp(name, "kallsyms_lookup_name") == 0 ||
	       strcmp(name, "kallsyms_on_each_symbol") == 0;
}

static int kpm_apply_rela_section(const Elf64_Shdr *sechdrs,
				  const Elf64_Shdr *relsec,
				  const Elf64_Sym *syms,
				  u32 num_syms,
				  const char *strtab,
				  size_t strtab_sz,
				  const u64 *sym_addrs,
				  const u64 *sec_addrs,
				  struct kpm_plt_state *plt,
				  struct kpm_got_state *got,
				  const char *mod_name)
{
	u32 target_sec = relsec->sh_info;
	const Elf64_Rela *relas;
	size_t count, i;
	u64 target_base;
	size_t target_size;

	if (!sec_addrs[target_sec])
		return 0;

	target_base = sec_addrs[target_sec];
	target_size = (size_t)sechdrs[target_sec].sh_size;
	relas = (const Elf64_Rela *)relsec->sh_addr;
	count = (size_t)(relsec->sh_size / sizeof(Elf64_Rela));

	for (i = 0; i < count; i++) {
		u32 sym_idx = ELF64_R_SYM(relas[i].r_info);
		u32 rtype = ELF64_R_TYPE(relas[i].r_info);
		u64 off = relas[i].r_offset;
		void *loc;
		u64 val;
		int ovf = 0;
		bool check_ovf = true;
		const char *sym_name = NULL;

		if (sym_idx >= num_syms)
			return -ENOEXEC;
		if (off + 4 > target_size)
			return -ENOEXEC;

		loc = (void *)(uintptr_t)(target_base + off);
		val = sym_addrs[sym_idx] + (u64)relas[i].r_addend;

		if (syms[sym_idx].st_name < strtab_sz)
			sym_name = strtab + syms[sym_idx].st_name;

		switch (rtype) {
		case R_ARM_NONE:
		case R_AARCH64_NONE:
			ovf = 0;
			break;

		case R_AARCH64_ABS64:
			if (off + 8 > target_size)
				return -ENOEXEC;
			check_ovf = false;
			ovf = kpm_reloc_data(KPM_RELOC_ABS, loc, val, 64);
			break;
		case R_AARCH64_ABS32:
			ovf = kpm_reloc_data(KPM_RELOC_ABS, loc, val, 32);
			break;
		case R_AARCH64_ABS16:
			ovf = kpm_reloc_data(KPM_RELOC_ABS, loc, val, 16);
			break;
		case R_AARCH64_PREL64:
			if (off + 8 > target_size)
				return -ENOEXEC;
			check_ovf = false;
			ovf = kpm_reloc_data(KPM_RELOC_PREL, loc, val, 64);
			break;
		case R_AARCH64_PREL32:
			ovf = kpm_reloc_data(KPM_RELOC_PREL, loc, val, 32);
			break;
		case R_AARCH64_PREL16:
			ovf = kpm_reloc_data(KPM_RELOC_PREL, loc, val, 16);
			break;

		case R_AARCH64_MOVW_UABS_G0_NC:
			check_ovf = false;
			fallthrough;
		case R_AARCH64_MOVW_UABS_G0:
			ovf = kpm_reloc_movw(KPM_RELOC_ABS, loc, val, 0, false);
			break;
		case R_AARCH64_MOVW_UABS_G1_NC:
			check_ovf = false;
			fallthrough;
		case R_AARCH64_MOVW_UABS_G1:
			ovf = kpm_reloc_movw(KPM_RELOC_ABS, loc, val, 16, false);
			break;
		case R_AARCH64_MOVW_UABS_G2_NC:
			check_ovf = false;
			fallthrough;
		case R_AARCH64_MOVW_UABS_G2:
			ovf = kpm_reloc_movw(KPM_RELOC_ABS, loc, val, 32, false);
			break;
		case R_AARCH64_MOVW_UABS_G3:
			check_ovf = false;
			ovf = kpm_reloc_movw(KPM_RELOC_ABS, loc, val, 48, false);
			break;

		case R_AARCH64_MOVW_SABS_G0:
			ovf = kpm_reloc_movw(KPM_RELOC_ABS, loc, val, 0, true);
			break;
		case R_AARCH64_MOVW_SABS_G1:
			ovf = kpm_reloc_movw(KPM_RELOC_ABS, loc, val, 16, true);
			break;
		case R_AARCH64_MOVW_SABS_G2:
			ovf = kpm_reloc_movw(KPM_RELOC_ABS, loc, val, 32, true);
			break;

		case R_AARCH64_MOVW_PREL_G0_NC:
			check_ovf = false;
			ovf = kpm_reloc_movw(KPM_RELOC_PREL, loc, val, 0, false);
			break;
		case R_AARCH64_MOVW_PREL_G0:
			ovf = kpm_reloc_movw(KPM_RELOC_PREL, loc, val, 0, true);
			break;
		case R_AARCH64_MOVW_PREL_G1_NC:
			check_ovf = false;
			ovf = kpm_reloc_movw(KPM_RELOC_PREL, loc, val, 16, false);
			break;
		case R_AARCH64_MOVW_PREL_G1:
			ovf = kpm_reloc_movw(KPM_RELOC_PREL, loc, val, 16, true);
			break;
		case R_AARCH64_MOVW_PREL_G2_NC:
			check_ovf = false;
			ovf = kpm_reloc_movw(KPM_RELOC_PREL, loc, val, 32, false);
			break;
		case R_AARCH64_MOVW_PREL_G2:
			ovf = kpm_reloc_movw(KPM_RELOC_PREL, loc, val, 32, true);
			break;
		case R_AARCH64_MOVW_PREL_G3:
			check_ovf = false;
			ovf = kpm_reloc_movw(KPM_RELOC_PREL, loc, val, 48, true);
			break;

		case R_AARCH64_LD_PREL_LO19:
			ovf = kpm_reloc_imm(KPM_RELOC_PREL, loc, val, 2, 19,
					    AARCH64_INSN_IMM_19);
			break;
		case R_AARCH64_ADR_PREL_LO21:
			ovf = kpm_reloc_imm(KPM_RELOC_PREL, loc, val, 0, 21,
					    AARCH64_INSN_IMM_ADR);
			break;
		case R_AARCH64_ADR_PREL_PG_HI21_NC:
			check_ovf = false;
			fallthrough;
		case R_AARCH64_ADR_PREL_PG_HI21:
			ovf = kpm_reloc_imm(KPM_RELOC_PAGE, loc, val, 12, 21,
					    AARCH64_INSN_IMM_ADR);
			break;
		case R_AARCH64_ADD_ABS_LO12_NC:
		case R_AARCH64_LDST8_ABS_LO12_NC:
			check_ovf = false;
			ovf = kpm_reloc_imm(KPM_RELOC_ABS, loc, val, 0, 12,
					    AARCH64_INSN_IMM_12);
			break;
		case R_AARCH64_LDST16_ABS_LO12_NC:
			check_ovf = false;
			ovf = kpm_reloc_imm(KPM_RELOC_ABS, loc, val, 1, 11,
					    AARCH64_INSN_IMM_12);
			break;
		case R_AARCH64_LDST32_ABS_LO12_NC:
			check_ovf = false;
			ovf = kpm_reloc_imm(KPM_RELOC_ABS, loc, val, 2, 10,
					    AARCH64_INSN_IMM_12);
			break;
		case R_AARCH64_LDST64_ABS_LO12_NC:
			check_ovf = false;
			ovf = kpm_reloc_imm(KPM_RELOC_ABS, loc, val, 3, 9,
					    AARCH64_INSN_IMM_12);
			break;
		case R_AARCH64_LDST128_ABS_LO12_NC:
			check_ovf = false;
			ovf = kpm_reloc_imm(KPM_RELOC_ABS, loc, val, 4, 8,
					    AARCH64_INSN_IMM_12);
			break;
		case R_AARCH64_TSTBR14:
			ovf = kpm_reloc_imm(KPM_RELOC_PREL, loc, val, 2, 14,
					    AARCH64_INSN_IMM_14);
			break;
		case R_AARCH64_CONDBR19:
			ovf = kpm_reloc_imm(KPM_RELOC_PREL, loc, val, 2, 19,
					    AARCH64_INSN_IMM_19);
			break;

		case R_AARCH64_ADR_GOT_PAGE: {
			u64 slot = kpm_emit_got(got, val);

			if (!slot)
				return -ENOMEM;
			ovf = kpm_reloc_imm(KPM_RELOC_PAGE, loc, slot, 12, 21,
					    AARCH64_INSN_IMM_ADR);
			break;
		}
		case R_AARCH64_LD64_GOT_LO12_NC: {
			u64 slot = kpm_emit_got(got, val);

			if (!slot)
				return -ENOMEM;
			check_ovf = false;
			ovf = kpm_reloc_imm(KPM_RELOC_ABS, loc, slot, 3, 9,
					    AARCH64_INSN_IMM_12);
			break;
		}

		case R_AARCH64_JUMP26:
		case R_AARCH64_CALL26:
			/* Support direct BL calls to KP dual-pointer symbols */
			if (syms[sym_idx].st_shndx == SHN_UNDEF &&
			    relas[i].r_addend == 0 &&
			    kpm_is_dual_ptr_sym(sym_name) &&
			    val) {
				u64 fn_addr = *(u64 *)(uintptr_t)val;

				if (fn_addr)
					val = fn_addr;
			}
			ovf = kpm_reloc_imm(KPM_RELOC_PREL, loc, val, 2, 26,
					    AARCH64_INSN_IMM_26);
			if (ovf == -ERANGE) {
				u64 plt_addr = kpm_emit_plt(plt, val);

				if (!plt_addr)
					return -ENOMEM;
				ovf = kpm_reloc_imm(KPM_RELOC_PREL, loc, plt_addr,
						    2, 26, AARCH64_INSN_IMM_26);
			}
			break;

		default:
			pr_err("kpm: %s: unsupported AArch64 reloc %u\n",
			       mod_name, rtype);
			return -ENOEXEC;
		}

		if (check_ovf && ovf == -ERANGE) {
			pr_err("kpm: %s: reloc %u overflow (sym=%s val=0x%llx)\n",
			       mod_name, rtype, sym_name ? sym_name : "?", val);
			return -ENOEXEC;
		}
	}

	return 0;
}

/* --------------------------------------------------------------------------
 * Memory cleanup & section entry extraction helpers
 * -------------------------------------------------------------------------- */

static void kpm_free_module_mem(struct kpm_module *mod)
{
	if (!mod || !mod->mem)
		return;

	if (mod->total_size) {
		set_memory_rw((unsigned long)mod->mem,
			      (int)(mod->total_size >> PAGE_SHIFT));
		set_memory_nx((unsigned long)mod->mem,
			      (int)(mod->total_size >> PAGE_SHIFT));
	}
	module_memfree(mod->mem);
	mod->mem = NULL;
}

static void *kpm_extract_entry(const Elf64_Shdr *shdr, u64 sec_addr)
{
	if (!sec_addr || !shdr->sh_size)
		return NULL;
	if (shdr->sh_flags & SHF_EXECINSTR)
		return (void *)(uintptr_t)sec_addr;
	if (shdr->sh_size < sizeof(void *))
		return NULL;
	return *(void **)(uintptr_t)sec_addr;
}

static struct kpm_module *kpm_find_module_locked(const char *name)
{
	struct kpm_module *mod;

	list_for_each_entry(mod, &kpm_mod_list, list) {
		if (strcmp(mod->name, name) == 0)
			return mod;
	}
	return NULL;
}

/* --------------------------------------------------------------------------
 * Load / Unload / Info / List / Control
 * -------------------------------------------------------------------------- */

static long kpm_load_module(const char *path, const char *args,
			    const char *event)
{
	void *file_buf = NULL;
	size_t file_size = 0;
	const Elf64_Ehdr *ehdr;
	Elf64_Shdr *sechdrs = NULL;
	const char *shstrtab;
	size_t shstrtab_sz;
	int symtab_idx = -1, strtab_idx = -1;
	int info_idx = -1, init_idx = -1, exit_idx = -1, ctl0_idx = -1, ctl1_idx = -1;
	const Elf64_Sym *syms;
	const char *strtab;
	size_t strtab_sz;
	u32 num_syms, i;
	u64 *sec_addrs = NULL;
	u64 *sym_addrs = NULL;
	size_t rx_off = 0, ro_off = 0, rw_off = 0;
	size_t rx_size, ro_size, rw_size, total_size;
	u32 plt_count = 0, got_count = 0;
	size_t plt_off = 0, got_off = 0;
	struct kpm_plt_state plt = { 0 };
	struct kpm_got_state got = { 0 };
	struct kpm_module *mod = NULL;
	long rc;

	kp_compat_init();

	rc = kpm_read_file(path, &file_buf, &file_size);
	if (rc)
		return rc;

	ehdr = (const Elf64_Ehdr *)file_buf;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr->e_ident[EI_DATA] != ELFDATA2LSB ||
	    ehdr->e_type != ET_REL ||
	    ehdr->e_machine != EM_AARCH64 ||
	    ehdr->e_shentsize != sizeof(Elf64_Shdr) ||
	    ehdr->e_shnum == 0 || ehdr->e_shnum > KPM_MAX_SECTIONS ||
	    ehdr->e_shstrndx >= ehdr->e_shnum) {
		rc = -ENOEXEC;
		goto out_file;
	}

	if (ehdr->e_shoff > file_size ||
	    (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > file_size - ehdr->e_shoff) {
		rc = -ENOEXEC;
		goto out_file;
	}

	sechdrs = vmalloc((size_t)ehdr->e_shnum * sizeof(Elf64_Shdr));
	sec_addrs = vzalloc((size_t)ehdr->e_shnum * sizeof(u64));
	if (!sechdrs || !sec_addrs) {
		rc = -ENOMEM;
		goto out_sechdrs;
	}
	memcpy(sechdrs, (u8 *)file_buf + ehdr->e_shoff,
	       (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr));

	/* Validate every section's file bounds and locate key tables */
	for (i = 0; i < ehdr->e_shnum; i++) {
		if (sechdrs[i].sh_type != SHT_NOBITS) {
			if (sechdrs[i].sh_offset > file_size ||
			    sechdrs[i].sh_size > file_size - sechdrs[i].sh_offset) {
				rc = -ENOEXEC;
				goto out_sechdrs;
			}
			sechdrs[i].sh_addr = (Elf64_Addr)((u8 *)file_buf + sechdrs[i].sh_offset);
		}
		if (sechdrs[i].sh_type == SHT_SYMTAB)
			symtab_idx = (int)i;
	}

	shstrtab = (const char *)(uintptr_t)sechdrs[ehdr->e_shstrndx].sh_addr;
	shstrtab_sz = (size_t)sechdrs[ehdr->e_shstrndx].sh_size;
	if (!shstrtab || shstrtab_sz == 0 || shstrtab[shstrtab_sz - 1] != '\0') {
		rc = -ENOEXEC;
		goto out_sechdrs;
	}

	if (symtab_idx < 0 || sechdrs[symtab_idx].sh_link >= ehdr->e_shnum) {
		rc = -ENOEXEC;
		goto out_sechdrs;
	}
	strtab_idx = (int)sechdrs[symtab_idx].sh_link;
	if (sechdrs[strtab_idx].sh_type != SHT_STRTAB) {
		rc = -ENOEXEC;
		goto out_sechdrs;
	}

	syms = (const Elf64_Sym *)(uintptr_t)sechdrs[symtab_idx].sh_addr;
	num_syms = (u32)(sechdrs[symtab_idx].sh_size / sizeof(Elf64_Sym));
	strtab = (const char *)(uintptr_t)sechdrs[strtab_idx].sh_addr;
	strtab_sz = (size_t)sechdrs[strtab_idx].sh_size;
	if (!syms || !strtab || strtab_sz == 0) {
		rc = -ENOEXEC;
		goto out_sechdrs;
	}

	/* Locate .kpm.* sections */
	for (i = 1; i < ehdr->e_shnum; i++) {
		const char *sname;

		if (sechdrs[i].sh_name >= shstrtab_sz)
			continue;
		sname = shstrtab + sechdrs[i].sh_name;
		if (strcmp(sname, ".kpm.info") == 0)
			info_idx = (int)i;
		else if (strcmp(sname, ".kpm.init") == 0)
			init_idx = (int)i;
		else if (strcmp(sname, ".kpm.exit") == 0)
			exit_idx = (int)i;
		else if (strcmp(sname, ".kpm.ctl0") == 0)
			ctl0_idx = (int)i;
		else if (strcmp(sname, ".kpm.ctl1") == 0)
			ctl1_idx = (int)i;
	}

	if (info_idx < 0 || init_idx < 0) {
		pr_err("kpm: missing .kpm.info or .kpm.init in %s\n", path);
		rc = -ENOEXEC;
		goto out_sechdrs;
	}

	/* Ensure special .kpm.* sections are allocated even if SHF_ALLOC was omitted */
	sechdrs[init_idx].sh_flags |= SHF_ALLOC;
	if (exit_idx >= 0)
		sechdrs[exit_idx].sh_flags |= SHF_ALLOC;
	if (ctl0_idx >= 0)
		sechdrs[ctl0_idx].sh_flags |= SHF_ALLOC;
	if (ctl1_idx >= 0)
		sechdrs[ctl1_idx].sh_flags |= SHF_ALLOC;

	mod = kzalloc(sizeof(*mod), GFP_KERNEL);
	if (!mod) {
		rc = -ENOMEM;
		goto out_sechdrs;
	}

	kpm_parse_info(mod, (const char *)(uintptr_t)sechdrs[info_idx].sh_addr,
		       (size_t)sechdrs[info_idx].sh_size);
	if (!mod->name[0]) {
		pr_err("kpm: .kpm.info has no name in %s\n", path);
		rc = -EINVAL;
		goto out_mod;
	}
	if (args && args[0])
		strlcpy(mod->args, args, sizeof(mod->args));

	/* Check duplicate module name before allocating runtime memory */
	mutex_lock(&kpm_mod_lock);
	if (kpm_find_module_locked(mod->name)) {
		mutex_unlock(&kpm_mod_lock);
		rc = -EEXIST;
		goto out_mod;
	}
	mutex_unlock(&kpm_mod_lock);

	/* Count worst-case PLT and GOT entries across all RELA sections */
	for (i = 1; i < ehdr->e_shnum; i++) {
		const Elf64_Rela *relas;
		size_t nrel, j;

		if (sechdrs[i].sh_type != SHT_RELA)
			continue;
		if (sechdrs[i].sh_info >= ehdr->e_shnum ||
		    !(sechdrs[sechdrs[i].sh_info].sh_flags & SHF_ALLOC))
			continue;
		relas = (const Elf64_Rela *)(uintptr_t)sechdrs[i].sh_addr;
		nrel = (size_t)(sechdrs[i].sh_size / sizeof(Elf64_Rela));
		for (j = 0; j < nrel; j++) {
			u32 rtype = ELF64_R_TYPE(relas[j].r_info);

			if (rtype == R_AARCH64_CALL26 || rtype == R_AARCH64_JUMP26)
				plt_count++;
			else if (rtype == R_AARCH64_ADR_GOT_PAGE ||
				 rtype == R_AARCH64_LD64_GOT_LO12_NC)
				got_count++;
		}
	}

	/* Pass 1: Compute 3-region (RX / RO / RW) layout offsets */
	for (i = 1; i < ehdr->e_shnum; i++) {
		size_t align = (size_t)sechdrs[i].sh_addralign;
		size_t sz = (size_t)sechdrs[i].sh_size;

		if (!(sechdrs[i].sh_flags & SHF_ALLOC) || sz == 0)
			continue;
		if (align < 8)
			align = 8;

		if (sechdrs[i].sh_flags & SHF_EXECINSTR) {
			rx_off = ALIGN(rx_off, align);
			sec_addrs[i] = rx_off;
			rx_off += sz;
		} else if (sechdrs[i].sh_flags & SHF_WRITE) {
			rw_off = ALIGN(rw_off, align);
			sec_addrs[i] = rw_off;
			rw_off += sz;
		} else {
			ro_off = ALIGN(ro_off, align);
			sec_addrs[i] = ro_off;
			ro_off += sz;
		}
	}

	/* Reserve PLT veneers at end of RX, GOT at end of RO, SHN_COMMON at end of RW */
	rx_off = ALIGN(rx_off, 8);
	plt_off = rx_off;
	rx_off += (size_t)plt_count * KPM_PLT_ENTRY_SIZE;

	ro_off = ALIGN(ro_off, 8);
	got_off = ro_off;
	ro_off += (size_t)got_count * KPM_GOT_ENTRY_SIZE;

	sym_addrs = vzalloc((size_t)num_syms * sizeof(u64));
	if (!sym_addrs) {
		rc = -ENOMEM;
		goto out_mod;
	}

	for (i = 1; i < num_syms; i++) {
		if (syms[i].st_shndx == SHN_COMMON && syms[i].st_size > 0) {
			size_t align = (size_t)syms[i].st_value;

			if (align < 8)
				align = 8;
			rw_off = ALIGN(rw_off, align);
			sym_addrs[i] = rw_off; /* temporary offset into RW */
			rw_off += (size_t)syms[i].st_size;
		}
	}

	rx_size = PAGE_ALIGN(rx_off);
	ro_size = PAGE_ALIGN(ro_off);
	rw_size = PAGE_ALIGN(rw_off);
	total_size = rx_size + ro_size + rw_size;
	if (total_size == 0 || total_size > KPM_MAX_FILE_SIZE) {
		rc = -ENOEXEC;
		goto out_syms;
	}

	mod->mem = module_alloc(total_size);
	if (!mod->mem) {
		rc = -ENOMEM;
		goto out_syms;
	}
	memset(mod->mem, 0, total_size);
	mod->total_size = total_size;
	mod->rx_size = rx_size;
	mod->ro_size = ro_size;
	mod->rw_size = rw_size;

	/* Pass 2: Materialize absolute section addresses & copy PROGBITS data */
	for (i = 1; i < ehdr->e_shnum; i++) {
		u64 base;

		if (!(sechdrs[i].sh_flags & SHF_ALLOC) || sechdrs[i].sh_size == 0)
			continue;

		if (sechdrs[i].sh_flags & SHF_EXECINSTR)
			base = (u64)(uintptr_t)mod->mem;
		else if (sechdrs[i].sh_flags & SHF_WRITE)
			base = (u64)(uintptr_t)mod->mem + rx_size + ro_size;
		else
			base = (u64)(uintptr_t)mod->mem + rx_size;

		sec_addrs[i] += base;
		if (sechdrs[i].sh_type != SHT_NOBITS) {
			memcpy((void *)(uintptr_t)sec_addrs[i],
			       (const void *)(uintptr_t)sechdrs[i].sh_addr,
			       (size_t)sechdrs[i].sh_size);
		}
	}

	plt.base = (u8 *)mod->mem + plt_off;
	plt.max = plt_count;
	got.base = (u64 *)((u8 *)mod->mem + rx_size + got_off);
	got.max = got_count;

	/* Pass 3: Resolve all ELF symbols */
	for (i = 1; i < num_syms; i++) {
		u16 shndx = syms[i].st_shndx;

		if (shndx == SHN_ABS) {
			sym_addrs[i] = syms[i].st_value;
		} else if (shndx == SHN_COMMON) {
			if (syms[i].st_size > 0)
				sym_addrs[i] += (u64)(uintptr_t)mod->mem + rx_size + ro_size;
		} else if (shndx == SHN_UNDEF) {
			const char *sname;
			unsigned long addr;

			if (syms[i].st_name >= strtab_sz) {
				rc = -ENOEXEC;
				goto out_mem;
			}
			sname = strtab + syms[i].st_name;
			if (!sname[0])
				continue;

			addr = sukisu_compact_find_symbol(sname);
			if (!addr && ELF64_ST_BIND(syms[i].st_info) != STB_WEAK) {
				pr_err("kpm: %s: unresolved symbol '%s'\n",
				       mod->name, sname);
				rc = -ENOENT;
				goto out_mem;
			}
			sym_addrs[i] = (u64)addr;
		} else if (shndx < ehdr->e_shnum) {
			if (sec_addrs[shndx])
				sym_addrs[i] = sec_addrs[shndx] + syms[i].st_value;
		}
	}

	/* Pass 4: Apply all SHT_RELA relocations */
	for (i = 1; i < ehdr->e_shnum; i++) {
		if (sechdrs[i].sh_type != SHT_RELA)
			continue;
		if (sechdrs[i].sh_info >= ehdr->e_shnum) {
			rc = -ENOEXEC;
			goto out_mem;
		}
		rc = kpm_apply_rela_section(sechdrs, &sechdrs[i], syms, num_syms,
					    strtab, strtab_sz, sym_addrs, sec_addrs,
					    &plt, &got, mod->name);
		if (rc)
			goto out_mem;
	}

	/* Extract module entry points after relocations have resolved pointers */
	mod->init_fn = (kpm_init_fn_t)kpm_extract_entry(&sechdrs[init_idx],
							sec_addrs[init_idx]);
	if (!mod->init_fn) {
		pr_err("kpm: %s: null .kpm.init entry\n", mod->name);
		rc = -ENOEXEC;
		goto out_mem;
	}
	if (exit_idx >= 0)
		mod->exit_fn = (kpm_exit_fn_t)kpm_extract_entry(&sechdrs[exit_idx],
								sec_addrs[exit_idx]);
	if (ctl0_idx >= 0)
		mod->ctl0_fn = (kpm_ctl0_fn_t)kpm_extract_entry(&sechdrs[ctl0_idx],
								sec_addrs[ctl0_idx]);
	if (ctl1_idx >= 0)
		mod->ctl1_fn = (kpm_ctl1_fn_t)kpm_extract_entry(&sechdrs[ctl1_idx],
								sec_addrs[ctl1_idx]);

	/* Apply strict W^X page permissions and flush icache */
	if (rx_size) {
		unsigned long rx_addr = (unsigned long)mod->mem;

		flush_icache_range(rx_addr, rx_addr + rx_size);
		set_memory_ro(rx_addr, (int)(rx_size >> PAGE_SHIFT));
		set_memory_x(rx_addr, (int)(rx_size >> PAGE_SHIFT));
	}
	if (ro_size) {
		unsigned long ro_addr = (unsigned long)mod->mem + rx_size;

		set_memory_ro(ro_addr, (int)(ro_size >> PAGE_SHIFT));
		set_memory_nx(ro_addr, (int)(ro_size >> PAGE_SHIFT));
	}
	if (rw_size) {
		unsigned long rw_addr = (unsigned long)mod->mem + rx_size + ro_size;

		set_memory_rw(rw_addr, (int)(rw_size >> PAGE_SHIFT));
		set_memory_nx(rw_addr, (int)(rw_size >> PAGE_SHIFT));
	}

	/* Release temporary ELF loading buffers before executing init() */
	vfree(sym_addrs);
	vfree(sec_addrs);
	vfree(sechdrs);
	vfree(file_buf);
	sym_addrs = NULL;
	sec_addrs = NULL;
	sechdrs = NULL;
	file_buf = NULL;

	/* Invoke KPM_INIT(args, event, NULL) */
	rc = mod->init_fn(mod->args, (event && event[0]) ? event : "load-file", NULL);
	if (rc != 0) {
		pr_err("kpm: %s: init failed (%ld)\n", mod->name, rc);
		synchronize_rcu();
		kpm_free_module_mem(mod);
		kfree(mod);
		return rc;
	}

	mutex_lock(&kpm_mod_lock);
	if (kpm_find_module_locked(mod->name)) {
		mutex_unlock(&kpm_mod_lock);
		if (mod->exit_fn)
			mod->exit_fn(NULL);
		synchronize_rcu();
		kpm_free_module_mem(mod);
		kfree(mod);
		return -EEXIST;
	}
	list_add_tail(&mod->list, &kpm_mod_list);
	mutex_unlock(&kpm_mod_lock);

	pr_info("kpm: loaded '%s' v%s (rx=%zu ro=%zu rw=%zu plt=%u)\n",
		mod->name, mod->version[0] ? mod->version : "?",
		mod->rx_size, mod->ro_size, mod->rw_size, plt.used);
	return 0;

out_mem:
	kpm_free_module_mem(mod);
out_syms:
	vfree(sym_addrs);
out_mod:
	kfree(mod);
out_sechdrs:
	vfree(sec_addrs);
	vfree(sechdrs);
out_file:
	vfree(file_buf);
	return rc;
}

static long __nocfi kpm_unload_module(const char *name)
{
	struct kpm_module *mod;
	long rc = 0;

	if (!name || !name[0])
		return -EINVAL;

	mutex_lock(&kpm_mod_lock);
	mod = kpm_find_module_locked(name);
	if (!mod) {
		mutex_unlock(&kpm_mod_lock);
		return -ENOENT;
	}
	list_del(&mod->list);
	mutex_unlock(&kpm_mod_lock);

	if (mod->exit_fn)
		rc = mod->exit_fn(NULL);

	synchronize_rcu();
	kpm_free_module_mem(mod);
	pr_info("kpm: unloaded '%s' (rc=%ld)\n", mod->name, rc);
	kfree(mod);
	return rc;
}

static long kpm_count_modules(void)
{
	struct kpm_module *mod;
	long count = 0;

	mutex_lock(&kpm_mod_lock);
	list_for_each_entry(mod, &kpm_mod_list, list)
		count++;
	mutex_unlock(&kpm_mod_lock);
	return count;
}

static long kpm_list_modules(char *buf, size_t size)
{
	struct kpm_module *mod;
	size_t pos = 0;

	if (!buf || size == 0)
		return -EINVAL;

	buf[0] = '\0';
	mutex_lock(&kpm_mod_lock);
	list_for_each_entry(mod, &kpm_mod_list, list) {
		pos += scnprintf(buf + pos, size - pos, "%s%s",
				 pos ? "\n" : "", mod->name);
		if (pos + 1 >= size)
			break;
	}
	mutex_unlock(&kpm_mod_lock);
	return (long)pos;
}

static long kpm_get_info(const char *name, char *buf, size_t size)
{
	struct kpm_module *mod;
	long len;

	if (!name || !name[0] || !buf || size == 0)
		return -EINVAL;

	mutex_lock(&kpm_mod_lock);
	mod = kpm_find_module_locked(name);
	if (!mod) {
		mutex_unlock(&kpm_mod_lock);
		return -ENOENT;
	}
	len = (long)scnprintf(buf, size,
			      "name=%s\nversion=%s\nlicense=%s\nauthor=%s\ndescription=%s\nargs=%s",
			      mod->name, mod->version, mod->license,
			      mod->author, mod->description, mod->args);
	mutex_unlock(&kpm_mod_lock);
	return len;
}

static long __nocfi kpm_control0(const char *name, const char *args,
				 char __user *out_msg, int outlen)
{
	struct kpm_module *mod;
	kpm_ctl0_fn_t fn;

	if (!name || !name[0])
		return -EINVAL;

	mutex_lock(&kpm_mod_lock);
	mod = kpm_find_module_locked(name);
	if (!mod) {
		mutex_unlock(&kpm_mod_lock);
		return -ENOENT;
	}
	fn = mod->ctl0_fn;
	mutex_unlock(&kpm_mod_lock);

	if (!fn)
		return -EOPNOTSUPP;

	return fn(args ? args : "", out_msg, outlen);
}

long __nocfi kpm_runtime_control1(const char *name, void *a1, void *a2, void *a3)
{
	struct kpm_module *mod;
	kpm_ctl1_fn_t fn;

	if (!name || !name[0])
		return -EINVAL;

	mutex_lock(&kpm_mod_lock);
	mod = kpm_find_module_locked(name);
	if (!mod) {
		mutex_unlock(&kpm_mod_lock);
		return -ENOENT;
	}
	fn = mod->ctl1_fn;
	mutex_unlock(&kpm_mod_lock);

	if (!fn)
		return -EOPNOTSUPP;

	return fn(a1, a2, a3);
}

/* --------------------------------------------------------------------------
 * Native Runtime Bridge Dispatcher (replaces kpimg __arm64_sys_truncate)
 * -------------------------------------------------------------------------- */

long kpm_runtime_dispatch(unsigned long op, unsigned long a1, unsigned long a2,
			  unsigned long a3, unsigned long a4)
{
	if (op == SUKISU_KPM_PROBE) {
		kp_compat_init();
		return SUKISU_KPM_ABI_VERSION;
	}
	if (op == SUKISU_KPM_LOAD)
		return kpm_load_module((const char *)a1, (const char *)a2, NULL);
	if (op == SUKISU_KPM_LOAD_EVENT)
		return kpm_load_module((const char *)a1, (const char *)a2,
				       (const char *)a3);
	if (op == SUKISU_KPM_UNLOAD)
		return kpm_unload_module((const char *)a1);
	if (op == SUKISU_KPM_NUM)
		return kpm_count_modules();
	if (op == SUKISU_KPM_LIST)
		return kpm_list_modules((char *)a1, (size_t)a2);
	if (op == SUKISU_KPM_INFO)
		return kpm_get_info((const char *)a1, (char *)a2, (size_t)a3);
	if (op == SUKISU_KPM_CONTROL)
		return kpm_control0((const char *)a1, (const char *)a2,
				    (char __user *)a3, (int)a4);
	if (op == SUKISU_KPM_VERSION) {
		if (!a1 || !a2)
			return -EINVAL;
		return (long)scnprintf((char *)a1, (size_t)a2, "%s",
				       KPM_KP_VERSION_STR);
	}
	return -EOPNOTSUPP;
}
