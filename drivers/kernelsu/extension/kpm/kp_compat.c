/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KernelPatch v0.14.0 Symbol & Runtime Compatibility Layer for Linux 4.14.
 *
 * Exports the full KernelPatch symbol table (DATA pointers and FUNC entries
 * matching kpimg v0.14.0 binary ABI), compile-time Linux 4.14 struct offsets,
 * kf_* function pointer table, kstorage key-value store, and ThinLTO-aware
 * kallsyms lookup.
 */

#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/kallsyms.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/random.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/rcupdate.h>
#include <linux/errno.h>
#include <linux/stddef.h>
#include <asm/ptrace.h>
#include <asm/pgtable.h>

#include "compat/kernel_compat.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "compact.h"
#include "super_access.h"
#include "kpm_internal.h"

/* --------------------------------------------------------------------------
 * Exact KernelPatch v0.14.0 kp_symbol_t (48 bytes)
 * -------------------------------------------------------------------------- */

struct kp_symbol_entry {
	char name[32];
	uintptr_t addr;
	u64 hash;
};

/* --------------------------------------------------------------------------
 * Compile-time Linux 4.14 Struct Offsets (matching kpimg v0.14.0 layout)
 * -------------------------------------------------------------------------- */

struct kp_cred_offset {
	s16 usage_offset;
	s16 subscribers_offset;
	s16 magic_offset;
	s16 uid_offset;
	s16 gid_offset;
	s16 suid_offset;
	s16 sgid_offset;
	s16 euid_offset;
	s16 egid_offset;
	s16 fsuid_offset;
	s16 fsgid_offset;
	s16 securebits_offset;
	s16 cap_inheritable_offset;
	s16 cap_permitted_offset;
	s16 cap_effective_offset;
	s16 cap_bset_offset;
	s16 cap_ambient_offset;
	s16 security_offset;
};

struct kp_task_struct_offset {
	s16 pid_offset;
	s16 tgid_offset;
	s16 thread_pid_offset;
	s16 ptracer_cred_offset;
	s16 real_cred_offset;
	s16 cred_offset;
	s16 fs_offset;
	s16 files_offset;
	s16 loginuid_offset;
	s16 sessionid_offset;
	s16 comm_offset;
	s16 seccomp_offset;
	s16 security_offset;
	s16 stack_offset;
	s16 tasks_offset;
	s16 mm_offset;
	s16 active_mm_offset;
};

struct kp_mm_struct_offset {
	s16 mmap_base_offset;
	s16 task_size_offset;
	s16 pgd_offset;
	s16 map_count_offset;
	s16 total_vm_offset;
	s16 locked_vm_offset;
	s16 pinned_vm_offset;
	s16 data_vm_offset;
	s16 exec_vm_offset;
	s16 stack_vm_offset;
	s16 start_code_offset;
	s16 end_code_offset;
	s16 start_data_offset;
	s16 end_data_offset;
	s16 start_brk_offset;
	s16 brk_offset;
	s16 start_stack_offset;
	s16 arg_start_offset;
	s16 arg_end_offset;
	s16 env_start_offset;
	s16 env_end_offset;
};

/* Core KP global DATA variables */
static u32 kp_kver = (u32)LINUX_VERSION_CODE; /* dynamic (4.14–4.19) */
static u32 kp_kpver = KPM_KP_VERSION_CODE;    /* 0x000e00 (0.14.0) */
static u32 kp_endian;                         /* 0 = little-endian */
static int kp_has_syscall_wrapper = IS_ENABLED(CONFIG_ARCH_HAS_SYSCALL_WRAPPER) ? 1 : 0;
static int kp_has_config_compat = IS_ENABLED(CONFIG_COMPAT) ? 1 : 0;
static int kp_thread_info_in_task = IS_ENABLED(CONFIG_THREAD_INFO_IN_TASK) ? 1 : 0;
static int kp_thread_size = THREAD_SIZE;
static int kp_sp_el0_is_current = 1;
static int kp_sp_el0_is_thread_info;
static int kp_stack_in_task_offset = offsetof(struct task_struct, stack);
static int kp_stack_end_offset = 0;
static int kp_task_in_thread_info_offset = 0;
static int kp_kconfig_available;
static void *kp_notify_modules_event;

/* Function pointer DATA variables (matching KP ABI where callers deref pointer) */
static void *kp_printk_ptr = (void *)printk;
static void *kp_kallsyms_lookup_name_ptr;
static void *kp_kallsyms_on_each_symbol_ptr;
static void *kp_kallsyms_on_each_match_symbol_ptr;
static void *kp_sys_call_table_ptr;
static void *kp_compat_sys_call_table_ptr;
static void *kp_syscall_name_table_ptr;
static void *kp_compat_syscall_name_table_ptr;
static void *kp_syscalln_name_addr_ptr;

static struct kp_cred_offset kp_cred_off = {
	.usage_offset           = offsetof(struct cred, usage),
#ifdef CONFIG_DEBUG_CREDENTIALS
	.subscribers_offset     = offsetof(struct cred, subscribers),
	.magic_offset           = offsetof(struct cred, magic),
#else
	.subscribers_offset     = -1,
	.magic_offset           = -1,
#endif
	.uid_offset             = offsetof(struct cred, uid),
	.gid_offset             = offsetof(struct cred, gid),
	.suid_offset            = offsetof(struct cred, suid),
	.sgid_offset            = offsetof(struct cred, sgid),
	.euid_offset            = offsetof(struct cred, euid),
	.egid_offset            = offsetof(struct cred, egid),
	.fsuid_offset           = offsetof(struct cred, fsuid),
	.fsgid_offset           = offsetof(struct cred, fsgid),
	.securebits_offset      = offsetof(struct cred, securebits),
	.cap_inheritable_offset = offsetof(struct cred, cap_inheritable),
	.cap_permitted_offset   = offsetof(struct cred, cap_permitted),
	.cap_effective_offset   = offsetof(struct cred, cap_effective),
	.cap_bset_offset        = offsetof(struct cred, cap_bset),
	.cap_ambient_offset     = offsetof(struct cred, cap_ambient),
#ifdef CONFIG_SECURITY
	.security_offset        = offsetof(struct cred, security),
#else
	.security_offset        = -1,
#endif
};

static struct kp_task_struct_offset kp_task_off = {
	.pid_offset          = offsetof(struct task_struct, pid),
	.tgid_offset         = offsetof(struct task_struct, tgid),
#ifdef KSU_TASK_STRUCT_HAS_THREAD_PID
	.thread_pid_offset   = offsetof(struct task_struct, thread_pid),
#else
	.thread_pid_offset   = offsetof(struct task_struct, pids[PIDTYPE_PID].pid),
#endif
	.ptracer_cred_offset = offsetof(struct task_struct, ptracer_cred),
	.real_cred_offset    = offsetof(struct task_struct, real_cred),
	.cred_offset         = offsetof(struct task_struct, cred),
	.fs_offset           = offsetof(struct task_struct, fs),
	.files_offset        = offsetof(struct task_struct, files),
#ifdef CONFIG_AUDITSYSCALL
	.loginuid_offset     = offsetof(struct task_struct, loginuid),
	.sessionid_offset    = offsetof(struct task_struct, sessionid),
#else
	.loginuid_offset     = -1,
	.sessionid_offset    = -1,
#endif
	.comm_offset         = offsetof(struct task_struct, comm),
#ifdef CONFIG_SECCOMP
	.seccomp_offset      = offsetof(struct task_struct, seccomp),
#else
	.seccomp_offset      = -1,
#endif
#ifdef CONFIG_SECURITY
	.security_offset     = offsetof(struct task_struct, security),
#else
	.security_offset     = -1,
#endif
	.stack_offset        = offsetof(struct task_struct, stack),
	.tasks_offset        = offsetof(struct task_struct, tasks),
	.mm_offset           = offsetof(struct task_struct, mm),
	.active_mm_offset    = offsetof(struct task_struct, active_mm),
};

static struct kp_mm_struct_offset kp_mm_off = {
	.mmap_base_offset   = offsetof(struct mm_struct, mmap_base),
	.task_size_offset   = offsetof(struct mm_struct, task_size),
	.pgd_offset         = offsetof(struct mm_struct, pgd),
	.map_count_offset   = offsetof(struct mm_struct, map_count),
	.total_vm_offset    = offsetof(struct mm_struct, total_vm),
	.locked_vm_offset   = offsetof(struct mm_struct, locked_vm),
	.pinned_vm_offset   = offsetof(struct mm_struct, pinned_vm),
	.data_vm_offset     = offsetof(struct mm_struct, data_vm),
	.exec_vm_offset     = offsetof(struct mm_struct, exec_vm),
	.stack_vm_offset    = offsetof(struct mm_struct, stack_vm),
	.start_code_offset  = offsetof(struct mm_struct, start_code),
	.end_code_offset    = offsetof(struct mm_struct, end_code),
	.start_data_offset  = offsetof(struct mm_struct, start_data),
	.end_data_offset    = offsetof(struct mm_struct, end_data),
	.start_brk_offset   = offsetof(struct mm_struct, start_brk),
	.brk_offset         = offsetof(struct mm_struct, brk),
	.start_stack_offset = offsetof(struct mm_struct, start_stack),
	.arg_start_offset   = offsetof(struct mm_struct, arg_start),
	.arg_end_offset     = offsetof(struct mm_struct, arg_end),
	.env_start_offset   = offsetof(struct mm_struct, env_start),
	.env_end_offset     = offsetof(struct mm_struct, env_end),
};

/* --------------------------------------------------------------------------
 * kf_* Function Pointer Table (resolved at init via kallsyms)
 * -------------------------------------------------------------------------- */

static char *kpm_fallback_strnchrnul(const char *s, size_t count, int c)
{
	while (count-- && *s && *s != (char)c)
		s++;
	return (char *)s;
}

struct kp_kf_slot {
	const char *kp_name;
	const char *kern_name;
	void *fn_ptr;
};

static struct kp_kf_slot kp_kf_table[] = {
	{ "kf_fput",                 "fput",                 NULL },
	{ "kf_d_path",               "d_path",               NULL },
	{ "kf_fget",                 "fget",                 NULL },
	{ "kf_vsscanf",              "vsscanf",              NULL },
	{ "kf_sscanf",               "sscanf",               NULL },
	{ "kf_kvasprintf",           "kvasprintf",           NULL },
	{ "kf_kasprintf",            "kasprintf",            NULL },
	{ "kf_vscnprintf",           "vscnprintf",           NULL },
	{ "kf_scnprintf",            "scnprintf",            NULL },
	{ "kf_vsnprintf",            "vsnprintf",            NULL },
	{ "kf_snprintf",             "snprintf",             NULL },
	{ "kf_vsprintf",             "vsprintf",             NULL },
	{ "kf_sprintf",              "sprintf",              NULL },
	{ "kf_argv_split",           "argv_split",           NULL },
	{ "kf_argv_free",            "argv_free",            NULL },
	{ "kf_kstrtoll",             "kstrtoll",             NULL },
	{ "kf_kstrtoull",            "kstrtoull",            NULL },
	{ "kf_fortify_panic",        "fortify_panic",        NULL },
	{ "kf_strreplace",           "strreplace",           NULL },
	{ "kf_memchr_inv",           "memchr_inv",           NULL },
	{ "kf_memchr",               "memchr",               NULL },
	{ "kf_strnstr",              "strnstr",              NULL },
	{ "kf_strstr",               "strstr",               NULL },
	{ "kf_memscan",              "memscan",              NULL },
	{ "kf_bcmp",                 "bcmp",                 NULL },
	{ "kf_memcmp",               "memcmp",               NULL },
	{ "kf_memmove",              "memmove",              NULL },
	{ "kf_memcpy",               "memcpy",               NULL },
	{ "kf_memset64",             "memset64",             NULL },
	{ "kf_memset32",             "memset32",             NULL },
	{ "kf_memset16",             "memset16",             NULL },
	{ "kf_memset",               "memset",               NULL },
	{ "kf___sysfs_match_string", "__sysfs_match_string", NULL },
	{ "kf_match_string",         "match_string",         NULL },
	{ "kf_sysfs_streq",          "sysfs_streq",          NULL },
	{ "kf_strsep",               "strsep",               NULL },
	{ "kf_strpbrk",              "strpbrk",              NULL },
	{ "kf_strcspn",              "strcspn",              NULL },
	{ "kf_strspn",               "strspn",               NULL },
	{ "kf_strnlen",              "strnlen",              NULL },
	{ "kf_strlen",               "strlen",               NULL },
	{ "kf_strim",                "strim",                NULL },
	{ "kf_skip_spaces",          "skip_spaces",          NULL },
	{ "kf_strnchr",              "strnchr",              NULL },
	{ "kf_strrchr",              "strrchr",              NULL },
	{ "kf_strnchrnul",           "strnchrnul",           kpm_fallback_strnchrnul },
	{ "kf_strchrnul",            "strchrnul",            NULL },
	{ "kf_strchr",               "strchr",               NULL },
	{ "kf_strncmp",              "strncmp",              NULL },
	{ "kf_strcmp",               "strcmp",               NULL },
	{ "kf_strlcat",              "strlcat",              NULL },
	{ "kf_strncat",              "strncat",              NULL },
	{ "kf_strcat",               "strcat",               NULL },
	{ "kf_stpcpy",               "stpcpy",               NULL },
	{ "kf_strscpy_pad",          "strscpy_pad",          NULL },
	{ "kf_strscpy",              "strscpy",              NULL },
	{ "kf_strlcpy",              "strlcpy",              NULL },
	{ "kf_strncpy",              "strncpy",              NULL },
	{ "kf_strcpy",               "strcpy",               NULL },
	{ "kf_strcasecmp",           "strcasecmp",           NULL },
	{ "kf_strncasecmp",          "strncasecmp",          NULL },
};

/* --------------------------------------------------------------------------
 * ThinLTO-aware kallsyms lookup & page-table helpers
 * -------------------------------------------------------------------------- */

struct kpm_suffix_ctx {
	const char *target;
	size_t target_len;
	unsigned long addr;
};

static int kpm_suffix_match_cb(void *data, const char *name,
			       struct module *mod, unsigned long addr)
{
	struct kpm_suffix_ctx *ctx = data;
	const char *dot;
	size_t base_len;

	if (mod || !name || !addr)
		return 0;

	if (strcmp(name, ctx->target) == 0) {
		ctx->addr = addr;
		return 1;
	}

	/* Match ThinLTO ".llvm.<hash>" or ".cfi_jt" / "$" suffixed symbols */
	dot = strchr(name, '.');
	if (!dot)
		dot = strchr(name, '$');
	if (dot) {
		base_len = (size_t)(dot - name);
		if (base_len == ctx->target_len &&
		    strncmp(name, ctx->target, base_len) == 0) {
			ctx->addr = addr;
			return 1;
		}
	}

	return 0;
}

unsigned long kp_compat_lookup_by_suffix(const char *name)
{
	unsigned long addr;
	struct kpm_suffix_ctx ctx;
	int (*on_each)(int (*)(void *, const char *, struct module *, unsigned long),
		       void *);

	if (!name || !name[0])
		return 0;

	addr = find_kernel_symbol_exact(name);
	if (addr)
		return addr;

	on_each = kp_kallsyms_on_each_symbol_ptr;
	if (!on_each)
		on_each = (void *)find_kernel_symbol_exact("kallsyms_on_each_symbol");
	if (!on_each)
		return 0;

	ctx.target = name;
	ctx.target_len = strlen(name);
	ctx.addr = 0;
	on_each(kpm_suffix_match_cb, &ctx);
	return ctx.addr;
}

static unsigned long kp_kallsyms_lookup_wrapper(const char *name)
{
	unsigned long addr = kp_compat_lookup_symbol(name);

	if (addr)
		return addr;
	return kp_compat_lookup_by_suffix(name);
}

static u64 kp_pgtable_phys(u64 va)
{
	int err = 0;
	unsigned long pa = phys_from_virt((unsigned long)va, &err);

	return err ? 0 : (u64)pa;
}

static u64 *kp_pgtable_entry(u64 pgd_unused, u64 va)
{
	pgd_t *pgd;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *pte;

	(void)pgd_unused;
	pgd = pgd_offset_k(va);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	pud = pud_offset(pgd, va);
	if (pud_none(*pud))
		return NULL;
	if (pud_sect(*pud))
		return (u64 *)pud;
	if (pud_bad(*pud))
		return NULL;
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd))
		return NULL;
	if (pmd_sect(*pmd))
		return (u64 *)pmd;
	if (pmd_bad(*pmd))
		return NULL;
	pte = pte_offset_kernel(pmd, va);
	if (!pte || !pte_present(*pte))
		return NULL;
	return (u64 *)pte;
}

/* --------------------------------------------------------------------------
 * Core KP helper functions (uaccess, task, cred, allocator, BTF/kconfig stubs)
 * -------------------------------------------------------------------------- */

static int kp_compat_copy_to_user(void __user *to, const void *from, int n)
{
	unsigned long rem;

	if (!to || !from || n <= 0)
		return 0;
	rem = copy_to_user(to, from, (unsigned long)n);
	if (rem)
		return -EFAULT;
	return n;
}

static long kp_compat_strncpy_from_user(char *dest, const char __user *src,
					long count)
{
	if (!dest || !src || count <= 0)
		return -EINVAL;
	return strncpy_from_user(dest, src, count);
}

static void __user *kp_copy_to_user_stack(const void *data, int len)
{
	if (!data || len <= 0)
		return NULL;
	return userspace_stack_buffer(data, (size_t)len);
}

static struct pt_regs *kp_task_pt_reg(struct task_struct *task)
{
	return task ? task_pt_regs(task) : task_pt_regs(current);
}

static uid_t kp_current_uid(void)
{
	return from_kuid_munged(current_user_ns(), current_uid());
}

static u64 kp_get_random_u64(void)
{
	return get_random_u64();
}

static int kp_task_ext_size(void)
{
	return 0;
}

static void *kp_malloc_fn(size_t size)
{
	return kmalloc(size, GFP_KERNEL);
}

static void *kp_zalloc_fn(size_t size)
{
	return kzalloc(size, GFP_KERNEL);
}

static void kp_free_fn(const void *ptr)
{
	kfree(ptr);
}

/* BTF & kconfig stubs (Linux 4.14 has no BTF) */
static bool kp_btf_available(void) { return false; }
static int kp_btf_type_size(const char *name) { (void)name; return -EOPNOTSUPP; }
static int kp_btf_member_offset(const char *t, const char *m) { (void)t; (void)m; return -EOPNOTSUPP; }
static void *kp_btf_raw(void) { return NULL; }
static int kp_btf_find_type(const char *name, u32 kind) { (void)name; (void)kind; return -EOPNOTSUPP; }
static int kp_btf_type_info(u32 id, void *out) { (void)id; (void)out; return -EOPNOTSUPP; }
static int kp_btf_member(u32 id, const char *m, void *out) { (void)id; (void)m; (void)out; return -EOPNOTSUPP; }
static void kp_btf_skip_mod(void *p) { (void)p; }

static bool kp_kconfig_enabled(const char *k) { (void)k; return false; }
static const char *kp_kconfig_value(const char *k) { (void)k; return NULL; }
static const char *kp_kconfig_data(void) { return NULL; }
static size_t kp_kconfig_size(void) { return 0; }

/* Android / manager compatibility helpers */
static int kp_android_is_safe_mode(void) { return 0; }
static uid_t kp_get_trusted_manager_uid(void) { return (uid_t)ksu_manager_appid; }
static bool kp_is_trusted_manager_uid_android(uid_t uid)
{
	if (ksu_manager_appid == -1)
		return false;
	return (uid % 100000) == (uid_t)ksu_manager_appid;
}
static int kp_noop_int(void) { return 0; }
static void kp_noop_void(void) {}
static const char *kp_feature_list_fn(void) { return "kpm,hook,fp_hook,syscall,kstorage,sukisu"; }
static void *kp_setup_header_fn(void) { return NULL; }
static void *kp_patch_config_fn(void) { return NULL; }
static const char *kp_extra_event_init_fn(void) { return "post-fs-data"; }
static const char *kp_extra_event_init_args_fn(void) { return ""; }
static int kp_syscall_hook_global_enabled(void) { return 1; }
static void kp_syscall_hook_set_gate(int enable) { (void)enable; }

/* --------------------------------------------------------------------------
 * kstorage Key-Value Store (matching KernelPatch v0.14.0 API)
 * -------------------------------------------------------------------------- */

struct kp_kstorage {
	struct list_head list;
	struct rcu_head rcu;
	int gid;
	long did;
	int dlen;
	u8 data[];
};

static DEFINE_MUTEX(kp_kstorage_lock);
static LIST_HEAD(kp_kstorage_list);
static atomic64_t kp_kstorage_gen = ATOMIC64_INIT(0);

static struct kp_kstorage *kp_get_kstorage(int gid, long did)
{
	struct kp_kstorage *ks;

	rcu_read_lock();
	list_for_each_entry_rcu(ks, &kp_kstorage_list, list) {
		if (ks->gid == gid && ks->did == did) {
			rcu_read_unlock();
			return ks;
		}
	}
	rcu_read_unlock();
	return NULL;
}

static int kp_write_kstorage(int gid, long did, void *data, int offset,
			     int len, bool is_user)
{
	struct kp_kstorage *old_ks = NULL, *new_ks, *iter;
	int new_len;

	if (!data || offset < 0 || len < 0 || offset + len > 65536)
		return -EINVAL;

	mutex_lock(&kp_kstorage_lock);
	list_for_each_entry(iter, &kp_kstorage_list, list) {
		if (iter->gid == gid && iter->did == did) {
			old_ks = iter;
			break;
		}
	}

	new_len = max_t(int, old_ks ? old_ks->dlen : 0, offset + len);
	new_ks = kzalloc(sizeof(*new_ks) + new_len, GFP_KERNEL);
	if (!new_ks) {
		mutex_unlock(&kp_kstorage_lock);
		return -ENOMEM;
	}

	new_ks->gid = gid;
	new_ks->did = did;
	new_ks->dlen = new_len;
	if (old_ks && old_ks->dlen > 0)
		memcpy(new_ks->data, old_ks->data, old_ks->dlen);

	if (len > 0) {
		if (is_user) {
			if (copy_from_user(new_ks->data + offset,
					   (const void __user *)data, len)) {
				kfree(new_ks);
				mutex_unlock(&kp_kstorage_lock);
				return -EFAULT;
			}
		} else {
			memcpy(new_ks->data + offset, data, len);
		}
	}

	if (old_ks) {
		list_replace_rcu(&old_ks->list, &new_ks->list);
		kfree_rcu(old_ks, rcu);
	} else {
		list_add_rcu(&new_ks->list, &kp_kstorage_list);
	}
	atomic64_inc(&kp_kstorage_gen);
	mutex_unlock(&kp_kstorage_lock);
	return len;
}

static int kp_read_kstorage(int gid, long did, void *out_data, int offset,
			    int max_len, bool is_user)
{
	struct kp_kstorage *ks;
	int copy_len;

	if (!out_data || offset < 0 || max_len < 0)
		return -EINVAL;

	mutex_lock(&kp_kstorage_lock);
	list_for_each_entry(ks, &kp_kstorage_list, list) {
		if (ks->gid == gid && ks->did == did) {
			if (offset >= ks->dlen) {
				mutex_unlock(&kp_kstorage_lock);
				return 0;
			}
			copy_len = min_t(int, max_len, ks->dlen - offset);
			if (is_user) {
				if (copy_to_user((void __user *)out_data,
						 ks->data + offset, copy_len)) {
					mutex_unlock(&kp_kstorage_lock);
					return -EFAULT;
				}
			} else {
				memcpy(out_data, ks->data + offset, copy_len);
			}
			mutex_unlock(&kp_kstorage_lock);
			return copy_len;
		}
	}
	mutex_unlock(&kp_kstorage_lock);
	return -ENOENT;
}

static int kp_remove_kstorage(int gid, long did)
{
	struct kp_kstorage *ks;

	mutex_lock(&kp_kstorage_lock);
	list_for_each_entry(ks, &kp_kstorage_list, list) {
		if (ks->gid == gid && ks->did == did) {
			list_del_rcu(&ks->list);
			kfree_rcu(ks, rcu);
			atomic64_inc(&kp_kstorage_gen);
			mutex_unlock(&kp_kstorage_lock);
			return 0;
		}
	}
	mutex_unlock(&kp_kstorage_lock);
	return -ENOENT;
}

static int kp_list_kstorage_ids(int gid, long *ids, int ids_len, bool is_user)
{
	struct kp_kstorage *ks;
	int n = 0;

	if (!ids || ids_len <= 0)
		return -EINVAL;

	mutex_lock(&kp_kstorage_lock);
	list_for_each_entry(ks, &kp_kstorage_list, list) {
		if (ks->gid == gid && n < ids_len) {
			if (is_user) {
				if (put_user(ks->did, (long __user *)&ids[n])) {
					mutex_unlock(&kp_kstorage_lock);
					return -EFAULT;
				}
			} else {
				ids[n] = ks->did;
			}
			n++;
		}
	}
	mutex_unlock(&kp_kstorage_lock);
	return n;
}

static int __nocfi kp_on_each_kstorage_elem(int gid,
					   int (*cb)(struct kp_kstorage *, void *),
					   void *udata)
{
	struct kp_kstorage *ks;
	int ret = 0;

	if (!cb)
		return -EINVAL;

	mutex_lock(&kp_kstorage_lock);
	list_for_each_entry(ks, &kp_kstorage_list, list) {
		if (ks->gid == gid) {
			ret = cb(ks, udata);
			if (ret)
				break;
		}
	}
	mutex_unlock(&kp_kstorage_lock);
	return ret;
}

static u64 kp_kstorage_generation(int gid)
{
	(void)gid;
	return (u64)atomic64_read(&kp_kstorage_gen);
}

/* --------------------------------------------------------------------------
 * Master KernelPatch v0.14.0 Exported Symbol Table
 * -------------------------------------------------------------------------- */

static const struct kp_symbol_entry *kp_symbol_list_fn(void);
static int kp_symbol_count_fn(void);
static unsigned long kp_symbol_lookup_name_fn(const char *name);

#define KP_SYM_MAX 256
static struct kp_symbol_entry kp_sym_table[KP_SYM_MAX];
static int kp_sym_count;
static DEFINE_MUTEX(kp_init_lock);
static bool kp_initialized;

static u64 kp_hash_str(const char *s)
{
	u64 h = 5381;

	while (*s)
		h = ((h << 5) + h) + (u8)(*s++);
	return h;
}

static void kp_reg_sym(const char *name, const void *addr)
{
	struct kp_symbol_entry *e;

	if (kp_sym_count >= KP_SYM_MAX || !name)
		return;
	e = &kp_sym_table[kp_sym_count++];
	strlcpy(e->name, name, sizeof(e->name));
	e->addr = (uintptr_t)addr;
	e->hash = kp_hash_str(name);
}

static const struct kp_symbol_entry *kp_symbol_list_fn(void)
{
	kp_compat_init();
	return kp_sym_table;
}

static int kp_symbol_count_fn(void)
{
	kp_compat_init();
	return kp_sym_count;
}

static unsigned long kp_symbol_lookup_name_fn(const char *name)
{
	return kp_compat_lookup_symbol(name);
}

void kp_compat_init(void)
{
	size_t i;

	if (likely(READ_ONCE(kp_initialized)))
		return;

	mutex_lock(&kp_init_lock);
	if (kp_initialized) {
		mutex_unlock(&kp_init_lock);
		return;
	}

	/* Resolve core kernel pointers for DATA-pointer KP symbols */
	kp_printk_ptr = (void *)printk;
	kp_kallsyms_lookup_name_ptr = (void *)kp_kallsyms_lookup_wrapper;
	kp_kallsyms_on_each_symbol_ptr =
		(void *)find_kernel_symbol_exact("kallsyms_on_each_symbol");
	kp_kallsyms_on_each_match_symbol_ptr = NULL;
	kp_sys_call_table_ptr =
		(void *)find_kernel_symbol_exact("sys_call_table");
	kp_compat_sys_call_table_ptr =
		(void *)find_kernel_symbol_exact("compat_sys_call_table");

	/* Resolve all kf_* function pointers */
	for (i = 0; i < ARRAY_SIZE(kp_kf_table); i++) {
		unsigned long addr = find_kernel_symbol_exact(kp_kf_table[i].kern_name);

		if (addr)
			kp_kf_table[i].fn_ptr = (void *)addr;
	}

	/* Populate kp_sym_table with exact KP v0.14.0 FUNC / DATA semantics */
	kp_sym_count = 0;

	/* Core & kallsyms */
	kp_reg_sym("pgtable_phys", kp_pgtable_phys);
	kp_reg_sym("pgtable_entry", kp_pgtable_entry);
	kp_reg_sym("kallsyms_lookup_name_by_suffix", kp_compat_lookup_by_suffix);
	kp_reg_sym("kallsyms_on_each_match_symbol", &kp_kallsyms_on_each_match_symbol_ptr);
	kp_reg_sym("endian", &kp_endian);
	kp_reg_sym("kpver", &kp_kpver);
	kp_reg_sym("kver", &kp_kver);
	kp_reg_sym("printk", &kp_printk_ptr);
	kp_reg_sym("kallsyms_lookup_name", &kp_kallsyms_lookup_name_ptr);
	kp_reg_sym("kallsyms_on_each_symbol", &kp_kallsyms_on_each_symbol_ptr);
	kp_reg_sym("setup_header", kp_setup_header_fn);

	/* Hook engine (all direct FUNC) */
	kp_reg_sym("hook", kpm_hook_inline);
	kp_reg_sym("unhook", kpm_unhook_inline);
	kp_reg_sym("hook_prepare", kpm_hook_prepare);
	kp_reg_sym("hook_install", kpm_hook_install);
	kp_reg_sym("hook_uninstall", kpm_hook_uninstall);
	kp_reg_sym("hook_wrap", kpm_hook_wrap);
	kp_reg_sym("hook_unwrap", kpm_hook_unwrap);
	kp_reg_sym("hook_unwrap_remove", kpm_hook_unwrap_remove);
	kp_reg_sym("hook_chain_add", kpm_hook_chain_add);
	kp_reg_sym("hook_chain_remove", kpm_hook_chain_remove);
	kp_reg_sym("fp_hook", kpm_fp_hook);
	kp_reg_sym("fp_unhook", kpm_fp_unhook);
	kp_reg_sym("fp_hook_wrap", kpm_fp_hook_wrap);
	kp_reg_sym("fp_hook_unwrap", kpm_fp_hook_unwrap);
	kp_reg_sym("hotpatch", kpm_hotpatch);
	kp_reg_sym("hotpatch_nosync", kpm_hotpatch_nosync);
	kp_reg_sym("branch_relative", kpm_branch_relative);
	kp_reg_sym("branch_absolute", kpm_branch_absolute);
	kp_reg_sym("ret_absolute", kpm_ret_absolute);

	/* Syscall hooks & raw syscalls */
	kp_reg_sym("hook_syscalln", kpm_hook_syscalln);
	kp_reg_sym("unhook_syscalln", kpm_unhook_syscalln);
	kp_reg_sym("hook_compat_syscalln", kpm_hook_compat_syscalln);
	kp_reg_sym("unhook_compat_syscalln", kpm_unhook_compat_syscalln);
	kp_reg_sym("hook_syscalln_legacy", kpm_hook_syscalln);
	kp_reg_sym("hook_syscalln_override", kpm_hook_syscalln);
	kp_reg_sym("fp_wrap_syscalln", kpm_fp_wrap_syscalln);
	kp_reg_sym("fp_unwrap_syscalln", kpm_fp_unwrap_syscalln);
	kp_reg_sym("inline_wrap_syscalln", kpm_inline_wrap_syscalln);
	kp_reg_sym("inline_unwrap_syscalln", kpm_inline_unwrap_syscalln);
	kp_reg_sym("syscalln_addr", kpm_syscalln_addr);
	kp_reg_sym("raw_syscall0", kpm_raw_syscall0);
	kp_reg_sym("raw_syscall1", kpm_raw_syscall1);
	kp_reg_sym("raw_syscall2", kpm_raw_syscall2);
	kp_reg_sym("raw_syscall3", kpm_raw_syscall3);
	kp_reg_sym("raw_syscall4", kpm_raw_syscall4);
	kp_reg_sym("raw_syscall5", kpm_raw_syscall5);
	kp_reg_sym("raw_syscall6", kpm_raw_syscall6);
	kp_reg_sym("syscall_dispatch_init", kp_noop_int);
	kp_reg_sym("syscall_hook_set_gate", kp_syscall_hook_set_gate);
	kp_reg_sym("syscall_hook_global_enabled", kp_syscall_hook_global_enabled);
	kp_reg_sym("has_syscall_wrapper", &kp_has_syscall_wrapper);
	kp_reg_sym("has_config_compat", &kp_has_config_compat);
	kp_reg_sym("sys_call_table", &kp_sys_call_table_ptr);
	kp_reg_sym("compat_sys_call_table", &kp_compat_sys_call_table_ptr);
	kp_reg_sym("syscall_name_table", &kp_syscall_name_table_ptr);
	kp_reg_sym("compat_syscall_name_table", &kp_compat_syscall_name_table_ptr);
	kp_reg_sym("syscalln_name_addr", &kp_syscalln_name_addr_ptr);

	/* Symbol/feature introspection */
	kp_reg_sym("patch_config", kp_patch_config_fn);
	kp_reg_sym("kp_feature_list", kp_feature_list_fn);
	kp_reg_sym("kp_symbol_list", kp_symbol_list_fn);
	kp_reg_sym("kp_symbol_count", kp_symbol_count_fn);
	kp_reg_sym("symbol_lookup_name", kp_symbol_lookup_name_fn);
	kp_reg_sym("extra_event_init", kp_extra_event_init_fn);
	kp_reg_sym("extra_event_init_args", kp_extra_event_init_args_fn);

	/* kstorage */
	kp_reg_sym("write_kstorage", kp_write_kstorage);
	kp_reg_sym("read_kstorage", kp_read_kstorage);
	kp_reg_sym("get_kstorage", kp_get_kstorage);
	kp_reg_sym("remove_kstorage", kp_remove_kstorage);
	kp_reg_sym("list_kstorage_ids", kp_list_kstorage_ids);
	kp_reg_sym("on_each_kstorage_elem", kp_on_each_kstorage_elem);
	kp_reg_sym("kstorage_generation", kp_kstorage_generation);

	/* BTF & kconfig stubs */
	kp_reg_sym("kp_btf_available", kp_btf_available);
	kp_reg_sym("kp_btf_type_size", kp_btf_type_size);
	kp_reg_sym("kp_btf_member_offset", kp_btf_member_offset);
	kp_reg_sym("kp_btf_raw", kp_btf_raw);
	kp_reg_sym("kp_btf_find_type", kp_btf_find_type);
	kp_reg_sym("kp_btf_type_info", kp_btf_type_info);
	kp_reg_sym("kp_btf_member", kp_btf_member);
	kp_reg_sym("kp_btf_skip_mod", kp_btf_skip_mod);
	kp_reg_sym("kp_kconfig_available", &kp_kconfig_available);
	kp_reg_sym("kp_kconfig_enabled", kp_kconfig_enabled);
	kp_reg_sym("kp_kconfig_value", kp_kconfig_value);
	kp_reg_sym("kp_kconfig_data", kp_kconfig_data);
	kp_reg_sym("kp_kconfig_size", kp_kconfig_size);

	/* Core task / uaccess / allocator / Android helpers */
	kp_reg_sym("task_ext_size", kp_task_ext_size);
	kp_reg_sym("current_uid", kp_current_uid);
	kp_reg_sym("get_random_u64", kp_get_random_u64);
	kp_reg_sym("copy_to_user_stack", kp_copy_to_user_stack);
	kp_reg_sym("_task_pt_reg", kp_task_pt_reg);
	kp_reg_sym("compat_strncpy_from_user", kp_compat_strncpy_from_user);
	kp_reg_sym("compat_copy_to_user", kp_compat_copy_to_user);
	kp_reg_sym("notify_modules_event", &kp_notify_modules_event);
	kp_reg_sym("kp_malloc", kp_malloc_fn);
	kp_reg_sym("kp_zalloc", kp_zalloc_fn);
	kp_reg_sym("kp_free", kp_free_fn);
	kp_reg_sym("android_is_safe_mode", kp_android_is_safe_mode);
	kp_reg_sym("load_ap_kpm_modules", kp_noop_int);
	kp_reg_sym("load_ap_package_config", kp_noop_int);
	kp_reg_sym("get_trusted_manager_uid", kp_get_trusted_manager_uid);
	kp_reg_sym("is_trusted_manager_uid_android", kp_is_trusted_manager_uid_android);
	kp_reg_sym("refresh_trusted_manager_uid", kp_noop_void);

	/* Struct offsets (DATA) */
	kp_reg_sym("stack_end_offset", &kp_stack_end_offset);
	kp_reg_sym("stack_in_task_offset", &kp_stack_in_task_offset);
	kp_reg_sym("task_in_thread_info_offset", &kp_task_in_thread_info_offset);
	kp_reg_sym("sp_el0_is_thread_info", &kp_sp_el0_is_thread_info);
	kp_reg_sym("sp_el0_is_current", &kp_sp_el0_is_current);
	kp_reg_sym("thread_info_in_task", &kp_thread_info_in_task);
	kp_reg_sym("thread_size", &kp_thread_size);
	kp_reg_sym("cred_offset", &kp_cred_off);
	kp_reg_sym("task_struct_offset", &kp_task_off);
	kp_reg_sym("mm_struct_offset", &kp_mm_off);

	/* SukiSU native extension symbols */
	kp_reg_sym("sukisu_compact_find_symbol", sukisu_compact_find_symbol);
	kp_reg_sym("sukisu_super_find_struct", sukisu_super_find_struct);
	kp_reg_sym("sukisu_super_access", sukisu_super_access);
	kp_reg_sym("sukisu_super_container_of", sukisu_super_container_of);
	kp_reg_sym("kpm_control1", kpm_runtime_control1);

	/* All kf_* function pointer slots (export address of the fn_ptr slot!) */
	for (i = 0; i < ARRAY_SIZE(kp_kf_table); i++)
		kp_reg_sym(kp_kf_table[i].kp_name, &kp_kf_table[i].fn_ptr);

	smp_wmb();
	WRITE_ONCE(kp_initialized, true);
	mutex_unlock(&kp_init_lock);
}

unsigned long kp_compat_lookup_symbol(const char *name)
{
	int i;
	u64 h;

	if (!name || !name[0])
		return 0;

	kp_compat_init();
	h = kp_hash_str(name);

	for (i = 0; i < kp_sym_count; i++) {
		if (kp_sym_table[i].hash == h &&
		    strcmp(kp_sym_table[i].name, name) == 0)
			return kp_sym_table[i].addr;
	}
	return 0;
}
