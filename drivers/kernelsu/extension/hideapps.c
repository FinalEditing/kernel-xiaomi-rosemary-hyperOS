// SPDX-License-Identifier: GPL-2.0
/*
 * Hideapps SU extension (ABI v3.1 / Storage v2 rev 1).
 *
 * Provides per-app, configurable stock-kernel isolation for apps in the
 * Hideapps SU list:
 *   - Persists global state, per-app profiles/flags, custom VFS paths, and
 *     companion cloaked packages to /data/adb/ksu/.hideapps (v2, seamless v1 load).
 *   - Re-resolves package -> appid mappings automatically on packages.list updates.
 *   - Publishes lockless RCU bitmaps + per-appid effective flag lookup tables
 *     gated by a static key (zero overhead when disabled/empty).
 *   - Synchronizes TIF_KSU_HIDEAPP / TIF_PROC_UMOUNTED / TIF_PROC_NO_SU /
 *     TIF_KSU_DISABLE_ESCAPE_WITH_ROOT across live tasks.
 *   - Marks KSU/SUSFS/Zygisk, manager (multi-user), companion-cloaked, and
 *     custom VFS paths with dedicated AS_FLAGS_KSU_HIDEAPP_* bits.
 */
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/thread_info.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs_def.h>
#endif

#include "compat/kernel_compat.h"
#include "extension/hideapps.h"
#include "extension/dynamic_manager.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "manager/apk_sign.h"
#include "manager/manager_identity.h"
#include "manager/throne_tracker.h"
#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "selinux/selinux.h"

#define KSU_HIDEAPPS_FILE "/data/adb/ksu/.hideapps"
#define KSU_HIDEAPPS_PACKAGES_LIST "/data/system/packages.list"
#define KSU_HIDEAPPS_MAGIC 0x4B534841U /* 'KSHA' */
#define KSU_HIDEAPPS_VERSION_V1 1U
#define KSU_HIDEAPPS_VERSION_V2 2U
#define KSU_HIDEAPPS_MAX_ENTRIES 1024U
#define KSU_HIDEAPPS_MAX_IO_BUF (128U * 1024U)
#define KSU_HIDEAPPS_APPID_COUNT (LAST_APPLICATION_UID - FIRST_APPLICATION_UID + 1)
#define KSU_HIDEAPPS_MAX_MGR_PKGS 32U
#define KSU_HIDEAPPS_MAX_CLOAK_PKGS 64U
#define KSU_HIDEAPPS_MAX_CUSTOM_PATHS 64U
#define KSU_HIDEAPPS_CUSTOM_PATH_LEN 256U
#define KSU_HIDEAPPS_DATA_PATH_LEN 384U
#define KSU_HIDEAPPS_MAX_USER_SCAN 32U
#define KSU_HIDEAPPS_LEGACY_V1_FLAGS 0x7FU
/* Stored in hdr2.reserved once v3.1 persists flags, so pre-v3.1 configs
 * auto-enable KSU_HIDEAPP_FLAG_ZYGISK_ISOLATE on first load while later
 * explicit disables are preserved verbatim. */
#define KSU_HIDEAPPS_V2_FLAG_REV_31 1U

#ifndef TIF_KSU_HIDEAPP
#define TIF_KSU_HIDEAPP 36
#endif

#ifndef AS_FLAGS_KSU_HIDEAPP_PATH
#define AS_FLAGS_KSU_HIDEAPP_PATH 40
#endif

#ifndef AS_FLAGS_KSU_HIDEAPP_CUSTOM_PATH
#define AS_FLAGS_KSU_HIDEAPP_CUSTOM_PATH 41
#endif

#ifndef AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH
#define AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH 42
#endif

struct ksu_hideapps_file_hdr_v1 {
    __u32 magic;
    __u32 version;
    __u32 enabled;
    __u32 flags;
    __u32 count;
};

struct ksu_hideapps_file_hdr_v2 {
    __u32 magic;
    __u32 version;
    __u32 enabled;
    __u32 flags;
    __u32 count;
    __u32 custom_path_count;
    __u32 cloak_pkg_count;
    __u32 reserved;
};

struct ksu_hideapp_entry {
    struct list_head list;
    char package[KSU_MAX_PACKAGE_NAME];
    uid_t appid; /* KSU_INVALID_APPID when not currently installed */
    u32 profile; /* KSU_HIDEAPP_PROFILE_* */
    u32 flags;   /* explicit mask for KSU_HIDEAPP_PROFILE_CUSTOM */
};

struct ksu_hideapp_custom_path {
    struct list_head list;
    char path[KSU_HIDEAPPS_CUSTOM_PATH_LEN];
};

struct ksu_hideapp_cloak_pkg {
    struct list_head list;
    char package[KSU_MAX_PACKAGE_NAME];
    uid_t appid;
};

struct ksu_hideapp_uid_rule {
    uid_t appid;
    u32 eff_flags;
    u32 profile;
};

struct ksu_hideapp_bitmap {
    struct rcu_head rcu;
    struct work_struct free_work;
    u32 global_flags;
    u32 rule_count;
    unsigned long bits[BITS_TO_LONGS(KSU_HIDEAPPS_APPID_COUNT)];
    struct ksu_hideapp_uid_rule rules[];
};

struct ksu_hideapp_mgr_uids {
    struct rcu_head rcu;
    u32 count;
    uid_t appids[KSU_HIDEAPPS_MAX_MGR_PKGS];
};

struct ksu_hideapp_cloak_uids {
    struct rcu_head rcu;
    u32 count;
    uid_t appids[KSU_HIDEAPPS_MAX_CLOAK_PKGS];
};

struct ksu_hideapp_fuse_rules {
    struct rcu_head rcu;
    struct work_struct free_work;
    u32 mgr_count;
    char mgr_pkgs[KSU_HIDEAPPS_MAX_MGR_PKGS][KSU_MAX_PACKAGE_NAME];
    u32 cloak_count;
    char cloak_pkgs[KSU_HIDEAPPS_MAX_CLOAK_PKGS][KSU_MAX_PACKAGE_NAME];
    u32 tail_count;
    char tails[KSU_HIDEAPPS_MAX_CUSTOM_PATHS][KSU_HIDEAPPS_CUSTOM_PATH_LEN];
};

static DEFINE_STATIC_KEY_FALSE(ksu_hideapps_active_key);
static DEFINE_MUTEX(ksu_hideapps_mutex);
static DEFINE_MUTEX(ksu_hideapps_mgr_pkg_mutex);

static LIST_HEAD(ksu_hideapps_list);
static u32 ksu_hideapps_count;
static bool ksu_hideapps_enabled = true;
static u32 ksu_hideapps_flags = KSU_HIDEAPP_FLAGS_DEFAULT;

static LIST_HEAD(ksu_hideapps_custom_paths);
static u32 ksu_hideapps_custom_path_count;

static LIST_HEAD(ksu_hideapps_cloak_pkgs);
static u32 ksu_hideapps_cloak_pkg_count;

static struct ksu_hideapp_bitmap __rcu *ksu_hideapps_bitmap;
static struct ksu_hideapp_mgr_uids __rcu *ksu_hideapps_mgr_uids;
static struct ksu_hideapp_cloak_uids __rcu *ksu_hideapps_cloak_uids;
static struct ksu_hideapp_fuse_rules __rcu *ksu_hideapps_fuse_rules;

static char ksu_hideapps_mgr_pkgs[KSU_HIDEAPPS_MAX_MGR_PKGS][KSU_MAX_PACKAGE_NAME];
static u32 ksu_hideapps_mgr_pkg_count;
static atomic_t ksu_hideapps_last_vfs_inodes = ATOMIC_INIT(0);

static void ksu_hideapps_vfs_work_fn(struct work_struct *work);
static void ksu_hideapps_persist_work_fn(struct work_struct *work);
static DECLARE_WORK(ksu_hideapps_vfs_work, ksu_hideapps_vfs_work_fn);
static DECLARE_WORK(ksu_hideapps_persist_work, ksu_hideapps_persist_work_fn);

/* -------------------------------------------------------------------------
 * Helpers & Validation
 * ------------------------------------------------------------------------- */

static u32 ksu_hideapps_resolve_effective_flags(u32 profile, u32 custom_flags, u32 global_flags)
{
    switch (profile) {
    case KSU_HIDEAPP_PROFILE_BANKING:
        return KSU_HIDEAPP_FLAGS_PROFILE_BANKING;
    case KSU_HIDEAPP_PROFILE_GAMING:
        return KSU_HIDEAPP_FLAGS_PROFILE_GAMING;
    case KSU_HIDEAPP_PROFILE_LIGHT:
        return KSU_HIDEAPP_FLAGS_PROFILE_LIGHT;
    case KSU_HIDEAPP_PROFILE_CUSTOM:
        return custom_flags & KSU_HIDEAPP_FLAGS_ALL;
    case KSU_HIDEAPP_PROFILE_GLOBAL:
    default:
        return global_flags & KSU_HIDEAPP_FLAGS_ALL;
    }
}

static bool ksu_hideapp_package_valid(const char *pkg)
{
    size_t len;
    size_t i;

    if (!pkg)
        return false;
    len = strnlen(pkg, KSU_MAX_PACKAGE_NAME);
    if (len == 0 || len >= KSU_MAX_PACKAGE_NAME)
        return false;
    if (!isalpha((unsigned char)pkg[0]))
        return false;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)pkg[i];
        if (!isalnum(c) && c != '_' && c != '.')
            return false;
    }
    return true;
}

static bool ksu_hideapp_custom_path_valid(const char *path)
{
    size_t len;

    if (!path || path[0] != '/')
        return false;
    len = strnlen(path, KSU_HIDEAPPS_CUSTOM_PATH_LEN);
    if (len < 2 || len >= KSU_HIDEAPPS_CUSTOM_PATH_LEN)
        return false;
    if (strstr(path, "..") != NULL)
        return false;
    return true;
}

static bool ksu_hideapp_is_protected_manager_pkg(const char *pkg)
{
    u32 i;
    bool match = false;

    if (!pkg)
        return false;
    if (!strcmp(pkg, KSU_PACKAGE_NAME))
        return true;

    mutex_lock(&ksu_hideapps_mgr_pkg_mutex);
    for (i = 0; i < ksu_hideapps_mgr_pkg_count; i++) {
        if (!strcmp(ksu_hideapps_mgr_pkgs[i], pkg)) {
            match = true;
            break;
        }
    }
    mutex_unlock(&ksu_hideapps_mgr_pkg_mutex);
    return match;
}

static int ksu_hideapp_rule_cmp(const void *a, const void *b)
{
    const struct ksu_hideapp_uid_rule *ra = a;
    const struct ksu_hideapp_uid_rule *rb = b;

    if (ra->appid < rb->appid)
        return -1;
    if (ra->appid > rb->appid)
        return 1;
    return 0;
}

static const struct ksu_hideapp_uid_rule *ksu_hideapp_bsearch_rule_rcu(
    const struct ksu_hideapp_bitmap *bm, uid_t appid)
{
    u32 l = 0, r = bm->rule_count;

    while (l < r) {
        u32 m = l + ((r - l) >> 1);
        uid_t mid = bm->rules[m].appid;

        if (mid == appid)
            return &bm->rules[m];
        if (mid < appid)
            l = m + 1;
        else
            r = m;
    }
    return NULL;
}

static void ksu_hideapps_vfree_work_fn(struct work_struct *work)
{
    struct ksu_hideapp_bitmap *bm = container_of(work, struct ksu_hideapp_bitmap, free_work);

    kvfree(bm);
}

static void ksu_hideapps_bitmap_rcu_free(struct rcu_head *rcu)
{
    struct ksu_hideapp_bitmap *bm = container_of(rcu, struct ksu_hideapp_bitmap, rcu);

    if (is_vmalloc_addr(bm)) {
        INIT_WORK(&bm->free_work, ksu_hideapps_vfree_work_fn);
        schedule_work(&bm->free_work);
    } else {
        kfree(bm);
    }
}

static void ksu_hideapps_fuse_vfree_work_fn(struct work_struct *work)
{
    struct ksu_hideapp_fuse_rules *fr = container_of(work, struct ksu_hideapp_fuse_rules, free_work);

    kvfree(fr);
}

static void ksu_hideapps_fuse_rcu_free(struct rcu_head *rcu)
{
    struct ksu_hideapp_fuse_rules *fr = container_of(rcu, struct ksu_hideapp_fuse_rules, rcu);

    INIT_WORK(&fr->free_work, ksu_hideapps_fuse_vfree_work_fn);
    schedule_work(&fr->free_work);
}

/* -------------------------------------------------------------------------
 * Lockless RCU Hot-Path Queries
 * ------------------------------------------------------------------------- */

bool ksu_hideapps_is_manager_uid(uid_t uid)
{
    struct ksu_hideapp_mgr_uids *mgrs;
    uid_t appid;
    u32 i;
    bool found = false;

    if (uid < FIRST_APPLICATION_UID)
        return false;

    appid = uid % PER_USER_RANGE;
    if (ksu_is_manager_appid_valid() && ksu_get_manager_appid() == appid)
        return true;

    rcu_read_lock();
    mgrs = rcu_dereference(ksu_hideapps_mgr_uids);
    if (mgrs) {
        for (i = 0; i < mgrs->count; i++) {
            if (mgrs->appids[i] == appid) {
                found = true;
                break;
            }
        }
    }
    rcu_read_unlock();
    return found;
}

static bool ksu_hideapps_is_cloak_uid(uid_t uid)
{
    struct ksu_hideapp_cloak_uids *cloaks;
    uid_t appid;
    u32 i;
    bool found = false;

    if (uid < FIRST_APPLICATION_UID)
        return false;

    appid = uid % PER_USER_RANGE;
    rcu_read_lock();
    cloaks = rcu_dereference(ksu_hideapps_cloak_uids);
    if (cloaks) {
        for (i = 0; i < cloaks->count; i++) {
            if (cloaks->appids[i] == appid) {
                found = true;
                break;
            }
        }
    }
    rcu_read_unlock();
    return found;
}

static u32 ksu_hideapps_get_uid_effective_flags_rcu(uid_t uid, bool *out_hidden, u32 *out_profile)
{
    struct ksu_hideapp_bitmap *bm;
    uid_t appid;
    u32 eff = 0;
    u32 profile = KSU_HIDEAPP_PROFILE_GLOBAL;
    bool hidden = false;

    if (!static_branch_unlikely(&ksu_hideapps_active_key))
        goto out;

    if (uid < FIRST_APPLICATION_UID || unlikely(ksu_hideapps_is_manager_uid(uid)))
        goto out;

    rcu_read_lock();
    bm = rcu_dereference(ksu_hideapps_bitmap);
    if (!bm) {
        rcu_read_unlock();
        goto out;
    }

    if (is_isolated_process(uid)) {
        if (bm->global_flags & KSU_HIDEAPP_FLAG_COVER_ISOLATED) {
            hidden = true;
            eff = bm->global_flags;
        }
        rcu_read_unlock();
        goto out;
    }

    if (is_appuid(uid)) {
        appid = uid % PER_USER_RANGE;
        if (test_bit(appid - FIRST_APPLICATION_UID, bm->bits)) {
            const struct ksu_hideapp_uid_rule *rule = ksu_hideapp_bsearch_rule_rcu(bm, appid);

            hidden = true;
            if (rule) {
                eff = rule->eff_flags;
                profile = rule->profile;
            } else {
                eff = bm->global_flags;
            }
        }
    }
    rcu_read_unlock();

out:
    if (out_hidden)
        *out_hidden = hidden;
    if (out_profile)
        *out_profile = profile;
    return eff;
}

bool ksu_hideapps_is_uid_hidden(uid_t uid)
{
    bool hidden = false;

    (void)ksu_hideapps_get_uid_effective_flags_rcu(uid, &hidden, NULL);
    return hidden;
}

bool ksu_hideapps_is_uid_hidden_with_flag(uid_t uid, u32 flag)
{
    bool hidden = false;
    u32 eff;

    if (!static_branch_unlikely(&ksu_hideapps_active_key))
        return false;

    eff = ksu_hideapps_get_uid_effective_flags_rcu(uid, &hidden, NULL);
    if (!hidden)
        return false;
    return !flag || ((eff & flag) == flag);
}

static bool ksu_hideapps_current_eff_flags(u32 *out_eff)
{
    uid_t uid;
    bool hidden = false;
    u32 eff;

    if (!static_branch_unlikely(&ksu_hideapps_active_key))
        return false;

    uid = current_uid().val;
    eff = ksu_hideapps_get_uid_effective_flags_rcu(uid, &hidden, NULL);
    if (hidden) {
        *out_eff = eff;
        return true;
    }

    if (unlikely(test_thread_flag(TIF_KSU_HIDEAPP))) {
        *out_eff = READ_ONCE(ksu_hideapps_flags);
        return true;
    }

    return false;
}

bool ksu_hideapps_is_current_hidden(u32 flag)
{
    u32 eff = 0;

    if (!ksu_hideapps_current_eff_flags(&eff))
        return false;

    return !flag || ((eff & flag) == flag);
}

bool ksu_hideapps_is_manager_or_ksu_task(struct task_struct *task)
{
    const struct cred *cred;
    uid_t uid;
    bool ksu_dom;

    if (!task)
        return false;

    rcu_read_lock();
    cred = __task_cred(task);
    uid = cred->uid.val;
    ksu_dom = is_task_ksu_domain(cred);
    rcu_read_unlock();

    if (ksu_dom)
        return true;
    return ksu_hideapps_is_manager_uid(uid);
}

bool ksu_hideapps_is_target_uid_hidden_for_current(uid_t uid)
{
    if (ksu_hideapps_is_manager_uid(uid))
        return true;
    if (ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_COMPANION_CLOAK) &&
        ksu_hideapps_is_cloak_uid(uid))
        return true;
    return false;
}

static bool ksu_hideapps_is_zygisk_monitor_comm(const char *comm)
{
    return !strncmp(comm, "kazezygisk", 10) ||
           !strncmp(comm, "zygisk", 6) ||
           !strncmp(comm, "nyazygisk", 9);
}

bool ksu_hideapps_is_target_task_hidden_for_current(struct task_struct *task)
{
    const struct cred *cred;
    uid_t uid;
    bool ksu_dom;
    bool zygisk_mon;
    char tcomm[TASK_COMM_LEN];

    if (!task || same_thread_group(task, current))
        return false;

    rcu_read_lock();
    cred = __task_cred(task);
    uid = cred->uid.val;
    ksu_dom = is_task_ksu_domain(cred);
    strscpy(tcomm, task->comm, sizeof(tcomm));
    rcu_read_unlock();

    zygisk_mon = (uid == 0) && ksu_hideapps_is_zygisk_monitor_comm(tcomm);
    if (ksu_dom || zygisk_mon || ksu_hideapps_is_manager_uid(uid))
        return true;
    if (ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_COMPANION_CLOAK) &&
        ksu_hideapps_is_cloak_uid(uid))
        return true;
    return false;
}

static const char *const ksu_hideapps_vma_patterns[] = {
    "/data/adb/",
    "kazezygisk",
    "nyazygisk",
    "jit-zygisk",
    "libzygisk",
    "zygisk",
    "zn-module",
    "lsposed",
    "lspd",
    "libriru",
    "riru",
    "kazesu",
    "kernelsu",
    "magisk",
    "shamiko",
    "frida",
    "edxposed",
    "xposed",
    "trickystore",
    "kaorios",
    "libkaoripif",
    "nomount",
    "susfs",
};

static bool ksu_hideapps_strcasestr(const char *haystack, const char *needle)
{
    size_t nlen;

    if (!haystack || !needle)
        return false;
    nlen = strlen(needle);
    if (!nlen)
        return true;

    for (; *haystack; haystack++) {
        if (tolower((unsigned char)*haystack) == tolower((unsigned char)*needle) &&
            !strncasecmp(haystack, needle, nlen))
            return true;
    }
    return false;
}

noinline bool ksu_hideapps_is_vma_file_hidden(struct file *file)
{
    struct inode *inode;
    char buf[512];
    char *p;
    size_t i;

    if (!file || !file->f_path.dentry)
        return false;
    if (!ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_MAPS_SANITIZE))
        return false;

    inode = file_inode(file);
    if (inode && inode->i_mapping) {
        if (test_bit(AS_FLAGS_KSU_HIDEAPP_PATH, &inode->i_mapping->flags))
            return true;
        if (test_bit(AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH, &inode->i_mapping->flags) &&
            ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_COMPANION_CLOAK))
            return true;
        if (test_bit(AS_FLAGS_KSU_HIDEAPP_CUSTOM_PATH, &inode->i_mapping->flags) &&
            ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_CUSTOM_VFS_PATHS))
            return true;
    }

    p = d_path(&file->f_path, buf, sizeof(buf));
    if (IS_ERR(p))
        p = dentry_path_raw(file->f_path.dentry, buf, sizeof(buf));
    if (!IS_ERR(p)) {
        for (i = 0; i < ARRAY_SIZE(ksu_hideapps_vma_patterns); i++) {
            if (ksu_hideapps_strcasestr(p, ksu_hideapps_vma_patterns[i]))
                return true;
        }
    }

    return false;
}

void ksu_hideapps_sanitize_uts(char *release, size_t rlen, char *version, size_t vlen)
{
    (void)release;
    (void)rlen;

    if (!ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_KALLSYMS_UNAME_HIDE))
        return;

    /* Keep release identical to zygote's System.getProperty("os.version");
     * only sanitize build version metadata (#1 SMP PREEMPT).
     */
    if (version && vlen > 1)
        strscpy(version, "#1 SMP PREEMPT", vlen);
}

#ifndef SDCARDFS_SUPER_MAGIC
#define SDCARDFS_SUPER_MAGIC 0xb550ca10U
#endif

static bool ksu_hideapps_is_digits_qstr(const struct qstr *q)
{
    unsigned int i;

    if (!q || !q->name || q->len == 0 || q->len > 5)
        return false;
    for (i = 0; i < q->len; i++) {
        if (!isdigit((unsigned char)q->name[i]))
            return false;
    }
    return true;
}

static bool ksu_hideapps_qstr_eq_ci(const struct qstr *q, const char *s, size_t slen)
{
    return q && q->name && q->len == slen && !strncasecmp(q->name, s, slen);
}

static const char *ksu_hideapps_skip_digits_slash(const char *p)
{
    const char *start = p;

    while (*p && isdigit((unsigned char)*p))
        p++;
    if (p == start || (p - start) > 5 || *p != '/')
        return NULL;
    return p + 1;
}

static bool ksu_hideapps_extract_storage_tail(const char *path, char *out, size_t out_sz)
{
    const char *p = path;
    size_t len;

    if (!p || !out || out_sz < 2)
        return false;

    if (!strncmp(p, "/sdcard/", 8)) {
        p += 8;
    } else if (!strncmp(p, "/storage/emulated/", 18)) {
        p = ksu_hideapps_skip_digits_slash(p + 18);
    } else if (!strncmp(p, "/data/media/", 12)) {
        p = ksu_hideapps_skip_digits_slash(p + 12);
    } else if (!strncmp(p, "/mnt/user/", 10)) {
        p = ksu_hideapps_skip_digits_slash(p + 10);
        if (p && !strncmp(p, "emulated/", 9))
            p = ksu_hideapps_skip_digits_slash(p + 9);
        else
            p = NULL;
    } else if (!strncmp(p, "/mnt/pass_through/", 18)) {
        p = ksu_hideapps_skip_digits_slash(p + 18);
        if (p && !strncmp(p, "emulated/", 9))
            p = ksu_hideapps_skip_digits_slash(p + 9);
        else
            p = NULL;
    } else {
        return false;
    }

    if (!p)
        return false;
    while (*p == '/')
        p++;
    if (!*p)
        return false;

    strscpy(out, p, out_sz);
    len = strlen(out);
    while (len > 0 && out[len - 1] == '/')
        out[--len] = '\0';
    return len > 0;
}

static bool ksu_hideapps_is_fuse_storage_root(struct dentry *cur)
{
    struct dentry *parent;

    if (!cur)
        return false;
    if (IS_ROOT(cur))
        return true;

    parent = READ_ONCE(cur->d_parent);
    if (ksu_hideapps_is_digits_qstr(&cur->d_name)) {
        if (!parent || IS_ROOT(parent))
            return true;
        if (ksu_hideapps_qstr_eq_ci(&parent->d_name, "emulated", 8) ||
            ksu_hideapps_qstr_eq_ci(&parent->d_name, "media", 5))
            return true;
    }

    return ksu_hideapps_qstr_eq_ci(&cur->d_name, "primary", 7) ||
           ksu_hideapps_qstr_eq_ci(&cur->d_name, "self", 4);
}

static bool ksu_hideapps_match_tail_backward(const char *tail, struct dentry *parent,
                                           const struct qstr *name)
{
    const char *slash = strrchr(tail, '/');
    const char *leaf = slash ? slash + 1 : tail;
    struct dentry *cur = parent;
    int depth = 0;

    if (!ksu_hideapps_qstr_eq_ci(name, leaf, strlen(leaf)))
        return false;

    while (slash) {
        const char *seg = slash;
        size_t seg_len;

        if (++depth > 8 || !cur || IS_ROOT(cur))
            return false;
        while (seg > tail && seg[-1] != '/')
            seg--;
        seg_len = (size_t)(slash - seg);
        if (seg_len == 0 || !ksu_hideapps_qstr_eq_ci(&cur->d_name, seg, seg_len))
            return false;

        cur = READ_ONCE(cur->d_parent);
        slash = (seg > tail) ? (seg - 1) : NULL;
    }

    return ksu_hideapps_is_fuse_storage_root(cur);
}

static bool ksu_hideapps_is_android_pkg_dir(struct dentry *parent)
{
    struct dentry *grand;
    const char *pname;
    unsigned int plen;

    if (!parent || IS_ROOT(parent))
        return false;

    pname = parent->d_name.name;
    plen = parent->d_name.len;
    if (!((plen == 4 && !strncasecmp(pname, "data", 4)) ||
          (plen == 3 && !strncasecmp(pname, "obb", 3)) ||
          (plen == 5 && !strncasecmp(pname, "media", 5))))
        return false;

    grand = READ_ONCE(parent->d_parent);
    if (!grand || IS_ROOT(grand))
        return false;

    return ksu_hideapps_qstr_eq_ci(&grand->d_name, "Android", 7);
}

bool ksu_hideapps_should_hide_fuse_name(struct dentry *parent, const struct qstr *name)
{
    struct ksu_hideapp_fuse_rules *fr;
    bool is_android_dir;
    bool is_ext_fs;
    u32 eff = 0;
    u32 i;
    bool match = false;

    if (!static_branch_unlikely(&ksu_hideapps_active_key) || !parent || !name || !name->name ||
        !name->len || name->len >= KSU_HIDEAPPS_CUSTOM_PATH_LEN)
        return false;

    is_ext_fs = parent->d_sb && (parent->d_sb->s_magic == FUSE_SUPER_MAGIC ||
                                 parent->d_sb->s_magic == SDCARDFS_SUPER_MAGIC);
    is_android_dir = ksu_hideapps_is_android_pkg_dir(parent);
    if (!is_android_dir && !is_ext_fs)
        return false;

    if (!ksu_hideapps_current_eff_flags(&eff))
        return false;

    if (!(eff & (KSU_HIDEAPP_FLAG_VFS_AUTO_HIDE | KSU_HIDEAPP_FLAG_COMPANION_CLOAK |
                 KSU_HIDEAPP_FLAG_CUSTOM_VFS_PATHS)))
        return false;

    rcu_read_lock();
    fr = rcu_dereference(ksu_hideapps_fuse_rules);
    if (!fr)
        goto out_unlock;

    if (is_android_dir) {
        if (eff & KSU_HIDEAPP_FLAG_VFS_AUTO_HIDE) {
            for (i = 0; i < fr->mgr_count; i++) {
                if (ksu_hideapps_qstr_eq_ci(name, fr->mgr_pkgs[i], strlen(fr->mgr_pkgs[i]))) {
                    match = true;
                    goto out_unlock;
                }
            }
        }
        if (eff & KSU_HIDEAPP_FLAG_COMPANION_CLOAK) {
            for (i = 0; i < fr->cloak_count; i++) {
                if (ksu_hideapps_qstr_eq_ci(name, fr->cloak_pkgs[i], strlen(fr->cloak_pkgs[i]))) {
                    match = true;
                    goto out_unlock;
                }
            }
        }
    }

    if (is_ext_fs && (eff & KSU_HIDEAPP_FLAG_CUSTOM_VFS_PATHS)) {
        for (i = 0; i < fr->tail_count; i++) {
            if (ksu_hideapps_match_tail_backward(fr->tails[i], parent, name)) {
                match = true;
                goto out_unlock;
            }
        }
    }

out_unlock:
    rcu_read_unlock();
    return match;
}

static void ksu_hideapps_publish_fuse_rules_locked(void)
{
    struct ksu_hideapp_fuse_rules *new_fr, *old_fr;
    struct ksu_hideapp_cloak_pkg *cloak;
    struct ksu_hideapp_custom_path *cp;
    char tail[KSU_HIDEAPPS_CUSTOM_PATH_LEN];
    u32 i;

    new_fr = kvzalloc(sizeof(*new_fr), GFP_KERNEL);
    if (!new_fr)
        return;

    mutex_lock(&ksu_hideapps_mgr_pkg_mutex);
    new_fr->mgr_count = min_t(u32, ksu_hideapps_mgr_pkg_count, KSU_HIDEAPPS_MAX_MGR_PKGS);
    if (new_fr->mgr_count > 0) {
        memcpy(new_fr->mgr_pkgs, ksu_hideapps_mgr_pkgs,
               new_fr->mgr_count * sizeof(new_fr->mgr_pkgs[0]));
    } else {
        strscpy(new_fr->mgr_pkgs[0], KSU_PACKAGE_NAME, KSU_MAX_PACKAGE_NAME);
        new_fr->mgr_count = 1;
    }
    mutex_unlock(&ksu_hideapps_mgr_pkg_mutex);

    list_for_each_entry (cloak, &ksu_hideapps_cloak_pkgs, list) {
        if (new_fr->cloak_count >= KSU_HIDEAPPS_MAX_CLOAK_PKGS)
            break;
        strscpy(new_fr->cloak_pkgs[new_fr->cloak_count++], cloak->package, KSU_MAX_PACKAGE_NAME);
    }

    list_for_each_entry (cp, &ksu_hideapps_custom_paths, list) {
        bool dup = false;

        if (new_fr->tail_count >= KSU_HIDEAPPS_MAX_CUSTOM_PATHS)
            break;
        if (!ksu_hideapps_extract_storage_tail(cp->path, tail, sizeof(tail)))
            continue;
        for (i = 0; i < new_fr->tail_count; i++) {
            if (!strcasecmp(new_fr->tails[i], tail)) {
                dup = true;
                break;
            }
        }
        if (!dup)
            strscpy(new_fr->tails[new_fr->tail_count++], tail, KSU_HIDEAPPS_CUSTOM_PATH_LEN);
    }

    old_fr = rcu_dereference_protected(ksu_hideapps_fuse_rules,
                                       lockdep_is_held(&ksu_hideapps_mutex));
    rcu_assign_pointer(ksu_hideapps_fuse_rules, new_fr);
    if (old_fr)
        call_rcu(&old_fr->rcu, ksu_hideapps_fuse_rcu_free);
}

/* -------------------------------------------------------------------------
 * RCU Publication & Live Task Sync
 * ------------------------------------------------------------------------- */

static void ksu_hideapps_update_static_key_locked(void)
{
    bool want_active = ksu_hideapps_enabled && ksu_hideapps_count > 0;

    if (want_active) {
        if (!static_key_enabled(&ksu_hideapps_active_key))
            static_branch_enable(&ksu_hideapps_active_key);
    } else {
        if (static_key_enabled(&ksu_hideapps_active_key))
            static_branch_disable(&ksu_hideapps_active_key);
    }
}

static void ksu_hideapps_publish_bitmap_locked(void)
{
    struct ksu_hideapp_bitmap *new_bm, *old_bm;
    struct ksu_hideapp_entry *entry;
    u32 rule_cap = 0;
    u32 idx = 0;
    size_t alloc_sz;

    list_for_each_entry (entry, &ksu_hideapps_list, list) {
        uid_t appid = entry->appid;
        if (appid >= FIRST_APPLICATION_UID && appid <= LAST_APPLICATION_UID &&
            !is_uid_manager(appid))
            rule_cap++;
    }

    alloc_sz = sizeof(*new_bm) + (size_t)rule_cap * sizeof(struct ksu_hideapp_uid_rule);
    new_bm = kvzalloc(alloc_sz, GFP_KERNEL);
    if (!new_bm) {
        pr_err("hideapps: failed to allocate rcu policy table (%zu bytes)\n", alloc_sz);
        return;
    }

    new_bm->global_flags = READ_ONCE(ksu_hideapps_flags) & KSU_HIDEAPP_FLAGS_ALL;

    list_for_each_entry (entry, &ksu_hideapps_list, list) {
        uid_t appid = entry->appid;
        u32 eff;

        if (appid == KSU_INVALID_APPID)
            continue;
        if (appid < FIRST_APPLICATION_UID || appid > LAST_APPLICATION_UID)
            continue;
        if (unlikely(is_uid_manager(appid)))
            continue;
        if (test_bit(appid - FIRST_APPLICATION_UID, new_bm->bits))
            continue;

        set_bit(appid - FIRST_APPLICATION_UID, new_bm->bits);
        if (idx < rule_cap) {
            eff = ksu_hideapps_resolve_effective_flags(entry->profile, entry->flags,
                                                       new_bm->global_flags);
            new_bm->rules[idx].appid = appid;
            new_bm->rules[idx].eff_flags = eff;
            new_bm->rules[idx].profile = entry->profile;
            idx++;
        }
    }
    new_bm->rule_count = idx;
    if (idx > 1)
        sort(new_bm->rules, idx, sizeof(new_bm->rules[0]), ksu_hideapp_rule_cmp, NULL);

    old_bm = rcu_dereference_protected(ksu_hideapps_bitmap, lockdep_is_held(&ksu_hideapps_mutex));
    rcu_assign_pointer(ksu_hideapps_bitmap, new_bm);
    if (old_bm)
        call_rcu(&old_bm->rcu, ksu_hideapps_bitmap_rcu_free);

    ksu_hideapps_publish_fuse_rules_locked();
    ksu_hideapps_update_static_key_locked();
}

static void ksu_hideapps_sync_running_tasks(void)
{
    struct task_struct *p, *t;
    bool active = static_key_enabled(&ksu_hideapps_active_key);

    rcu_read_lock();
    for_each_process_thread (p, t) {
        uid_t uid = __task_cred(t)->uid.val;
        bool hidden = active && ksu_hideapps_is_uid_hidden(uid);

        if (hidden) {
            set_tsk_thread_flag(t, TIF_KSU_HIDEAPP);
            set_tsk_thread_flag(t, TIF_KSU_DISABLE_ESCAPE_WITH_ROOT);
#ifdef CONFIG_KSU_SUSFS
            set_tsk_thread_flag(t, TIF_PROC_NO_SU);
            set_tsk_thread_flag(t, TIF_PROC_UMOUNTED);
#endif
        } else if (test_tsk_thread_flag(t, TIF_KSU_HIDEAPP)) {
            clear_tsk_thread_flag(t, TIF_KSU_HIDEAPP);
            clear_tsk_thread_flag(t, TIF_KSU_DISABLE_ESCAPE_WITH_ROOT);
#ifdef CONFIG_KSU_SUSFS
            if (is_uid_manager(uid) || __ksu_is_allow_uid(uid))
                clear_tsk_thread_flag(t, TIF_PROC_NO_SU);
#endif
        }
    }
    rcu_read_unlock();
}

/* -------------------------------------------------------------------------
 * Package / UID Resolution
 * ------------------------------------------------------------------------- */

static void ksu_hideapps_update_mgr_snapshot_from_uids(struct list_head *uid_list)
{
    struct ksu_hideapp_mgr_uids *new_mgrs, *old_mgrs;
    struct uid_data *np;
    u32 i;

    new_mgrs = kzalloc(sizeof(*new_mgrs), GFP_KERNEL);
    if (!new_mgrs)
        return;

    mutex_lock(&ksu_hideapps_mgr_pkg_mutex);
    ksu_hideapps_mgr_pkg_count = 0;

    strscpy(ksu_hideapps_mgr_pkgs[ksu_hideapps_mgr_pkg_count++], KSU_PACKAGE_NAME,
            KSU_MAX_PACKAGE_NAME);

    if (ksu_is_manager_appid_valid())
        new_mgrs->appids[new_mgrs->count++] = ksu_get_manager_appid();

    if (uid_list) {
        list_for_each_entry (np, uid_list, list) {
            uid_t appid = np->uid % PER_USER_RANGE;
            bool is_mgr = is_uid_manager(np->uid);

            if (!is_mgr && strcmp(np->package, KSU_PACKAGE_NAME) != 0)
                continue;

            if (is_mgr && new_mgrs->count < KSU_HIDEAPPS_MAX_MGR_PKGS) {
                bool dup_uid = false;
                for (i = 0; i < new_mgrs->count; i++) {
                    if (new_mgrs->appids[i] == appid) {
                        dup_uid = true;
                        break;
                    }
                }
                if (!dup_uid)
                    new_mgrs->appids[new_mgrs->count++] = appid;
            }

            if (ksu_hideapps_mgr_pkg_count < KSU_HIDEAPPS_MAX_MGR_PKGS) {
                bool dup_pkg = false;
                for (i = 0; i < ksu_hideapps_mgr_pkg_count; i++) {
                    if (!strcmp(ksu_hideapps_mgr_pkgs[i], np->package)) {
                        dup_pkg = true;
                        break;
                    }
                }
                if (!dup_pkg)
                    strscpy(ksu_hideapps_mgr_pkgs[ksu_hideapps_mgr_pkg_count++], np->package,
                            KSU_MAX_PACKAGE_NAME);
            }
        }
    }

    old_mgrs = rcu_dereference_protected(ksu_hideapps_mgr_uids,
                                         lockdep_is_held(&ksu_hideapps_mgr_pkg_mutex));
    rcu_assign_pointer(ksu_hideapps_mgr_uids, new_mgrs);
    mutex_unlock(&ksu_hideapps_mgr_pkg_mutex);

    if (old_mgrs)
        kfree_rcu(old_mgrs, rcu);
}

static void ksu_hideapps_resolve_from_uid_list_locked(struct list_head *uid_list)
{
    struct ksu_hideapp_entry *entry;
    struct ksu_hideapp_cloak_pkg *c;
    struct ksu_hideapp_cloak_uids *new_cloaks, *old_cloaks;
    struct uid_data *np;

    list_for_each_entry (entry, &ksu_hideapps_list, list) {
        entry->appid = KSU_INVALID_APPID;
        if (!uid_list)
            continue;
        list_for_each_entry (np, uid_list, list) {
            if (!strcmp(entry->package, np->package)) {
                entry->appid = np->uid % PER_USER_RANGE;
                break;
            }
        }
    }

    new_cloaks = kzalloc(sizeof(*new_cloaks), GFP_KERNEL);
    if (!new_cloaks)
        return;

    list_for_each_entry (c, &ksu_hideapps_cloak_pkgs, list) {
        c->appid = KSU_INVALID_APPID;
        if (!uid_list)
            continue;
        list_for_each_entry (np, uid_list, list) {
            if (!strcmp(c->package, np->package)) {
                uid_t appid = np->uid % PER_USER_RANGE;
                c->appid = appid;
                if (new_cloaks->count < KSU_HIDEAPPS_MAX_CLOAK_PKGS &&
                    !is_uid_manager(appid)) {
                    bool dup = false;
                    u32 i;
                    for (i = 0; i < new_cloaks->count; i++) {
                        if (new_cloaks->appids[i] == appid) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup)
                        new_cloaks->appids[new_cloaks->count++] = appid;
                }
                break;
            }
        }
    }

    old_cloaks = rcu_dereference_protected(ksu_hideapps_cloak_uids,
                                           lockdep_is_held(&ksu_hideapps_mutex));
    rcu_assign_pointer(ksu_hideapps_cloak_uids, new_cloaks);
    if (old_cloaks)
        kfree_rcu(old_cloaks, rcu);
}

static int ksu_hideapps_read_packages_list(struct list_head *uid_list)
{
    const struct cred *saved;
    struct file *fp;
    char chr = 0;
    loff_t pos = 0;
    loff_t line_start = 0;
    char buf[KSU_MAX_PACKAGE_NAME];

    if (!ksu_cred)
        return -ENOENT;

    saved = override_creds(ksu_cred);
    fp = filp_open(KSU_HIDEAPPS_PACKAGES_LIST, O_RDONLY, 0);
    if (IS_ERR(fp)) {
        int err = PTR_ERR(fp);
        revert_creds(saved);
        return err;
    }

    for (;;) {
        ssize_t count = ksu_kernel_read_compat(fp, &chr, sizeof(chr), &pos);
        if (count != sizeof(chr))
            break;
        if (chr != '\n')
            continue;

        count = ksu_kernel_read_compat(fp, buf, sizeof(buf) - 1, &line_start);
        if (count <= 0)
            break;
        buf[count] = '\0';
        line_start = pos;

        {
            char *tmp = buf;
            char *package = strsep(&tmp, " ");
            char *uid_str = strsep(&tmp, " ");
            u32 uid_val;
            struct uid_data *data;

            if (!package || !uid_str)
                continue;
            if (kstrtou32(uid_str, 10, &uid_val))
                continue;

            data = kzalloc(sizeof(*data), GFP_KERNEL);
            if (!data)
                break;
            data->uid = uid_val;
            strscpy(data->package, package, sizeof(data->package));
            list_add_tail(&data->list, uid_list);
        }
    }

    filp_close(fp, NULL);
    revert_creds(saved);
    return 0;
}

static void ksu_hideapps_free_uid_list(struct list_head *uid_list)
{
    struct uid_data *np, *n;

    list_for_each_entry_safe (np, n, uid_list, list) {
        list_del(&np->list);
        kfree(np);
    }
}

static void ksu_hideapps_resolve_uids_locked(void)
{
    LIST_HEAD(uid_list);

    if (ksu_hideapps_read_packages_list(&uid_list) == 0) {
        ksu_hideapps_update_mgr_snapshot_from_uids(&uid_list);
        ksu_hideapps_resolve_from_uid_list_locked(&uid_list);
        ksu_hideapps_free_uid_list(&uid_list);
    } else {
        ksu_hideapps_update_mgr_snapshot_from_uids(NULL);
        ksu_hideapps_resolve_from_uid_list_locked(NULL);
    }
}

/* -------------------------------------------------------------------------
 * Automatic VFS Inode Marking (Core, Custom Paths, Companion Cloak)
 * ------------------------------------------------------------------------- */

static bool ksu_hideapps_set_path_bit(const char *pathname, int bit)
{
    struct path path;
    struct inode *inode;
    bool marked = false;

    if (!pathname || !pathname[0])
        return false;

    if (kern_path(pathname, LOOKUP_FOLLOW, &path))
        return false;

    inode = d_backing_inode(path.dentry);
    if (inode && inode->i_mapping) {
        set_bit(bit, &inode->i_mapping->flags);
        marked = true;
    }
    path_put(&path);
    return marked;
}

static void ksu_hideapps_clear_path_bit(const char *pathname, int bit)
{
    struct path path;
    struct inode *inode;
    const struct cred *saved;

    if (!ksu_cred || !pathname || !pathname[0])
        return;

    saved = override_creds(ksu_cred);
    if (!kern_path(pathname, LOOKUP_FOLLOW, &path)) {
        inode = d_backing_inode(path.dentry);
        if (inode && inode->i_mapping)
            clear_bit(bit, &inode->i_mapping->flags);
        path_put(&path);
    }
    revert_creds(saved);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define HIDEAPPS_FILLDIR_RET bool
#define HIDEAPPS_FILLDIR_CONT true
#else
#define HIDEAPPS_FILLDIR_RET int
#define HIDEAPPS_FILLDIR_CONT 0
#endif

struct hideapps_user_scan_ctx {
    struct dir_context ctx;
    u32 user_ids[KSU_HIDEAPPS_MAX_USER_SCAN];
    u32 count;
};

static HIDEAPPS_FILLDIR_RET ksu_hideapps_user_dir_actor(struct dir_context *ctx, const char *name,
                                                        int namelen, loff_t off, u64 ino,
                                                        unsigned int d_type)
{
    struct hideapps_user_scan_ctx *scan = container_of(ctx, struct hideapps_user_scan_ctx, ctx);
    char num_buf[16];
    u32 uid_val;
    u32 i;

    if (scan->count >= KSU_HIDEAPPS_MAX_USER_SCAN)
        return HIDEAPPS_FILLDIR_CONT;
    if (namelen <= 0 || namelen >= (int)sizeof(num_buf))
        return HIDEAPPS_FILLDIR_CONT;

    memcpy(num_buf, name, namelen);
    num_buf[namelen] = '\0';
    for (i = 0; i < (u32)namelen; i++) {
        if (!isdigit((unsigned char)num_buf[i]))
            return HIDEAPPS_FILLDIR_CONT;
    }
    if (kstrtou32(num_buf, 10, &uid_val))
        return HIDEAPPS_FILLDIR_CONT;

    for (i = 0; i < scan->count; i++) {
        if (scan->user_ids[i] == uid_val)
            return HIDEAPPS_FILLDIR_CONT;
    }
    scan->user_ids[scan->count++] = uid_val;
    return HIDEAPPS_FILLDIR_CONT;
}

static void ksu_hideapps_collect_user_ids(const char *root_dir, struct hideapps_user_scan_ctx *scan)
{
    struct file *file;

    file = ksu_filp_open_nonotify(root_dir, O_RDONLY | O_NOFOLLOW | O_NOATIME | O_DIRECTORY);
    if (IS_ERR(file))
        return;
    iterate_dir(file, &scan->ctx);
    filp_close(file, NULL);
}

#define KSU_HIDEAPPS_MAX_SCAN_DIRS 4096U

struct hideapps_scan_path {
    struct list_head list;
    char path[KSU_HIDEAPPS_DATA_PATH_LEN];
    int depth;
};

struct hideapps_app_scan_ctx {
    struct dir_context ctx;
    const char *parent_dir;
    char (*pkgs)[KSU_MAX_PACKAGE_NAME];
    u32 pkg_count;
    int depth;
    u32 child_count;
    u32 *queued_dirs;
    struct list_head *mark_list;
    struct list_head *dir_queue;
    char sub_path[KSU_HIDEAPPS_DATA_PATH_LEN];
    char pkg[KSU_MAX_PACKAGE_NAME];
};

static bool ksu_hideapps_pkg_in_list(const char *pkg, char (*list)[KSU_MAX_PACKAGE_NAME], u32 count)
{
    u32 i;

    for (i = 0; i < count; i++) {
        if (!strcmp(pkg, list[i]))
            return true;
    }
    return false;
}

static HIDEAPPS_FILLDIR_RET ksu_hideapps_app_dir_actor(struct dir_context *ctx, const char *name,
                                                       int namelen, loff_t off, u64 ino,
                                                       unsigned int d_type)
{
    struct hideapps_app_scan_ctx *scan = container_of(ctx, struct hideapps_app_scan_ctx, ctx);
    struct hideapps_scan_path *item;

    if ((namelen == 1 && name[0] == '.') || (namelen == 2 && name[0] == '.' && name[1] == '.'))
        return HIDEAPPS_FILLDIR_CONT;

    scan->child_count++;

    if (d_type != DT_DIR && d_type != DT_UNKNOWN)
        return HIDEAPPS_FILLDIR_CONT;

    if (snprintf(scan->sub_path, sizeof(scan->sub_path), "%s/%.*s", scan->parent_dir, namelen,
                 name) >= (int)sizeof(scan->sub_path))
        return HIDEAPPS_FILLDIR_CONT;

    if (get_pkg_from_apk_dir_path(scan->pkg, scan->sub_path) >= 0 &&
        ksu_hideapps_pkg_in_list(scan->pkg, scan->pkgs, scan->pkg_count)) {
        item = kmalloc(sizeof(*item), GFP_NOFS | __GFP_NOWARN);
        if (item) {
            strscpy(item->path, scan->sub_path, sizeof(item->path));
            item->depth = 0;
            list_add_tail(&item->list, scan->mark_list);
        }
        return HIDEAPPS_FILLDIR_CONT;
    }

    if (scan->depth > 0 && namelen >= 2 && name[0] == '~' && name[1] == '~' &&
        *scan->queued_dirs < KSU_HIDEAPPS_MAX_SCAN_DIRS) {
        item = kmalloc(sizeof(*item), GFP_NOFS | __GFP_NOWARN);
        if (item) {
            strscpy(item->path, scan->sub_path, sizeof(item->path));
            item->depth = scan->depth - 1;
            list_add_tail(&item->list, scan->dir_queue);
            (*scan->queued_dirs)++;
        }
    }

    return HIDEAPPS_FILLDIR_CONT;
}

static void ksu_hideapps_scan_data_app_dir(const char *dir_path, int depth, int bit,
                                           char (*pkgs)[KSU_MAX_PACKAGE_NAME], u32 pkg_count,
                                           u32 *marked_total)
{
    LIST_HEAD(dir_queue);
    struct hideapps_app_scan_ctx *scan;
    struct hideapps_scan_path *root, *cur, *n;
    u32 queued_dirs = 0;

    if (pkg_count == 0)
        return;

    scan = kzalloc(sizeof(*scan), GFP_KERNEL);
    root = kmalloc(sizeof(*root), GFP_KERNEL);
    if (!scan || !root) {
        kfree(scan);
        kfree(root);
        return;
    }

    strscpy(root->path, dir_path, sizeof(root->path));
    root->depth = depth;
    list_add_tail(&root->list, &dir_queue);
    queued_dirs = 1;

    while (!list_empty(&dir_queue)) {
        LIST_HEAD(mark_list);
        struct file *file;
        struct hideapps_scan_path *mark, *mn;
        bool matched_pkg = false;

        cur = list_first_entry(&dir_queue, struct hideapps_scan_path, list);
        list_del(&cur->list);

        file = ksu_filp_open_nonotify(cur->path, O_RDONLY | O_NOFOLLOW | O_NOATIME | O_DIRECTORY);
        if (IS_ERR(file)) {
            kfree(cur);
            continue;
        }

        scan->ctx.actor = ksu_hideapps_app_dir_actor;
        scan->ctx.pos = 0;
        scan->parent_dir = cur->path;
        scan->pkgs = pkgs;
        scan->pkg_count = pkg_count;
        scan->depth = cur->depth;
        scan->child_count = 0;
        scan->queued_dirs = &queued_dirs;
        scan->mark_list = &mark_list;
        scan->dir_queue = &dir_queue;

        iterate_dir(file, &scan->ctx);
        filp_close(file, NULL);

        list_for_each_entry_safe (mark, mn, &mark_list, list) {
            if (ksu_hideapps_set_path_bit(mark->path, bit) && marked_total)
                (*marked_total)++;
            matched_pkg = true;
            list_del(&mark->list);
            kfree(mark);
        }

        if (matched_pkg && scan->child_count == 1 && strncmp(cur->path, "/data/app/~~", 12) == 0) {
            if (ksu_hideapps_set_path_bit(cur->path, bit) && marked_total)
                (*marked_total)++;
        }

        kfree(cur);
    }

    list_for_each_entry_safe (cur, n, &dir_queue, list) {
        list_del(&cur->list);
        kfree(cur);
    }
    kfree(scan);
}

static void ksu_hideapps_mark_pkg_data_trees(char (*pkgs)[KSU_MAX_PACKAGE_NAME], u32 pkg_count,
                                             const u32 *user_ids, u32 user_count, int bit,
                                             u32 *marked_total)
{
    char path_buf[KSU_HIDEAPPS_DATA_PATH_LEN];
    u32 i, u;

    for (i = 0; i < pkg_count; i++) {
        const char *pkg = pkgs[i];

        if (!pkg[0])
            continue;

        snprintf(path_buf, sizeof(path_buf), "/data/data/%s", pkg);
        if (ksu_hideapps_set_path_bit(path_buf, bit))
            (*marked_total)++;

        for (u = 0; u < user_count; u++) {
            u32 uid_dir = user_ids[u];

            snprintf(path_buf, sizeof(path_buf), "/data/user/%u/%s", uid_dir, pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/data/user_de/%u/%s", uid_dir, pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/data/media/%u/Android/data/%s", uid_dir, pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/data/media/%u/Android/obb/%s", uid_dir, pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/data/media/%u/Android/media/%s", uid_dir, pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/storage/emulated/%u/Android/data/%s", uid_dir,
                     pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/storage/emulated/%u/Android/obb/%s", uid_dir,
                     pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/storage/emulated/%u/Android/media/%s", uid_dir,
                     pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
            snprintf(path_buf, sizeof(path_buf), "/mnt/user/%u/emulated/%u/Android/data/%s",
                     uid_dir, uid_dir, pkg);
            if (ksu_hideapps_set_path_bit(path_buf, bit))
                (*marked_total)++;
        }

        snprintf(path_buf, sizeof(path_buf), "/sdcard/Android/data/%s", pkg);
        if (ksu_hideapps_set_path_bit(path_buf, bit))
            (*marked_total)++;
        snprintf(path_buf, sizeof(path_buf), "/sdcard/Android/obb/%s", pkg);
        if (ksu_hideapps_set_path_bit(path_buf, bit))
            (*marked_total)++;
        snprintf(path_buf, sizeof(path_buf), "/sdcard/Android/media/%s", pkg);
        if (ksu_hideapps_set_path_bit(path_buf, bit))
            (*marked_total)++;
    }
}

void ksu_hideapps_refresh_vfs_marks(void)
{
    static const char *const static_paths[] = {
        "/data/adb",
        "/data/system/kazezygisk",
        "/data/system/nyazygisk",
        "/metadata/vold/ksu",
        "/metadata/watchdog/ksu",
        "/metadata/ksu",
        "/debug_ramdisk/su",
        "/debug_ramdisk/.magisk",
    };
    const struct cred *saved;
    char (*mgr_pkgs)[KSU_MAX_PACKAGE_NAME];
    char (*cloak_pkgs)[KSU_MAX_PACKAGE_NAME];
    char (*custom_paths)[KSU_HIDEAPPS_CUSTOM_PATH_LEN];
    struct hideapps_user_scan_ctx user_scan = {
        .ctx.actor = ksu_hideapps_user_dir_actor,
        .count = 0,
    };
    struct ksu_hideapp_custom_path *cp;
    struct ksu_hideapp_cloak_pkg *cloak;
    u32 mgr_count = 0;
    u32 cloak_count = 0;
    u32 path_count = 0;
    u32 marked_total = 0;
    u32 i;

    if (!ksu_cred || !static_key_enabled(&ksu_hideapps_active_key))
        return;

    mgr_pkgs = kcalloc(KSU_HIDEAPPS_MAX_MGR_PKGS, sizeof(*mgr_pkgs), GFP_KERNEL);
    cloak_pkgs = kcalloc(KSU_HIDEAPPS_MAX_CLOAK_PKGS, sizeof(*cloak_pkgs), GFP_KERNEL);
    custom_paths = kcalloc(KSU_HIDEAPPS_MAX_CUSTOM_PATHS, sizeof(*custom_paths), GFP_KERNEL);
    if (!mgr_pkgs || !cloak_pkgs || !custom_paths) {
        kfree(mgr_pkgs);
        kfree(cloak_pkgs);
        kfree(custom_paths);
        return;
    }

    mutex_lock(&ksu_hideapps_mgr_pkg_mutex);
    mgr_count = min_t(u32, ksu_hideapps_mgr_pkg_count, KSU_HIDEAPPS_MAX_MGR_PKGS);
    if (mgr_count > 0)
        memcpy(mgr_pkgs, ksu_hideapps_mgr_pkgs, mgr_count * sizeof(*mgr_pkgs));
    mutex_unlock(&ksu_hideapps_mgr_pkg_mutex);

    if (mgr_count == 0) {
        strscpy(mgr_pkgs[0], KSU_PACKAGE_NAME, KSU_MAX_PACKAGE_NAME);
        mgr_count = 1;
    }

    mutex_lock(&ksu_hideapps_mutex);
    list_for_each_entry (cloak, &ksu_hideapps_cloak_pkgs, list) {
        if (cloak_count >= KSU_HIDEAPPS_MAX_CLOAK_PKGS)
            break;
        strscpy(cloak_pkgs[cloak_count++], cloak->package, KSU_MAX_PACKAGE_NAME);
    }
    list_for_each_entry (cp, &ksu_hideapps_custom_paths, list) {
        if (path_count >= KSU_HIDEAPPS_MAX_CUSTOM_PATHS)
            break;
        strscpy(custom_paths[path_count++], cp->path, KSU_HIDEAPPS_CUSTOM_PATH_LEN);
    }
    mutex_unlock(&ksu_hideapps_mutex);

    saved = override_creds(ksu_cred);

    /* Always include user 0, plus discover Work Profile / Dual App user IDs */
    user_scan.user_ids[user_scan.count++] = 0;
    ksu_hideapps_collect_user_ids("/data/user", &user_scan);
    ksu_hideapps_collect_user_ids("/data/user_de", &user_scan);

    for (i = 0; i < ARRAY_SIZE(static_paths); i++) {
        if (ksu_hideapps_set_path_bit(static_paths[i], AS_FLAGS_KSU_HIDEAPP_PATH))
            marked_total++;
    }

    ksu_hideapps_mark_pkg_data_trees(mgr_pkgs, mgr_count, user_scan.user_ids, user_scan.count,
                                     AS_FLAGS_KSU_HIDEAPP_PATH, &marked_total);
    ksu_hideapps_scan_data_app_dir("/data/app", 1, AS_FLAGS_KSU_HIDEAPP_PATH, mgr_pkgs, mgr_count,
                                   &marked_total);

    if (cloak_count > 0) {
        ksu_hideapps_mark_pkg_data_trees(cloak_pkgs, cloak_count, user_scan.user_ids,
                                         user_scan.count, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH,
                                         &marked_total);
        ksu_hideapps_scan_data_app_dir("/data/app", 1, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH, cloak_pkgs,
                                       cloak_count, &marked_total);
    }

    for (i = 0; i < path_count; i++) {
        if (ksu_hideapps_set_path_bit(custom_paths[i], AS_FLAGS_KSU_HIDEAPP_CUSTOM_PATH))
            marked_total++;
    }

    revert_creds(saved);
    atomic_set(&ksu_hideapps_last_vfs_inodes, (int)marked_total);
    kfree(mgr_pkgs);
    kfree(cloak_pkgs);
    kfree(custom_paths);
}

static void ksu_hideapps_vfs_work_fn(struct work_struct *work)
{
    ksu_hideapps_refresh_vfs_marks();
}

void ksu_hideapps_schedule_vfs_refresh(void)
{
    if (!static_key_enabled(&ksu_hideapps_active_key))
        return;
    if (!work_pending(&ksu_hideapps_vfs_work))
        schedule_work(&ksu_hideapps_vfs_work);
}

/* -------------------------------------------------------------------------
 * Persistent Storage: /data/adb/ksu/.hideapps (v2, seamless v1 upgrade)
 * ------------------------------------------------------------------------- */

static void ksu_hideapps_persist_work_fn(struct work_struct *work)
{
    struct ksu_hideapps_file_hdr_v2 hdr;
    struct ksu_hideapp_entry *entry;
    struct ksu_hideapp_custom_path *cp;
    struct ksu_hideapp_cloak_pkg *cloak;
    const struct cred *saved;
    struct file *fp;
    loff_t off = 0;
    char *snapshot = NULL;
    size_t snap_len = 0, snap_cap = 0;

    if (!ksu_cred)
        return;

    mutex_lock(&ksu_hideapps_mutex);
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = KSU_HIDEAPPS_MAGIC;
    hdr.version = KSU_HIDEAPPS_VERSION_V2;
    hdr.enabled = ksu_hideapps_enabled ? 1U : 0U;
    hdr.flags = ksu_hideapps_flags;
    hdr.count = ksu_hideapps_count;
    hdr.custom_path_count = ksu_hideapps_custom_path_count;
    hdr.cloak_pkg_count = ksu_hideapps_cloak_pkg_count;
    hdr.reserved = KSU_HIDEAPPS_V2_FLAG_REV_31;

    list_for_each_entry (entry, &ksu_hideapps_list, list) {
        snap_cap += sizeof(__u32) * 2 + sizeof(__u16) + strlen(entry->package);
    }
    list_for_each_entry (cp, &ksu_hideapps_custom_paths, list) {
        snap_cap += sizeof(__u16) + strlen(cp->path);
    }
    list_for_each_entry (cloak, &ksu_hideapps_cloak_pkgs, list) {
        snap_cap += sizeof(__u16) + strlen(cloak->package);
    }

    if (snap_cap > 0) {
        snapshot = kvmalloc(snap_cap, GFP_KERNEL);
        if (!snapshot) {
            mutex_unlock(&ksu_hideapps_mutex);
            pr_err("hideapps: failed to alloc persist buffer\n");
            return;
        }
        list_for_each_entry (entry, &ksu_hideapps_list, list) {
            __u32 prof = entry->profile;
            __u32 pflags = entry->flags;
            __u16 plen = (__u16)strlen(entry->package);

            memcpy(snapshot + snap_len, &prof, sizeof(prof));
            snap_len += sizeof(prof);
            memcpy(snapshot + snap_len, &pflags, sizeof(pflags));
            snap_len += sizeof(pflags);
            memcpy(snapshot + snap_len, &plen, sizeof(plen));
            snap_len += sizeof(plen);
            memcpy(snapshot + snap_len, entry->package, plen);
            snap_len += plen;
        }
        list_for_each_entry (cp, &ksu_hideapps_custom_paths, list) {
            __u16 len = (__u16)strlen(cp->path);

            memcpy(snapshot + snap_len, &len, sizeof(len));
            snap_len += sizeof(len);
            memcpy(snapshot + snap_len, cp->path, len);
            snap_len += len;
        }
        list_for_each_entry (cloak, &ksu_hideapps_cloak_pkgs, list) {
            __u16 plen = (__u16)strlen(cloak->package);

            memcpy(snapshot + snap_len, &plen, sizeof(plen));
            snap_len += sizeof(plen);
            memcpy(snapshot + snap_len, cloak->package, plen);
            snap_len += plen;
        }
    }
    mutex_unlock(&ksu_hideapps_mutex);

    saved = override_creds(ksu_cred);
    fp = filp_open(KSU_HIDEAPPS_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (IS_ERR(fp)) {
        pr_err("hideapps: open %s for write failed: %ld\n", KSU_HIDEAPPS_FILE, PTR_ERR(fp));
        goto out_revert;
    }

    if (ksu_kernel_write_compat(fp, &hdr, sizeof(hdr), &off) != sizeof(hdr)) {
        pr_err("hideapps: short write header to %s\n", KSU_HIDEAPPS_FILE);
        goto out_close;
    }

    if (snap_len > 0 && ksu_kernel_write_compat(fp, snapshot, snap_len, &off) != (ssize_t)snap_len)
        pr_err("hideapps: short write payload to %s\n", KSU_HIDEAPPS_FILE);

out_close:
    filp_close(fp, NULL);
out_revert:
    revert_creds(saved);
    kvfree(snapshot);
}

static void ksu_hideapps_schedule_persist(void)
{
    schedule_work(&ksu_hideapps_persist_work);
}

/* -------------------------------------------------------------------------
 * In-Memory Mutators (hold ksu_hideapps_mutex)
 * ------------------------------------------------------------------------- */

static void ksu_hideapps_clear_list_locked(void)
{
    struct ksu_hideapp_entry *entry, *tmp;

    list_for_each_entry_safe (entry, tmp, &ksu_hideapps_list, list) {
        list_del(&entry->list);
        kfree(entry);
    }
    ksu_hideapps_count = 0;
}

static void ksu_hideapps_clear_custom_paths_locked(void)
{
    struct ksu_hideapp_custom_path *cp, *tmp;

    list_for_each_entry_safe (cp, tmp, &ksu_hideapps_custom_paths, list) {
        ksu_hideapps_clear_path_bit(cp->path, AS_FLAGS_KSU_HIDEAPP_CUSTOM_PATH);
        list_del(&cp->list);
        kfree(cp);
    }
    ksu_hideapps_custom_path_count = 0;
}

static void ksu_hideapps_clear_cloak_pkgs_locked(void)
{
    struct ksu_hideapp_cloak_pkg *cloak, *tmp;
    char path_buf[KSU_HIDEAPPS_DATA_PATH_LEN];

    list_for_each_entry_safe (cloak, tmp, &ksu_hideapps_cloak_pkgs, list) {
        snprintf(path_buf, sizeof(path_buf), "/data/data/%s", cloak->package);
        ksu_hideapps_clear_path_bit(path_buf, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH);
        snprintf(path_buf, sizeof(path_buf), "/data/user/0/%s", cloak->package);
        ksu_hideapps_clear_path_bit(path_buf, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH);
        snprintf(path_buf, sizeof(path_buf), "/data/user_de/0/%s", cloak->package);
        ksu_hideapps_clear_path_bit(path_buf, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH);
        list_del(&cloak->list);
        kfree(cloak);
    }
    ksu_hideapps_cloak_pkg_count = 0;
}

static int ksu_hideapps_add_entry_locked(const char *pkg, u32 profile, u32 custom_flags)
{
    struct ksu_hideapp_entry *entry;

    if (!ksu_hideapp_package_valid(pkg))
        return -EINVAL;
    if (ksu_hideapp_is_protected_manager_pkg(pkg))
        return -EPERM;
    if (profile > KSU_HIDEAPP_PROFILE_MAX)
        profile = KSU_HIDEAPP_PROFILE_GLOBAL;

    list_for_each_entry (entry, &ksu_hideapps_list, list) {
        if (!strcmp(entry->package, pkg)) {
            if (profile != KSU_HIDEAPP_PROFILE_GLOBAL || custom_flags != 0) {
                entry->profile = profile;
                entry->flags = custom_flags & KSU_HIDEAPP_FLAGS_ALL;
            }
            return 0;
        }
    }

    if (ksu_hideapps_count >= KSU_HIDEAPPS_MAX_ENTRIES)
        return -ENOSPC;

    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry)
        return -ENOMEM;

    strscpy(entry->package, pkg, sizeof(entry->package));
    entry->appid = KSU_INVALID_APPID;
    entry->profile = profile;
    entry->flags = (custom_flags != 0) ? (custom_flags & KSU_HIDEAPP_FLAGS_ALL)
                                       : ksu_hideapps_resolve_effective_flags(profile, 0,
                                                                              ksu_hideapps_flags);
    list_add_tail(&entry->list, &ksu_hideapps_list);
    ksu_hideapps_count++;
    return 0;
}

static int ksu_hideapps_del_entry_locked(const char *pkg)
{
    struct ksu_hideapp_entry *entry, *tmp;

    if (!ksu_hideapp_package_valid(pkg))
        return -EINVAL;

    list_for_each_entry_safe (entry, tmp, &ksu_hideapps_list, list) {
        if (!strcmp(entry->package, pkg)) {
            list_del(&entry->list);
            kfree(entry);
            ksu_hideapps_count--;
            return 0;
        }
    }
    return 0;
}

static int ksu_hideapps_add_custom_path_locked(const char *path)
{
    struct ksu_hideapp_custom_path *cp;

    if (!ksu_hideapp_custom_path_valid(path))
        return -EINVAL;

    list_for_each_entry (cp, &ksu_hideapps_custom_paths, list) {
        if (!strcmp(cp->path, path))
            return 0;
    }

    if (ksu_hideapps_custom_path_count >= KSU_HIDEAPPS_MAX_CUSTOM_PATHS)
        return -ENOSPC;

    cp = kzalloc(sizeof(*cp), GFP_KERNEL);
    if (!cp)
        return -ENOMEM;

    strscpy(cp->path, path, sizeof(cp->path));
    list_add_tail(&cp->list, &ksu_hideapps_custom_paths);
    ksu_hideapps_custom_path_count++;
    return 0;
}

static int ksu_hideapps_del_custom_path_locked(const char *path)
{
    struct ksu_hideapp_custom_path *cp, *tmp;

    if (!ksu_hideapp_custom_path_valid(path))
        return -EINVAL;

    list_for_each_entry_safe (cp, tmp, &ksu_hideapps_custom_paths, list) {
        if (!strcmp(cp->path, path)) {
            ksu_hideapps_clear_path_bit(cp->path, AS_FLAGS_KSU_HIDEAPP_CUSTOM_PATH);
            list_del(&cp->list);
            kfree(cp);
            ksu_hideapps_custom_path_count--;
            return 0;
        }
    }
    return 0;
}

static int ksu_hideapps_add_cloak_pkg_locked(const char *pkg)
{
    struct ksu_hideapp_cloak_pkg *cloak;

    if (!ksu_hideapp_package_valid(pkg))
        return -EINVAL;
    if (ksu_hideapp_is_protected_manager_pkg(pkg))
        return -EPERM;

    list_for_each_entry (cloak, &ksu_hideapps_cloak_pkgs, list) {
        if (!strcmp(cloak->package, pkg))
            return 0;
    }

    if (ksu_hideapps_cloak_pkg_count >= KSU_HIDEAPPS_MAX_CLOAK_PKGS)
        return -ENOSPC;

    cloak = kzalloc(sizeof(*cloak), GFP_KERNEL);
    if (!cloak)
        return -ENOMEM;

    strscpy(cloak->package, pkg, sizeof(cloak->package));
    cloak->appid = KSU_INVALID_APPID;
    list_add_tail(&cloak->list, &ksu_hideapps_cloak_pkgs);
    ksu_hideapps_cloak_pkg_count++;
    return 0;
}

static int ksu_hideapps_del_cloak_pkg_locked(const char *pkg)
{
    struct ksu_hideapp_cloak_pkg *cloak, *tmp;
    char path_buf[KSU_HIDEAPPS_DATA_PATH_LEN];

    if (!ksu_hideapp_package_valid(pkg))
        return -EINVAL;

    list_for_each_entry_safe (cloak, tmp, &ksu_hideapps_cloak_pkgs, list) {
        if (!strcmp(cloak->package, pkg)) {
            snprintf(path_buf, sizeof(path_buf), "/data/data/%s", pkg);
            ksu_hideapps_clear_path_bit(path_buf, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH);
            snprintf(path_buf, sizeof(path_buf), "/data/user/0/%s", pkg);
            ksu_hideapps_clear_path_bit(path_buf, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH);
            snprintf(path_buf, sizeof(path_buf), "/data/user_de/0/%s", pkg);
            ksu_hideapps_clear_path_bit(path_buf, AS_FLAGS_KSU_HIDEAPP_CLOAK_PATH);
            list_del(&cloak->list);
            kfree(cloak);
            ksu_hideapps_cloak_pkg_count--;
            return 0;
        }
    }
    return 0;
}

void ksu_hideapps_load(void)
{
    const struct cred *saved;
    struct file *fp;
    struct ksu_hideapps_file_hdr_v1 hdr1;
    struct ksu_hideapps_file_hdr_v2 hdr2;
    loff_t off = 0;
    u32 i;
    char pkg[KSU_MAX_PACKAGE_NAME];
    char custom_path[KSU_HIDEAPPS_CUSTOM_PATH_LEN];

    if (!ksu_cred)
        return;

    saved = override_creds(ksu_cred);
    fp = filp_open(KSU_HIDEAPPS_FILE, O_RDONLY, 0);
    if (IS_ERR(fp)) {
        revert_creds(saved);
        mutex_lock(&ksu_hideapps_mutex);
        ksu_hideapps_resolve_uids_locked();
        ksu_hideapps_publish_bitmap_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        pr_info("hideapps: no persisted config at %s (starting clean)\n", KSU_HIDEAPPS_FILE);
        return;
    }

    if (ksu_kernel_read_compat(fp, &hdr1, sizeof(hdr1), &off) != sizeof(hdr1) ||
        hdr1.magic != KSU_HIDEAPPS_MAGIC) {
        pr_err("hideapps: invalid config file header\n");
        filp_close(fp, NULL);
        revert_creds(saved);
        return;
    }

    mutex_lock(&ksu_hideapps_mutex);
    ksu_hideapps_clear_list_locked();
    ksu_hideapps_clear_custom_paths_locked();
    ksu_hideapps_clear_cloak_pkgs_locked();

    if (hdr1.version == KSU_HIDEAPPS_VERSION_V1) {
        if (hdr1.count > KSU_HIDEAPPS_MAX_ENTRIES) {
            mutex_unlock(&ksu_hideapps_mutex);
            filp_close(fp, NULL);
            revert_creds(saved);
            return;
        }
        ksu_hideapps_enabled = hdr1.enabled != 0;
        /* Upgrade v1 flags cleanly: preserve v1 disables, enable new default layers */
        WRITE_ONCE(ksu_hideapps_flags,
                   (hdr1.flags & KSU_HIDEAPPS_LEGACY_V1_FLAGS) |
                       (KSU_HIDEAPP_FLAGS_DEFAULT & ~KSU_HIDEAPPS_LEGACY_V1_FLAGS));

        for (i = 0; i < hdr1.count; i++) {
            __u16 plen = 0;

            if (ksu_kernel_read_compat(fp, &plen, sizeof(plen), &off) != sizeof(plen))
                break;
            if (plen == 0 || plen >= sizeof(pkg))
                break;
            if (ksu_kernel_read_compat(fp, pkg, plen, &off) != (ssize_t)plen)
                break;
            pkg[plen] = '\0';
            (void)ksu_hideapps_add_entry_locked(pkg, KSU_HIDEAPP_PROFILE_GLOBAL, 0);
        }
        pr_info("hideapps: migrated v1 config (%u packages)\n", ksu_hideapps_count);
    } else if (hdr1.version == KSU_HIDEAPPS_VERSION_V2) {
        off = 0;
        if (ksu_kernel_read_compat(fp, &hdr2, sizeof(hdr2), &off) != sizeof(hdr2) ||
            hdr2.count > KSU_HIDEAPPS_MAX_ENTRIES ||
            hdr2.custom_path_count > KSU_HIDEAPPS_MAX_CUSTOM_PATHS ||
            hdr2.cloak_pkg_count > KSU_HIDEAPPS_MAX_CLOAK_PKGS) {
            pr_err("hideapps: invalid v2 config header\n");
            mutex_unlock(&ksu_hideapps_mutex);
            filp_close(fp, NULL);
            revert_creds(saved);
            return;
        }

        ksu_hideapps_enabled = hdr2.enabled != 0;
        {
            u32 loaded_flags = hdr2.flags & KSU_HIDEAPP_FLAGS_ALL;

            if (hdr2.reserved < KSU_HIDEAPPS_V2_FLAG_REV_31)
                loaded_flags |= KSU_HIDEAPP_FLAG_ZYGISK_ISOLATE;
            WRITE_ONCE(ksu_hideapps_flags, loaded_flags);
        }

        for (i = 0; i < hdr2.count; i++) {
            __u32 prof = 0, pflags = 0;
            __u16 plen = 0;

            if (ksu_kernel_read_compat(fp, &prof, sizeof(prof), &off) != sizeof(prof) ||
                ksu_kernel_read_compat(fp, &pflags, sizeof(pflags), &off) != sizeof(pflags) ||
                ksu_kernel_read_compat(fp, &plen, sizeof(plen), &off) != sizeof(plen))
                break;
            if (plen == 0 || plen >= sizeof(pkg))
                break;
            if (ksu_kernel_read_compat(fp, pkg, plen, &off) != (ssize_t)plen)
                break;
            pkg[plen] = '\0';
            (void)ksu_hideapps_add_entry_locked(pkg, prof, pflags);
        }

        for (i = 0; i < hdr2.custom_path_count; i++) {
            __u16 len = 0;

            if (ksu_kernel_read_compat(fp, &len, sizeof(len), &off) != sizeof(len))
                break;
            if (len < 2 || len >= sizeof(custom_path))
                break;
            if (ksu_kernel_read_compat(fp, custom_path, len, &off) != (ssize_t)len)
                break;
            custom_path[len] = '\0';
            (void)ksu_hideapps_add_custom_path_locked(custom_path);
        }

        for (i = 0; i < hdr2.cloak_pkg_count; i++) {
            __u16 plen = 0;

            if (ksu_kernel_read_compat(fp, &plen, sizeof(plen), &off) != sizeof(plen))
                break;
            if (plen == 0 || plen >= sizeof(pkg))
                break;
            if (ksu_kernel_read_compat(fp, pkg, plen, &off) != (ssize_t)plen)
                break;
            pkg[plen] = '\0';
            (void)ksu_hideapps_add_cloak_pkg_locked(pkg);
        }
    } else {
        pr_err("hideapps: unsupported config version %u\n", hdr1.version);
        mutex_unlock(&ksu_hideapps_mutex);
        filp_close(fp, NULL);
        revert_creds(saved);
        return;
    }

    filp_close(fp, NULL);
    revert_creds(saved);

    ksu_hideapps_resolve_uids_locked();
    ksu_hideapps_publish_bitmap_locked();
    mutex_unlock(&ksu_hideapps_mutex);

    ksu_hideapps_sync_running_tasks();
    ksu_hideapps_schedule_vfs_refresh();
    if (hdr1.version == KSU_HIDEAPPS_VERSION_V1)
        ksu_hideapps_schedule_persist();

    pr_info("hideapps: loaded %u apps, %u custom paths, %u cloaked (enabled=%d, flags=0x%x)\n",
            ksu_hideapps_count, ksu_hideapps_custom_path_count, ksu_hideapps_cloak_pkg_count,
            ksu_hideapps_enabled ? 1 : 0, READ_ONCE(ksu_hideapps_flags));
}

void ksu_hideapps_on_packages_updated(struct list_head *uid_list)
{
    ksu_hideapps_update_mgr_snapshot_from_uids(uid_list);

    mutex_lock(&ksu_hideapps_mutex);
    if (uid_list && (ksu_hideapps_count > 0 || ksu_hideapps_cloak_pkg_count > 0))
        ksu_hideapps_resolve_from_uid_list_locked(uid_list);
    ksu_hideapps_publish_bitmap_locked();
    mutex_unlock(&ksu_hideapps_mutex);

    ksu_hideapps_sync_running_tasks();
    ksu_hideapps_schedule_vfs_refresh();
}

/* -------------------------------------------------------------------------
 * Extension ABI Callbacks & IOCTL Multiplexer (KSU_EXTENSION_HIDEAPPS = 6)
 * ------------------------------------------------------------------------- */

static int ksu_extension_hideapps_get(u32 id, u64 *value)
{
    mutex_lock(&ksu_hideapps_mutex);
    *value = ksu_hideapps_enabled ? 1ULL : 0ULL;
    mutex_unlock(&ksu_hideapps_mutex);
    return 0;
}

static int ksu_extension_hideapps_set(u32 id, u64 value)
{
    bool want = value != 0;

    mutex_lock(&ksu_hideapps_mutex);
    ksu_hideapps_enabled = want;
    ksu_hideapps_update_static_key_locked();
    mutex_unlock(&ksu_hideapps_mutex);

    ksu_hideapps_sync_running_tasks();
    ksu_hideapps_schedule_persist();
    if (want)
        ksu_hideapps_schedule_vfs_refresh();

    pr_info("hideapps: master switch set to %d\n", want ? 1 : 0);
    return 0;
}

const struct ksu_extension_handler_ops ksu_extension_hideapps_ops = {
    .get = ksu_extension_hideapps_get,
    .set = ksu_extension_hideapps_set,
};

static int ksu_hideapps_io_list(struct ksu_extension_hideapps_cmd *cmd, void __user *raw, bool v2)
{
    struct ksu_hideapp_entry *entry;
    char *buf = NULL;
    size_t needed = 0;
    size_t offset = 0;
    u32 count = 0;
    u32 gflags;
    int ret = 0;

    mutex_lock(&ksu_hideapps_mutex);
    gflags = READ_ONCE(ksu_hideapps_flags);
    list_for_each_entry (entry, &ksu_hideapps_list, list) {
        /* v1: "<pkg>\t<uid>\n", v2: "<pkg>\t<uid>\t<profile>\t<flags>\t<eff>\n" */
        needed += strlen(entry->package) + (v2 ? 48 : 16);
        count++;
    }

    if (cmd->buf_size == 0 || !cmd->arg) {
        cmd->uid = count;
        cmd->buf_size = (u32)(needed + 1);
        mutex_unlock(&ksu_hideapps_mutex);
        if (copy_to_user(raw, cmd, sizeof(*cmd)))
            return -EFAULT;
        return 0;
    }

    if (cmd->buf_size > KSU_HIDEAPPS_MAX_IO_BUF) {
        mutex_unlock(&ksu_hideapps_mutex);
        return -EINVAL;
    }

    buf = kvzalloc(cmd->buf_size, GFP_KERNEL);
    if (!buf) {
        mutex_unlock(&ksu_hideapps_mutex);
        return -ENOMEM;
    }

    list_for_each_entry (entry, &ksu_hideapps_list, list) {
        u32 uid_out = (entry->appid == KSU_INVALID_APPID) ? 0U : (u32)entry->appid;
        int written;

        if (v2) {
            u32 eff = ksu_hideapps_resolve_effective_flags(entry->profile, entry->flags, gflags);
            written = snprintf(buf + offset, cmd->buf_size - offset, "%s\t%u\t%u\t%u\t%u\n",
                               entry->package, uid_out, entry->profile, entry->flags, eff);
        } else {
            written = snprintf(buf + offset, cmd->buf_size - offset, "%s\t%u\n", entry->package,
                               uid_out);
        }
        if (written < 0) {
            ret = -EFAULT;
            break;
        }
        if ((size_t)written >= cmd->buf_size - offset) {
            cmd->buf_size = (u32)(needed + 1);
            ret = -ENOSPC;
            break;
        }
        offset += (size_t)written;
    }
    cmd->uid = count;
    mutex_unlock(&ksu_hideapps_mutex);

    if (ret == 0) {
        cmd->buf_size = (u32)offset;
        if (offset + 1 <= KSU_HIDEAPPS_MAX_IO_BUF &&
            copy_to_user((void __user *)(uintptr_t)cmd->arg, buf, offset + 1)) {
            ret = -EFAULT;
        }
    }

    if (ret == 0 || ret == -ENOSPC) {
        if (copy_to_user(raw, cmd, sizeof(*cmd)))
            ret = -EFAULT;
    }

    kvfree(buf);
    return ret;
}

static int ksu_hideapps_io_set_all(const struct ksu_extension_hideapps_cmd *cmd)
{
    char *kbuf;
    char *p;
    size_t len;
    int ret = 0;

    if (!cmd->arg || cmd->buf_size == 0 || cmd->buf_size > KSU_HIDEAPPS_MAX_IO_BUF)
        return -EINVAL;

    kbuf = kvzalloc(cmd->buf_size + 1, GFP_KERNEL);
    if (!kbuf)
        return -ENOMEM;

    if (copy_from_user(kbuf, (const void __user *)(uintptr_t)cmd->arg, cmd->buf_size)) {
        kvfree(kbuf);
        return -EFAULT;
    }
    kbuf[cmd->buf_size] = '\0';
    len = strnlen(kbuf, cmd->buf_size);
    kbuf[len] = '\0';

    mutex_lock(&ksu_hideapps_mutex);
    ksu_hideapps_clear_list_locked();

    p = kbuf;
    while (*p) {
        char *line;
        char *tab1, *tab2;
        u32 profile = KSU_HIDEAPP_PROFILE_GLOBAL;
        u32 pflags = 0;

        while (*p && (*p == '\n' || *p == '\r' || *p == ',' || *p == ' ' || *p == '\t'))
            p++;
        if (!*p)
            break;
        line = p;
        while (*p && *p != '\n' && *p != '\r' && *p != ',')
            p++;
        if (*p)
            *p++ = '\0';

        /* Optional "pkg\tprofile\tflags" per line, or whitespace-delimited pkgs */
        tab1 = strchr(line, '\t');
        if (tab1) {
            *tab1++ = '\0';
            tab2 = strchr(tab1, '\t');
            if (tab2) {
                *tab2++ = '\0';
                (void)kstrtou32(tab2, 0, &pflags);
            }
            (void)kstrtou32(tab1, 0, &profile);
            if (ksu_hideapp_package_valid(line) && !ksu_hideapp_is_protected_manager_pkg(line)) {
                ret = ksu_hideapps_add_entry_locked(line, profile, pflags);
                if (ret == -ENOSPC || ret == -ENOMEM)
                    break;
                ret = 0;
            }
        } else {
            char *sp = line;
            while (*sp) {
                char *tok;
                while (*sp == ' ')
                    sp++;
                if (!*sp)
                    break;
                tok = sp;
                while (*sp && *sp != ' ')
                    sp++;
                if (*sp)
                    *sp++ = '\0';
                if (ksu_hideapp_package_valid(tok) && !ksu_hideapp_is_protected_manager_pkg(tok)) {
                    ret = ksu_hideapps_add_entry_locked(tok, KSU_HIDEAPP_PROFILE_GLOBAL, 0);
                    if (ret == -ENOSPC || ret == -ENOMEM)
                        break;
                    ret = 0;
                }
            }
            if (ret == -ENOSPC || ret == -ENOMEM)
                break;
        }
    }

    ksu_hideapps_resolve_uids_locked();
    ksu_hideapps_publish_bitmap_locked();
    mutex_unlock(&ksu_hideapps_mutex);

    kvfree(kbuf);
    ksu_hideapps_sync_running_tasks();
    ksu_hideapps_schedule_persist();
    ksu_hideapps_schedule_vfs_refresh();
    return ret;
}

static int ksu_hideapps_io_custom_paths(struct ksu_extension_hideapps_cmd *cmd, void __user *raw)
{
    char path[KSU_HIDEAPPS_CUSTOM_PATH_LEN];
    struct ksu_hideapp_custom_path *cp;
    long n;
    int ret = 0;

    switch (cmd->uid) {
    case KSU_HIDEAPPS_SUBOP_LIST: {
        char *buf = NULL;
        size_t needed = 0, offset = 0;
        u32 count = 0;

        mutex_lock(&ksu_hideapps_mutex);
        list_for_each_entry (cp, &ksu_hideapps_custom_paths, list) {
            needed += strlen(cp->path) + 1;
            count++;
        }
        if (cmd->buf_size == 0 || !cmd->arg) {
            cmd->uid = count;
            cmd->buf_size = (u32)(needed + 1);
            mutex_unlock(&ksu_hideapps_mutex);
            return copy_to_user(raw, cmd, sizeof(*cmd)) ? -EFAULT : 0;
        }
        if (cmd->buf_size > KSU_HIDEAPPS_MAX_IO_BUF) {
            mutex_unlock(&ksu_hideapps_mutex);
            return -EINVAL;
        }
        buf = kvzalloc(cmd->buf_size, GFP_KERNEL);
        if (!buf) {
            mutex_unlock(&ksu_hideapps_mutex);
            return -ENOMEM;
        }
        list_for_each_entry (cp, &ksu_hideapps_custom_paths, list) {
            int written = snprintf(buf + offset, cmd->buf_size - offset, "%s\n", cp->path);
            if (written < 0) {
                ret = -EFAULT;
                break;
            }
            if ((size_t)written >= cmd->buf_size - offset) {
                cmd->buf_size = (u32)(needed + 1);
                ret = -ENOSPC;
                break;
            }
            offset += (size_t)written;
        }
        cmd->uid = count;
        mutex_unlock(&ksu_hideapps_mutex);

        if (ret == 0) {
            cmd->buf_size = (u32)offset;
            if (offset + 1 <= KSU_HIDEAPPS_MAX_IO_BUF &&
                copy_to_user((void __user *)(uintptr_t)cmd->arg, buf, offset + 1))
                ret = -EFAULT;
        }
        if (ret == 0 || ret == -ENOSPC) {
            if (copy_to_user(raw, cmd, sizeof(*cmd)))
                ret = -EFAULT;
        }
        kvfree(buf);
        return ret;
    }

    case KSU_HIDEAPPS_SUBOP_ADD:
        if (!cmd->arg)
            return -EINVAL;
        memset(path, 0, sizeof(path));
        n = strncpy_from_user(path, (const char __user *)(uintptr_t)cmd->arg, sizeof(path) - 1);
        if (n <= 0)
            return -EFAULT;
        mutex_lock(&ksu_hideapps_mutex);
        ret = ksu_hideapps_add_custom_path_locked(path);
        if (!ret)
            ksu_hideapps_publish_fuse_rules_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        if (!ret) {
            ksu_hideapps_schedule_persist();
            ksu_hideapps_schedule_vfs_refresh();
        }
        return ret;

    case KSU_HIDEAPPS_SUBOP_DEL:
        if (!cmd->arg)
            return -EINVAL;
        memset(path, 0, sizeof(path));
        n = strncpy_from_user(path, (const char __user *)(uintptr_t)cmd->arg, sizeof(path) - 1);
        if (n <= 0)
            return -EFAULT;
        mutex_lock(&ksu_hideapps_mutex);
        ret = ksu_hideapps_del_custom_path_locked(path);
        if (!ret)
            ksu_hideapps_publish_fuse_rules_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        if (!ret)
            ksu_hideapps_schedule_persist();
        return ret;

    case KSU_HIDEAPPS_SUBOP_SET_ALL: {
        char *kbuf, *p;
        if (cmd->buf_size == 0 || !cmd->arg) {
            mutex_lock(&ksu_hideapps_mutex);
            ksu_hideapps_clear_custom_paths_locked();
            ksu_hideapps_publish_fuse_rules_locked();
            mutex_unlock(&ksu_hideapps_mutex);
            ksu_hideapps_schedule_persist();
            return 0;
        }
        if (cmd->buf_size > KSU_HIDEAPPS_MAX_IO_BUF)
            return -EINVAL;
        kbuf = kvzalloc(cmd->buf_size + 1, GFP_KERNEL);
        if (!kbuf)
            return -ENOMEM;
        if (copy_from_user(kbuf, (const void __user *)(uintptr_t)cmd->arg, cmd->buf_size)) {
            kvfree(kbuf);
            return -EFAULT;
        }
        kbuf[cmd->buf_size] = '\0';
        mutex_lock(&ksu_hideapps_mutex);
        ksu_hideapps_clear_custom_paths_locked();
        p = kbuf;
        while (*p) {
            char *start;
            while (*p && (*p == '\n' || *p == '\r' || *p == ','))
                p++;
            if (!*p)
                break;
            start = p;
            while (*p && *p != '\n' && *p != '\r' && *p != ',')
                p++;
            if (*p)
                *p++ = '\0';
            if (ksu_hideapp_custom_path_valid(start)) {
                ret = ksu_hideapps_add_custom_path_locked(start);
                if (ret == -ENOSPC || ret == -ENOMEM)
                    break;
                ret = 0;
            }
        }
        ksu_hideapps_publish_fuse_rules_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        kvfree(kbuf);
        ksu_hideapps_schedule_persist();
        ksu_hideapps_schedule_vfs_refresh();
        return ret;
    }

    case KSU_HIDEAPPS_SUBOP_CLEAR:
        mutex_lock(&ksu_hideapps_mutex);
        ksu_hideapps_clear_custom_paths_locked();
        ksu_hideapps_publish_fuse_rules_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        ksu_hideapps_schedule_persist();
        return 0;

    default:
        return -EINVAL;
    }
}

static int ksu_hideapps_io_cloak_pkgs(struct ksu_extension_hideapps_cmd *cmd, void __user *raw)
{
    char pkg[KSU_MAX_PACKAGE_NAME];
    struct ksu_hideapp_cloak_pkg *cloak;
    long n;
    int ret = 0;

    switch (cmd->uid) {
    case KSU_HIDEAPPS_SUBOP_LIST: {
        char *buf = NULL;
        size_t needed = 0, offset = 0;
        u32 count = 0;

        mutex_lock(&ksu_hideapps_mutex);
        list_for_each_entry (cloak, &ksu_hideapps_cloak_pkgs, list) {
            needed += strlen(cloak->package) + 16;
            count++;
        }
        if (cmd->buf_size == 0 || !cmd->arg) {
            cmd->uid = count;
            cmd->buf_size = (u32)(needed + 1);
            mutex_unlock(&ksu_hideapps_mutex);
            return copy_to_user(raw, cmd, sizeof(*cmd)) ? -EFAULT : 0;
        }
        if (cmd->buf_size > KSU_HIDEAPPS_MAX_IO_BUF) {
            mutex_unlock(&ksu_hideapps_mutex);
            return -EINVAL;
        }
        buf = kvzalloc(cmd->buf_size, GFP_KERNEL);
        if (!buf) {
            mutex_unlock(&ksu_hideapps_mutex);
            return -ENOMEM;
        }
        list_for_each_entry (cloak, &ksu_hideapps_cloak_pkgs, list) {
            u32 uid_out = (cloak->appid == KSU_INVALID_APPID) ? 0U : (u32)cloak->appid;
            int written = snprintf(buf + offset, cmd->buf_size - offset, "%s\t%u\n",
                                   cloak->package, uid_out);
            if (written < 0) {
                ret = -EFAULT;
                break;
            }
            if ((size_t)written >= cmd->buf_size - offset) {
                cmd->buf_size = (u32)(needed + 1);
                ret = -ENOSPC;
                break;
            }
            offset += (size_t)written;
        }
        cmd->uid = count;
        mutex_unlock(&ksu_hideapps_mutex);

        if (ret == 0) {
            cmd->buf_size = (u32)offset;
            if (offset + 1 <= KSU_HIDEAPPS_MAX_IO_BUF &&
                copy_to_user((void __user *)(uintptr_t)cmd->arg, buf, offset + 1))
                ret = -EFAULT;
        }
        if (ret == 0 || ret == -ENOSPC) {
            if (copy_to_user(raw, cmd, sizeof(*cmd)))
                ret = -EFAULT;
        }
        kvfree(buf);
        return ret;
    }

    case KSU_HIDEAPPS_SUBOP_ADD:
        if (!cmd->arg)
            return -EINVAL;
        memset(pkg, 0, sizeof(pkg));
        n = strncpy_from_user(pkg, (const char __user *)(uintptr_t)cmd->arg, sizeof(pkg) - 1);
        if (n <= 0)
            return -EFAULT;
        mutex_lock(&ksu_hideapps_mutex);
        ret = ksu_hideapps_add_cloak_pkg_locked(pkg);
        if (!ret) {
            ksu_hideapps_resolve_uids_locked();
            ksu_hideapps_publish_fuse_rules_locked();
        }
        mutex_unlock(&ksu_hideapps_mutex);
        if (!ret) {
            ksu_hideapps_schedule_persist();
            ksu_hideapps_schedule_vfs_refresh();
        }
        return ret;

    case KSU_HIDEAPPS_SUBOP_DEL:
        if (!cmd->arg)
            return -EINVAL;
        memset(pkg, 0, sizeof(pkg));
        n = strncpy_from_user(pkg, (const char __user *)(uintptr_t)cmd->arg, sizeof(pkg) - 1);
        if (n <= 0)
            return -EFAULT;
        mutex_lock(&ksu_hideapps_mutex);
        ret = ksu_hideapps_del_cloak_pkg_locked(pkg);
        if (!ret) {
            ksu_hideapps_resolve_uids_locked();
            ksu_hideapps_publish_fuse_rules_locked();
        }
        mutex_unlock(&ksu_hideapps_mutex);
        if (!ret)
            ksu_hideapps_schedule_persist();
        return ret;

    case KSU_HIDEAPPS_SUBOP_SET_ALL: {
        char *kbuf, *p;
        if (cmd->buf_size == 0 || !cmd->arg) {
            mutex_lock(&ksu_hideapps_mutex);
            ksu_hideapps_clear_cloak_pkgs_locked();
            ksu_hideapps_resolve_uids_locked();
            ksu_hideapps_publish_fuse_rules_locked();
            mutex_unlock(&ksu_hideapps_mutex);
            ksu_hideapps_schedule_persist();
            return 0;
        }
        if (cmd->buf_size > KSU_HIDEAPPS_MAX_IO_BUF)
            return -EINVAL;
        kbuf = kvzalloc(cmd->buf_size + 1, GFP_KERNEL);
        if (!kbuf)
            return -ENOMEM;
        if (copy_from_user(kbuf, (const void __user *)(uintptr_t)cmd->arg, cmd->buf_size)) {
            kvfree(kbuf);
            return -EFAULT;
        }
        kbuf[cmd->buf_size] = '\0';
        mutex_lock(&ksu_hideapps_mutex);
        ksu_hideapps_clear_cloak_pkgs_locked();
        p = kbuf;
        while (*p) {
            char *start;
            while (*p && (*p == '\n' || *p == '\r' || *p == ',' || *p == ' ' || *p == '\t'))
                p++;
            if (!*p)
                break;
            start = p;
            while (*p && *p != '\n' && *p != '\r' && *p != ',' && *p != ' ' && *p != '\t')
                p++;
            if (*p)
                *p++ = '\0';
            if (ksu_hideapp_package_valid(start) && !ksu_hideapp_is_protected_manager_pkg(start)) {
                ret = ksu_hideapps_add_cloak_pkg_locked(start);
                if (ret == -ENOSPC || ret == -ENOMEM)
                    break;
                ret = 0;
            }
        }
        ksu_hideapps_resolve_uids_locked();
        ksu_hideapps_publish_fuse_rules_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        kvfree(kbuf);
        ksu_hideapps_schedule_persist();
        ksu_hideapps_schedule_vfs_refresh();
        return ret;
    }

    case KSU_HIDEAPPS_SUBOP_CLEAR:
        mutex_lock(&ksu_hideapps_mutex);
        ksu_hideapps_clear_cloak_pkgs_locked();
        ksu_hideapps_resolve_uids_locked();
        ksu_hideapps_publish_fuse_rules_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        ksu_hideapps_schedule_persist();
        return 0;

    default:
        return -EINVAL;
    }
}

static bool ksu_hideapps_has_live_task_tif(uid_t uid)
{
    struct task_struct *p, *t;
    uid_t target_appid = uid % PER_USER_RANGE;
    bool found = false;

    rcu_read_lock();
    for_each_process_thread (p, t) {
        uid_t t_uid = __task_cred(t)->uid.val;
        if ((t_uid == uid || (t_uid % PER_USER_RANGE) == target_appid) &&
            test_tsk_thread_flag(t, TIF_KSU_HIDEAPP)) {
            found = true;
            break;
        }
    }
    rcu_read_unlock();
    return found;
}

int ksu_extension_hideapps_io(u32 id, void __user *raw)
{
    struct ksu_extension_hideapps_cmd cmd;
    struct ksu_hideapps_meta meta;
    struct ksu_hideapp_entry *entry;
    char pkg[KSU_MAX_PACKAGE_NAME];
    long n;
    int ret = 0;

    if (!raw)
        return -EFAULT;
    if (copy_from_user(&cmd, raw, sizeof(cmd)))
        return -EFAULT;

    switch (cmd.op) {
    case KSU_HIDEAPPS_IO_OP_ADD:
        if (!cmd.arg)
            return -EINVAL;
        memset(pkg, 0, sizeof(pkg));
        n = strncpy_from_user(pkg, (const char __user *)(uintptr_t)cmd.arg, sizeof(pkg) - 1);
        if (n <= 0)
            return -EFAULT;
        pkg[sizeof(pkg) - 1] = '\0';

        mutex_lock(&ksu_hideapps_mutex);
        ret = ksu_hideapps_add_entry_locked(pkg, cmd.uid, cmd.flags);
        if (!ret) {
            ksu_hideapps_resolve_uids_locked();
            ksu_hideapps_publish_bitmap_locked();
        }
        mutex_unlock(&ksu_hideapps_mutex);

        if (!ret) {
            ksu_hideapps_sync_running_tasks();
            ksu_hideapps_schedule_persist();
            ksu_hideapps_schedule_vfs_refresh();
            pr_info("hideapps: added %s (profile=%u)\n", pkg, cmd.uid);
        }
        return ret;

    case KSU_HIDEAPPS_IO_OP_DEL:
        if (!cmd.arg)
            return -EINVAL;
        memset(pkg, 0, sizeof(pkg));
        n = strncpy_from_user(pkg, (const char __user *)(uintptr_t)cmd.arg, sizeof(pkg) - 1);
        if (n <= 0)
            return -EFAULT;
        pkg[sizeof(pkg) - 1] = '\0';

        mutex_lock(&ksu_hideapps_mutex);
        ret = ksu_hideapps_del_entry_locked(pkg);
        if (!ret)
            ksu_hideapps_publish_bitmap_locked();
        mutex_unlock(&ksu_hideapps_mutex);

        if (!ret) {
            ksu_hideapps_sync_running_tasks();
            ksu_hideapps_schedule_persist();
            pr_info("hideapps: removed %s\n", pkg);
        }
        return ret;

    case KSU_HIDEAPPS_IO_OP_LIST:
        return ksu_hideapps_io_list(&cmd, raw, false);

    case KSU_HIDEAPPS_IO_OP_LIST_V2:
        return ksu_hideapps_io_list(&cmd, raw, true);

    case KSU_HIDEAPPS_IO_OP_SET_ALL:
        return ksu_hideapps_io_set_all(&cmd);

    case KSU_HIDEAPPS_IO_OP_GET_STATE:
        mutex_lock(&ksu_hideapps_mutex);
        cmd.flags = READ_ONCE(ksu_hideapps_flags);
        cmd.uid = ksu_hideapps_count;
        cmd.buf_size = ksu_hideapps_enabled ? 1U : 0U;
        mutex_unlock(&ksu_hideapps_mutex);
        return copy_to_user(raw, &cmd, sizeof(cmd)) ? -EFAULT : 0;

    case KSU_HIDEAPPS_IO_OP_SET_FLAGS:
        mutex_lock(&ksu_hideapps_mutex);
        WRITE_ONCE(ksu_hideapps_flags, cmd.flags & KSU_HIDEAPP_FLAGS_ALL);
        ksu_hideapps_publish_bitmap_locked();
        mutex_unlock(&ksu_hideapps_mutex);
        ksu_hideapps_sync_running_tasks();
        ksu_hideapps_schedule_persist();
        ksu_hideapps_schedule_vfs_refresh();
        return 0;

    case KSU_HIDEAPPS_IO_OP_CHECK_UID: {
        bool hidden = false;
        u32 eff = ksu_hideapps_get_uid_effective_flags_rcu(cmd.uid, &hidden, NULL);

        cmd.flags = hidden ? 1U : 0U;
        cmd.buf_size = hidden ? eff : 0U;
        return copy_to_user(raw, &cmd, sizeof(cmd)) ? -EFAULT : 0;
    }

    case KSU_HIDEAPPS_IO_OP_SET_APP_POLICY: {
        bool found = false;
        u32 prof = (cmd.uid <= KSU_HIDEAPP_PROFILE_MAX) ? cmd.uid : KSU_HIDEAPP_PROFILE_GLOBAL;
        u32 pflags = cmd.flags & KSU_HIDEAPP_FLAGS_ALL;

        if (!cmd.arg)
            return -EINVAL;
        memset(pkg, 0, sizeof(pkg));
        n = strncpy_from_user(pkg, (const char __user *)(uintptr_t)cmd.arg, sizeof(pkg) - 1);
        if (n <= 0)
            return -EFAULT;

        mutex_lock(&ksu_hideapps_mutex);
        list_for_each_entry (entry, &ksu_hideapps_list, list) {
            if (!strcmp(entry->package, pkg)) {
                entry->profile = prof;
                entry->flags = pflags;
                found = true;
                break;
            }
        }
        if (!found) {
            if (cmd.buf_size != 0)
                ret = ksu_hideapps_add_entry_locked(pkg, prof, pflags);
            else
                ret = -ENOENT;
        }
        if (!ret) {
            if (!found)
                ksu_hideapps_resolve_uids_locked();
            ksu_hideapps_publish_bitmap_locked();
        }
        mutex_unlock(&ksu_hideapps_mutex);

        if (!ret) {
            ksu_hideapps_sync_running_tasks();
            ksu_hideapps_schedule_persist();
            ksu_hideapps_schedule_vfs_refresh();
        }
        return ret;
    }

    case KSU_HIDEAPPS_IO_OP_GET_APP_POLICY: {
        bool found = false;

        if (!cmd.arg)
            return -EINVAL;
        memset(pkg, 0, sizeof(pkg));
        n = strncpy_from_user(pkg, (const char __user *)(uintptr_t)cmd.arg, sizeof(pkg) - 1);
        if (n <= 0)
            return -EFAULT;

        mutex_lock(&ksu_hideapps_mutex);
        list_for_each_entry (entry, &ksu_hideapps_list, list) {
            if (!strcmp(entry->package, pkg)) {
                cmd.uid = entry->profile;
                cmd.flags = entry->flags;
                cmd.buf_size = (entry->appid == KSU_INVALID_APPID) ? 0U : (u32)entry->appid;
                found = true;
                break;
            }
        }
        mutex_unlock(&ksu_hideapps_mutex);
        if (!found)
            return -ENOENT;
        return copy_to_user(raw, &cmd, sizeof(cmd)) ? -EFAULT : 0;
    }

    case KSU_HIDEAPPS_IO_OP_CUSTOM_PATHS:
        return ksu_hideapps_io_custom_paths(&cmd, raw);

    case KSU_HIDEAPPS_IO_OP_CLOAK_PKGS:
        return ksu_hideapps_io_cloak_pkgs(&cmd, raw);

    case KSU_HIDEAPPS_IO_OP_AUDIT_UID: {
        bool hidden = false;
        u32 profile = KSU_HIDEAPP_PROFILE_GLOBAL;
        u32 eff = ksu_hideapps_get_uid_effective_flags_rcu(cmd.uid, &hidden, &profile);
        u32 status = 0;

        if (hidden)
            status |= KSU_HIDEAPPS_AUDIT_HIDDEN;
        if (is_isolated_process(cmd.uid))
            status |= KSU_HIDEAPPS_AUDIT_ISOLATED;
        if (ksu_hideapps_is_manager_uid(cmd.uid))
            status |= KSU_HIDEAPPS_AUDIT_MANAGER;
        if (profile != KSU_HIDEAPP_PROFILE_GLOBAL)
            status |= KSU_HIDEAPPS_AUDIT_CUSTOM_POLICY;
        if (hidden && (eff & KSU_HIDEAPP_FLAG_NOMOUNT_BYPASS))
            status |= KSU_HIDEAPPS_AUDIT_NOMOUNT_BYPASS;
        if (ksu_hideapps_has_live_task_tif(cmd.uid))
            status |= KSU_HIDEAPPS_AUDIT_LIVE_TASK_TIF;
        if (atomic_read(&ksu_hideapps_last_vfs_inodes) > 0)
            status |= KSU_HIDEAPPS_AUDIT_VFS_MARKED;
        if (hidden && (eff & KSU_HIDEAPP_FLAG_COMPANION_CLOAK))
            status |= KSU_HIDEAPPS_AUDIT_COMPANION_CLOAK;
        if (hidden && (eff & KSU_HIDEAPP_FLAG_ZYGISK_ISOLATE))
            status |= KSU_HIDEAPPS_AUDIT_ZYGISK_ISOLATE;
        status |= ((profile & 0xFFU) << KSU_HIDEAPPS_AUDIT_PROFILE_SHIFT);

        cmd.flags = hidden ? eff : 0U;
        cmd.buf_size = status;
        return copy_to_user(raw, &cmd, sizeof(cmd)) ? -EFAULT : 0;
    }

    case KSU_HIDEAPPS_IO_OP_GET_META:
        if (!cmd.arg || cmd.buf_size < sizeof(meta))
            return -EINVAL;
        memset(&meta, 0, sizeof(meta));
        mutex_lock(&ksu_hideapps_mutex);
        meta.uapi_version = KSU_HIDEAPPS_UAPI_VERSION;
        meta.supported_flags = KSU_HIDEAPP_FLAGS_ALL;
        meta.global_flags = READ_ONCE(ksu_hideapps_flags);
        meta.enabled = ksu_hideapps_enabled ? 1U : 0U;
        meta.app_count = ksu_hideapps_count;
        meta.custom_path_count = ksu_hideapps_custom_path_count;
        meta.cloak_pkg_count = ksu_hideapps_cloak_pkg_count;
        meta.active_vfs_inodes = (u32)max(0, atomic_read(&ksu_hideapps_last_vfs_inodes));
        mutex_unlock(&ksu_hideapps_mutex);
        return copy_to_user((void __user *)(uintptr_t)cmd.arg, &meta, sizeof(meta)) ? -EFAULT : 0;

    default:
        return -EINVAL;
    }
}

int ksu_extension_hideapps_wipe(u32 id)
{
    mutex_lock(&ksu_hideapps_mutex);
    ksu_hideapps_clear_list_locked();
    ksu_hideapps_publish_bitmap_locked();
    mutex_unlock(&ksu_hideapps_mutex);

    ksu_hideapps_sync_running_tasks();
    ksu_hideapps_schedule_persist();
    pr_info("hideapps: wiped all entries\n");
    return 0;
}

void ksu_hideapps_exit(void)
{
    struct ksu_hideapp_bitmap *old_bm;
    struct ksu_hideapp_mgr_uids *old_mgrs;
    struct ksu_hideapp_cloak_uids *old_cloaks;
    struct ksu_hideapp_fuse_rules *old_fuse;

    cancel_work_sync(&ksu_hideapps_vfs_work);
    cancel_work_sync(&ksu_hideapps_persist_work);

    mutex_lock(&ksu_hideapps_mutex);
    ksu_hideapps_clear_list_locked();
    ksu_hideapps_clear_custom_paths_locked();
    ksu_hideapps_clear_cloak_pkgs_locked();
    if (static_key_enabled(&ksu_hideapps_active_key))
        static_branch_disable(&ksu_hideapps_active_key);
    old_bm = rcu_dereference_protected(ksu_hideapps_bitmap, lockdep_is_held(&ksu_hideapps_mutex));
    rcu_assign_pointer(ksu_hideapps_bitmap, NULL);
    old_cloaks = rcu_dereference_protected(ksu_hideapps_cloak_uids,
                                           lockdep_is_held(&ksu_hideapps_mutex));
    rcu_assign_pointer(ksu_hideapps_cloak_uids, NULL);
    old_fuse = rcu_dereference_protected(ksu_hideapps_fuse_rules,
                                         lockdep_is_held(&ksu_hideapps_mutex));
    rcu_assign_pointer(ksu_hideapps_fuse_rules, NULL);
    mutex_unlock(&ksu_hideapps_mutex);

    mutex_lock(&ksu_hideapps_mgr_pkg_mutex);
    old_mgrs = rcu_dereference_protected(ksu_hideapps_mgr_uids,
                                         lockdep_is_held(&ksu_hideapps_mgr_pkg_mutex));
    rcu_assign_pointer(ksu_hideapps_mgr_uids, NULL);
    mutex_unlock(&ksu_hideapps_mgr_pkg_mutex);

    if (old_bm)
        call_rcu(&old_bm->rcu, ksu_hideapps_bitmap_rcu_free);
    if (old_mgrs)
        kfree_rcu(old_mgrs, rcu);
    if (old_cloaks)
        kfree_rcu(old_cloaks, rcu);
    if (old_fuse)
        call_rcu(&old_fuse->rcu, ksu_hideapps_fuse_rcu_free);
}
