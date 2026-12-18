#include <linux/compiler.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/seccomp.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "hook/setuid_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "infra/seccomp_cache.h"
#include "supercall/supercall.h"
#include "hook/tp_marker.h"
#include "feature/kernel_umount.h"
#include "feature/mount_hide.h"
#include "extension/hideapps.h"
#include "selinux/selinux.h"
#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs_def.h>
#include <linux/workqueue.h>
extern struct work_struct susfs_extra_works;
#endif

static inline void ksu_allow_reboot_seccomp(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
    if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
        spin_lock_irq(&current->sighand->siglock);
        ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
        spin_unlock_irq(&current->sighand->siglock);
    }
#else
    if (current->seccomp.mode != SECCOMP_MODE_DISABLED)
        disable_seccomp();
#endif
}

#ifdef CONFIG_KSU_SUSFS
static void handle_zygote_next_setresuid(uid_t new_uid)
{
    if (is_isolated_process(new_uid) ||
        likely(is_appuid(new_uid) && ksu_uid_should_umount(new_uid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        susfs_set_current_proc_umounted_for_zygote_next();
        if (!work_pending(&susfs_extra_works))
            schedule_work(&susfs_extra_works);
        return;
    }

    if (ksu_is_allow_uid_for_current(new_uid)) {
        ksu_allow_reboot_seccomp();
        susfs_clear_current_proc_no_su();
        return;
    }

    susfs_set_current_proc_no_su();
}
#endif

int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)
{
    // we rely on the fact that zygote always call setresuid(3) with same uids

#ifdef CONFIG_KSU_SUSFS
    if (is_zygote_next(current_cred())) {
        handle_zygote_next_setresuid(new_uid);
    }
#endif

    if (unlikely(is_uid_manager(new_uid))) {
#ifdef CONFIG_KSU_SUSFS
        ksu_clear_current_hideapp();
#endif
        ksu_allow_reboot_seccomp();
#ifdef CONFIG_KSU_TRACEPOINT_HOOK
        spin_lock_irq(&current->sighand->siglock);
        ksu_set_task_tracepoint_flag(current);
        spin_unlock_irq(&current->sighand->siglock);
#endif
#ifdef CONFIG_KSU_SUSFS
        susfs_clear_current_proc_no_su();
#endif

        ksu_install_fd();
        return 0;
    }

    if (unlikely(ksu_hideapps_is_uid_hidden(new_uid))) {
        set_thread_flag(TIF_KSU_DISABLE_ESCAPE_WITH_ROOT);
#ifdef CONFIG_KSU_TRACEPOINT_HOOK
        ksu_clear_task_tracepoint_flag_if_needed(current);
#endif
#ifdef CONFIG_KSU_SUSFS
        ksu_set_current_hideapp();
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
#endif
        ksu_handle_umount(old_uid, new_uid);
        return 0;
    }

#ifdef CONFIG_KSU_SUSFS
    ksu_clear_current_hideapp();
#endif

    if (ksu_is_allow_uid_for_current(new_uid)) {
        ksu_allow_reboot_seccomp();
#ifdef CONFIG_KSU_TRACEPOINT_HOOK
        ksu_set_task_tracepoint_flag(current);
#endif
#ifdef CONFIG_KSU_SUSFS
        susfs_clear_current_proc_no_su();
#endif
    } else {
#ifdef CONFIG_KSU_TRACEPOINT_HOOK
        ksu_clear_task_tracepoint_flag_if_needed(current);
#endif
#ifdef CONFIG_KSU_SUSFS
        susfs_set_current_proc_no_su();
#endif
    }

    // Handle kernel umount
    ksu_handle_umount(old_uid, new_uid);

    return 0;
}

void __init ksu_setuid_hook_init(void)
{
    ksu_kernel_umount_init();
    ksu_mount_hide_init();
}

void __exit ksu_setuid_hook_exit(void)
{
    pr_info("ksu_core_exit\n");
    ksu_kernel_umount_exit();
    ksu_mount_hide_exit();
}
