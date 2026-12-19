/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_H_EXTENSION_HIDEAPPS
#define __KSU_H_EXTENSION_HIDEAPPS

#include <linux/list.h>
#include <linux/types.h>
#include <linux/uidgid.h>

#include "extension.h"
#include "uapi/extension.h"

struct dentry;
struct file;
struct qstr;
struct task_struct;

/* Fast, lockless RCU hot-path queries (safe in atomic / tasklist_lock contexts). */
bool ksu_hideapps_is_uid_hidden(uid_t uid);
bool ksu_hideapps_is_uid_hidden_with_flag(uid_t uid, u32 flag);
bool ksu_hideapps_is_current_hidden(u32 flag);
bool ksu_hideapps_is_manager_uid(uid_t uid);
bool ksu_hideapps_is_manager_or_ksu_task(struct task_struct *task);
bool ksu_hideapps_is_target_uid_hidden_for_current(uid_t uid);
bool ksu_hideapps_is_target_task_hidden_for_current(struct task_struct *task);
bool ksu_hideapps_is_vma_file_hidden(struct file *file);
void ksu_hideapps_sanitize_uts(char *release, size_t rlen, char *version, size_t vlen);
bool ksu_hideapps_should_hide_fuse_name(struct dentry *parent, const struct qstr *name);

/* Lifecycle & throne/boot integration */
void ksu_hideapps_load(void);
void ksu_hideapps_on_packages_updated(struct list_head *uid_list);
void ksu_hideapps_schedule_vfs_refresh(void);
void ksu_hideapps_refresh_vfs_marks(void);
void ksu_hideapps_exit(void);

/* Extension dispatcher callbacks */
extern const struct ksu_extension_handler_ops ksu_extension_hideapps_ops;
int ksu_extension_hideapps_io(u32 id, void __user *raw);
int ksu_extension_hideapps_wipe(u32 id);

#endif /* __KSU_H_EXTENSION_HIDEAPPS */
