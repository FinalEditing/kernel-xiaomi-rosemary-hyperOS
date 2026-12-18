// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/utsname.h>
#include <linux/ksu_hideapps.h>

#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
#include <linux/jump_label.h>
extern struct static_key_false susfs_is_uname_spoof_buffer_set;
extern void susfs_spoof_uname(struct new_utsname *tmp);
#endif

static int version_proc_show(struct seq_file *m, void *v)
{
	struct new_utsname tmp;
	bool spoofed = false;

	down_read(&uts_sem);
	memcpy(&tmp, utsname(), sizeof(tmp));
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	if (static_branch_likely(&susfs_is_uname_spoof_buffer_set)) {
		susfs_spoof_uname(&tmp);
		spoofed = true;
	}
#endif
	up_read(&uts_sem);

	if (ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_KALLSYMS_UNAME_HIDE)) {
		ksu_hideapps_sanitize_uts(tmp.release, sizeof(tmp.release),
					  tmp.version, sizeof(tmp.version));
		spoofed = true;
	}

	if (spoofed) {
		seq_printf(m,
			"%s version %s (build-user@build-host) (Android (8490178, based on r450784d) clang version 14.0.6, LLD 14.0.6) %s\n",
			tmp.sysname, tmp.release, tmp.version);
		return 0;
	}

	seq_printf(m, linux_proc_banner,
		tmp.sysname,
		tmp.release,
		tmp.version);
	return 0;
}

static int __init proc_version_init(void)
{
	proc_create_single("version", 0, NULL, version_proc_show);
	return 0;
}
fs_initcall(proc_version_init);
