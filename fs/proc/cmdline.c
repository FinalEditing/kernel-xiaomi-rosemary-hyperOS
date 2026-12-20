// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/ksu_hideapps.h>
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
#include <linux/jump_label.h>
extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;
extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);
#endif

static void ksu_hideapp_show_sanitized_cmdline(struct seq_file *m)
{
	static const struct {
		const char *match;
		const char *replace;
	} replacements[] = {
		{ "androidboot.verifiedbootstate=orange", "androidboot.verifiedbootstate=green" },
		{ "androidboot.verifiedbootstate=yellow", "androidboot.verifiedbootstate=green" },
		{ "androidboot.verifiedbootstate=red", "androidboot.verifiedbootstate=green" },
		{ "androidboot.vbmeta.device_state=unlocked", "androidboot.vbmeta.device_state=locked" },
		{ "androidboot.flash.locked=0", "androidboot.flash.locked=1" },
		{ "androidboot.veritymode=disabled", "androidboot.veritymode=enforcing" },
		{ "androidboot.veritymode=logging", "androidboot.veritymode=enforcing" },
		{ "androidboot.veritymode=eio", "androidboot.veritymode=enforcing" },
		{ "androidboot.warranty_bit=1", "androidboot.warranty_bit=0" },
		{ "androidboot.secboot=disabled", "androidboot.secboot=enabled" },
		{ "buildvariant=userdebug", "buildvariant=user" },
		{ "buildvariant=eng", "buildvariant=user" },
	};
	const char *p = saved_command_line;
	bool emitted = false;

	while (*p) {
		const char *tok_start = p;
		size_t tok_len, i;
		const char *rep = NULL;

		while (*p && *p != ' ')
			p++;
		tok_len = (size_t)(p - tok_start);

		if (tok_len > 11 && !memcmp(tok_start, "slub_debug=", 11)) {
			while (*p == ' ')
				p++;
			continue;
		}

		for (i = 0; i < ARRAY_SIZE(replacements); i++) {
			size_t mlen = strlen(replacements[i].match);

			if (tok_len == mlen && !memcmp(tok_start, replacements[i].match, mlen)) {
				rep = replacements[i].replace;
				break;
			}
		}

		if (tok_len) {
			if (emitted)
				seq_putc(m, ' ');
			if (rep)
				seq_puts(m, rep);
			else
				seq_write(m, tok_start, tok_len);
			emitted = true;
		}

		while (*p == ' ')
			p++;
	}
	seq_putc(m, '\n');
}

static int cmdline_proc_show(struct seq_file *m, void *v)
{
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	if (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {
		susfs_spoof_cmdline_or_bootconfig(m);
		seq_putc(m, '\n');
		return 0;
	}
#endif
	if (ksu_hideapps_is_current_hidden(KSU_HIDEAPP_FLAG_CMDLINE_SANITIZE)) {
		ksu_hideapp_show_sanitized_cmdline(m);
		return 0;
	}
	seq_puts(m, saved_command_line);
	seq_putc(m, '\n');
	return 0;
}

static int __init proc_cmdline_init(void)
{
	proc_create_single("cmdline", 0, NULL, cmdline_proc_show);
	return 0;
}
fs_initcall(proc_cmdline_init);
