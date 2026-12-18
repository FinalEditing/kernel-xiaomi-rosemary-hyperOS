#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

#include <linux/types.h>

struct page;
struct selinux_state;

void ksu_selinux_hide_init(void);
void ksu_selinux_hide_exit(void);
void ksu_selinux_hide_drop_backup_if_unused(void);
void ksu_selinux_hide_handle_second_stage(void);
void ksu_selinux_hide_handle_post_fs_data(void);

bool ksu_selinux_hide_is_enabled(void);
bool ksu_selinux_hide_should_mask_current(void);
bool ksu_selinux_hide_is_ctx_hidden(const char *ctx, size_t len);
struct page *ksu_selinux_hide_get_fake_status_page(void);
struct selinux_state *ksu_selinux_hide_get_effective_state(struct selinux_state *real_state);
bool ksu_selinux_hide_is_sid_nonstock(struct selinux_state *real_state, u32 sid);

#endif
