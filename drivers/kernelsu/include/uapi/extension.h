#ifndef __KSU_UAPI_EXTENSION_H
#define __KSU_UAPI_EXTENSION_H

#include <linux/ioctl.h>
#include <linux/types.h>

#include "uapi/manager.h"
#include "uapi/supercall.h"

/*
 * Extension subsystem architecture.
 *
 * The original kernel/policy/feature.{h,c} covers small, single-bit
 * features (su_compat, kernel_umount, sulog, etc.). Some KernelSU
 * subsystems however need a full UI surface (multiple lists, richer
 * payloads), so they used to expose their own ioctl numbers
 * (KSU_IOCTL_KPM, KSU_IOCTL_MANAGER, KSU_IOCTL_ADD_TRY_UMOUNT,
 *  KSU_IOCTL_LIST_TRY_UMOUNT, KSU_IOCTL_SET_SPOOF_CPU,
 *  KSU_IOCTL_ENABLE_KPM, ...).
 *
 * The extension subsystem unifies them behind a single ioctl,
 * KSU_IOCTL_EXTENSION. The first four bytes of each ioctl payload are
 * the extension id (enum ksu_extension_id). The remaining bytes are
 * opaque to the ioctl dispatcher and decoded by the registered
 * extension handler.
 *
 * There are three flavours of extension:
 *
 *   - "value-flavored": get/set a single u64 via ksu_extension_cmd.value.
 *     Suitable for sticky enable bits (DYNAMIC_MANAGER).
 *
 *   - "io-flavored"   : the handler receives the raw user pointer
 *     (cmd.user_ptr) and payload, e.g. CPU spoof keeps its existing
 *     ksu_set_spoof_cpu_cmd shape and is just forwarded; KPM
 *     forwards ksu_kpm_cmd; umount paths forward ksu_extension_umount_cmd.
 *
 *   - "io-only + get" : like KPM, supports a value GET to advertise
 *     compile-time availability (e.g. CONFIG_KPM) but has no
 *     runtime sticky SET. KSU_EXTENSION_SET returns -EOPNOTSUPP.
 *
 * Each handler advertises its flavour through the ksu_extension_handler
 * registration so userspace can probe it via KSU_EXTENSION_GET and read
 * cmd.supported.
 *
 * ---------------------------------------------------------------------
 * Capability bits (cmd.supported)
 * ---------------------------------------------------------------------
 *
 * cmd.supported is a flag field filled by the kernel on every successful
 * call. It is the single source of truth for "what can this extension
 * do"; userspace must not keep a parallel table, because such a table
 * silently drifts from the kernel's handler table.
 *
 *   - bit 0: KSU_FEATURE_FLAG_SUPPORTED  a handler is registered
 *   - bit 1: KSU_EXTENSION_FLAG_STICKY   runtime get/set of a u64 exists,
 *                                        so a toggle is meaningful
 *   - bit 2: KSU_EXTENSION_FLAG_PERSIST  the sticky value survives reboot
 *                                        (userspace persists and replays it)
 *   - bit 3: KSU_EXTENSION_FLAG_PER_UID  the extension's state is scoped
 *                                        per uid, not one global value
 *   - bit 4: KSU_EXTENSION_FLAG_REBOOT   changes only take effect after a
 *                                        reboot
 *   - bit 7: KSU_EXTENSION_FLAG_FORCED   pinned by force_extension=; SET and
 *                                        WIPE are refused with -EPERM
 *
 * Bits 5, 6 and 8..31 are reserved: the kernel never sets them and
 * userspace must ignore them.
 *
 * ---------------------------------------------------------------------
 * Extension ABI version
 * ---------------------------------------------------------------------
 *
 * cmd.api_version carries the extension ABI version the caller speaks and
 * is overwritten with the kernel's version on success. It exists so a
 * handler can refuse a caller that is too old to build the payload the
 * handler expects: the handler declares a minimum version and the kernel
 * answers -EOPNOTSUPP instead of parsing a struct the caller never knew
 * about. 0 means "client predates this field" and is treated as ABI 1.
 *
 * The capability bits above bit 0 are only meaningful on a kernel that
 * answers KSU_EXTENSION_ABI. A version field alone cannot distinguish
 * "new kernel" from "old kernel", because kernels that predate this field
 * simply echo cmd.api_version back verbatim. The probe removes the
 * ambiguity by using an id that is out of range for the handler table, so
 * an old kernel rejects it with -EINVAL:
 *
 *   id  = KSU_EXTENSION_ABI_PROBE_ID   (never a real extension)
 *   op  = KSU_EXTENSION_ABI
 *   out: cmd.api_version = highest ABI version the kernel speaks (>= 1)
 *
 * ABI 2 adds KSU_EXTENSION_ENUM, which lets userspace discover handlers
 * without a compiled-in copy of enum ksu_extension_id.
 *
 * Userspace MUST treat any error from the probe as "legacy kernel, the
 * capability bits are unavailable" and fall back to its own knowledge for
 * that boot only.
 */

enum ksu_extension_id {
    KSU_EXTENSION_KPM = 0,
    KSU_EXTENSION_CPU_SPOOF = 1,
    KSU_EXTENSION_UMOUNT_PATHS = 2,
    KSU_EXTENSION_DYNAMIC_MANAGER = 3,
    KSU_EXTENSION_SUSFS = 4,
    KSU_EXTENSION_VERSION_SPOOF = 5,
    KSU_EXTENSION_HIDEAPPS = 6,

    KSU_EXTENSION_MAX
};

/* Operation discriminator for the unified KSU_IOCTL_EXTENSION. */
#define KSU_EXTENSION_GET  1u
#define KSU_EXTENSION_SET  2u
#define KSU_EXTENSION_IO   3u
#define KSU_EXTENSION_WIPE 4u
/* Answers the extension ABI probe; see the api_version discussion above. */
#define KSU_EXTENSION_ABI  5u
/*
 * Enumerates registered handlers so userspace does not need a mirror of
 * enum ksu_extension_id. ABI 2+ only.
 *
 *   id       = KSU_EXTENSION_ABI_PROBE_ID (keeps pre-ABI-2 kernels rejecting
 *              the call with -EINVAL instead of misreading it)
 *   value    = zero-based index among registered handlers
 *   user_ptr = struct ksu_extension_desc __user *
 *
 * Returns 0 and fills the descriptor, or -ENOENT once index is past the last
 * registered handler. The reply also echoes id/supported/api_version, but the
 * descriptor is the authoritative copy.
 */
#define KSU_EXTENSION_ENUM 6u

/*
 * Extension ABI version spoken by this kernel, and the id reserved for the
 * probe that reports it. The id is deliberately out of range for
 * enum ksu_extension_id so kernels that predate the probe reject the call
 * with -EINVAL instead of treating it as a regular GET.
 */
#define KSU_EXTENSION_API_VERSION   2u
#define KSU_EXTENSION_ABI_PROBE_ID  0xFFFFFFFFu

/* Longest handler name reported through KSU_EXTENSION_ENUM, including NUL. */
#define KSU_EXTENSION_NAME_LEN 32

/*
 * One handler as reported by KSU_EXTENSION_ENUM. `caps` carries the same
 * semantic bits as cmd.supported plus KSU_FEATURE_FLAG_SUPPORTED; `forced`
 * is split out because it is mutable boot state, not a handler property.
 * `min_api_version` is the lowest caller ABI the handler accepts (0 = any).
 */
struct ksu_extension_desc {
    __u32 id;
    __u32 caps;
    __u32 min_api_version;
    __u32 forced;
    char name[KSU_EXTENSION_NAME_LEN];
};

/* Capability bits returned in cmd.supported.
 * KSU_FEATURE_FLAG_SUPPORTED is shared with uapi/supercall.h; bit 7 keeps
 * its historical value so managers built before the other bits existed
 * still read FORCED correctly. */
#define KSU_EXTENSION_FLAG_STICKY   (1u << 1)
#define KSU_EXTENSION_FLAG_PERSIST  (1u << 2)
#define KSU_EXTENSION_FLAG_PER_UID  (1u << 3)
#define KSU_EXTENSION_FLAG_REBOOT   (1u << 4)
#define KSU_EXTENSION_FLAG_FORCED   (1u << 7)

/* Common header for the unified extension ioctl. */
struct ksu_extension_cmd {
    __u32 id;                  /* ksu_extension_id, in */
    __u32 op;                  /* KSU_EXTENSION_* in */
    __u32 supported;           /* capability bitfield, out (see above) */
    __u32 api_version;         /* extension ABI version, in/out (see above) */
    __u64 value;               /* sticky state bit, in/out */
    __u64 user_ptr;            /* opaque user pointer, in (for KSU_EXTENSION_IO) */
};

// 0. KPM
static const __u32 SUKISU_KPM_LOAD = 1;
static const __u32 SUKISU_KPM_UNLOAD = 2;
static const __u32 SUKISU_KPM_NUM = 3;
static const __u32 SUKISU_KPM_LIST = 4;
static const __u32 SUKISU_KPM_INFO = 5;
static const __u32 SUKISU_KPM_CONTROL = 6;
static const __u32 SUKISU_KPM_VERSION = 7;
/* Optional event-aware load used for boot-stage modules. */
static const __u32 SUKISU_KPM_LOAD_EVENT = 8;

struct ksu_kpm_cmd {
    __aligned_u64 control_code;
    __aligned_u64 arg1;
    __aligned_u64 arg2;
    __aligned_u64 result_code;
};

/* arg2 payload for SUKISU_KPM_LOAD_EVENT. Both fields are user pointers. */
struct ksu_kpm_load_event_cmd {
    __aligned_u64 args;
    __aligned_u64 event;
};

// 1. CPU_SPOOF
struct ksu_set_spoof_cpu_cmd {
    __u32 cpu_index;  /* Target processor core index */
    __u32 midr;       /* Main ID Register payload */
    __u32 bogomips;   /* BogoMIPS performance timing metric */
    __u64 hwcap;      /* Main ELF Hardware Capabilities mask */
    __u64 hwcap2;     /* Auxiliary ELF Hardware Capabilities mask */
};
// 2. UMOUNT_PATHS
struct ksu_list_try_umount_cmd {
    __aligned_u64 arg; // User buffer
    __u32 buf_size; // Buffer size provided by userspace
};

/*
 * Umount paths extension io payload. A small header is followed by the
 * legacy ksu_add_try_umount_cmd or ksu_list_try_umount_cmd payload.
 * Both userspace (manager/app/src/main/cpp/ksu.cc) and the kernel
 * handler (kernel/extension/umount_paths.c) build/read this layout.
 */
struct ksu_extension_umount_cmd {
    __u32 op;                  /* KSU_UMOUNT_IO_OP_* in */
    __u32 reserved;
    union {
        struct ksu_add_try_umount_cmd add;
        struct ksu_list_try_umount_cmd list;
    } payload;
};

#define KSU_UMOUNT_IO_OP_ADD  1u
#define KSU_UMOUNT_IO_OP_DEL  2u
#define KSU_UMOUNT_IO_OP_LIST 3u

/* 5. VERSION_SPOOF */
#define KSU_VERSION_SPOOF_IO_GET   1u
#define KSU_VERSION_SPOOF_IO_SET   2u
#define KSU_VERSION_SPOOF_IO_RESET 3u
#define KSU_VERSION_SPOOF_WORKING_VERSION (1u << 0)
#define KSU_VERSION_SPOOF_FULL_VERSION    (1u << 1)
#define KSU_VERSION_SPOOF_UAPI_VERSION    (1u << 2)
#define KSU_VERSION_SPOOF_MASK_ALL \
    (KSU_VERSION_SPOOF_WORKING_VERSION | KSU_VERSION_SPOOF_FULL_VERSION | \
     KSU_VERSION_SPOOF_UAPI_VERSION)
struct ksu_version_spoof_cmd {
    __u32 op;
    __u32 mask;
    __u32 working_version;
    __u32 uapi_version;
    char full_version[255];
    /* Read-only build values returned by GET. */
    __u32 default_working_version;
    __u32 default_uapi_version;
    char default_full_version[255];
};

/* 6. HIDEAPPS SU */
#define KSU_HIDEAPPS_UAPI_VERSION 3u

#define KSU_HIDEAPPS_IO_OP_ADD            1u /* arg: NUL-terminated pkg; optional uid=profile, flags=custom_flags */
#define KSU_HIDEAPPS_IO_OP_DEL            2u /* arg: NUL-terminated package name */
#define KSU_HIDEAPPS_IO_OP_LIST           3u /* arg: user buf receiving "pkg\tuid\n..." */
#define KSU_HIDEAPPS_IO_OP_SET_ALL        4u /* arg: newline/comma list ("pkg" or "pkg\tprofile\tflags") */
#define KSU_HIDEAPPS_IO_OP_GET_STATE      5u /* out: flags, uid=count, buf_size=enabled */
#define KSU_HIDEAPPS_IO_OP_SET_FLAGS      6u /* in: global flags bitmask */
#define KSU_HIDEAPPS_IO_OP_CHECK_UID      7u /* in: uid; out: flags (0/1), buf_size=effective_flags */
#define KSU_HIDEAPPS_IO_OP_SET_APP_POLICY 8u /* in: arg=pkg, uid=profile, flags=custom_flags, buf_size=auto_add */
#define KSU_HIDEAPPS_IO_OP_GET_APP_POLICY 9u /* in: arg=pkg; out: uid=profile, flags=custom_flags, buf_size=appid */
#define KSU_HIDEAPPS_IO_OP_LIST_V2        10u /* arg: "pkg\tuid\tprofile\tcustom_flags\teffective_flags\n" */
#define KSU_HIDEAPPS_IO_OP_CUSTOM_PATHS   11u /* in: uid=sub_op (0=list,1=add,2=del,3=set_all,4=clear) */
#define KSU_HIDEAPPS_IO_OP_CLOAK_PKGS     12u /* in: uid=sub_op (0=list,1=add,2=del,3=set_all,4=clear) */
#define KSU_HIDEAPPS_IO_OP_AUDIT_UID      13u /* in: uid; out: flags=effective_flags, buf_size=audit_bits */
#define KSU_HIDEAPPS_IO_OP_GET_META       14u /* in/out: arg -> struct ksu_hideapps_meta */

/* Sub-operations for CUSTOM_PATHS and CLOAK_PKGS */
#define KSU_HIDEAPPS_SUBOP_LIST    0u
#define KSU_HIDEAPPS_SUBOP_ADD     1u
#define KSU_HIDEAPPS_SUBOP_DEL     2u
#define KSU_HIDEAPPS_SUBOP_SET_ALL 3u
#define KSU_HIDEAPPS_SUBOP_CLEAR   4u

/* Per-app isolation profiles */
#define KSU_HIDEAPP_PROFILE_GLOBAL  0u /* Inherit global hideapps flags */
#define KSU_HIDEAPP_PROFILE_BANKING 1u /* Strict all-layer isolation */
#define KSU_HIDEAPP_PROFILE_GAMING  2u /* Anti-cheat runtime & filesystem isolation */
#define KSU_HIDEAPP_PROFILE_LIGHT   3u /* Minimal supercall + VFS + mount + proc + nomount */
#define KSU_HIDEAPP_PROFILE_CUSTOM  4u /* Use per-app explicit bitmask */
#define KSU_HIDEAPP_PROFILE_MAX     KSU_HIDEAPP_PROFILE_CUSTOM

/* Protection layer bitmask flags (bits 0..11) */
#define KSU_HIDEAPP_FLAG_SUPERCALL_BLACKOUT  (1u << 0)
#define KSU_HIDEAPP_FLAG_VFS_AUTO_HIDE       (1u << 1)
#define KSU_HIDEAPP_FLAG_MOUNT_FORCE_HIDE    (1u << 2)
#define KSU_HIDEAPP_FLAG_SELINUX_MASK        (1u << 3)
#define KSU_HIDEAPP_FLAG_PROC_UID_HIDE       (1u << 4)
#define KSU_HIDEAPP_FLAG_CMDLINE_SANITIZE    (1u << 5)
#define KSU_HIDEAPP_FLAG_COVER_ISOLATED      (1u << 6)
#define KSU_HIDEAPP_FLAG_MAPS_SANITIZE       (1u << 7)
#define KSU_HIDEAPP_FLAG_KALLSYMS_UNAME_HIDE (1u << 8)
#define KSU_HIDEAPP_FLAG_CUSTOM_VFS_PATHS    (1u << 9)
#define KSU_HIDEAPP_FLAG_COMPANION_CLOAK     (1u << 10)
#define KSU_HIDEAPP_FLAG_NOMOUNT_BYPASS      (1u << 11)
#define KSU_HIDEAPP_FLAG_ZYGISK_ISOLATE      (1u << 12)

#define KSU_HIDEAPP_FLAGS_ALL \
    (KSU_HIDEAPP_FLAG_SUPERCALL_BLACKOUT  | KSU_HIDEAPP_FLAG_VFS_AUTO_HIDE | \
     KSU_HIDEAPP_FLAG_MOUNT_FORCE_HIDE    | KSU_HIDEAPP_FLAG_SELINUX_MASK  | \
     KSU_HIDEAPP_FLAG_PROC_UID_HIDE       | KSU_HIDEAPP_FLAG_CMDLINE_SANITIZE | \
     KSU_HIDEAPP_FLAG_COVER_ISOLATED      | KSU_HIDEAPP_FLAG_MAPS_SANITIZE | \
     KSU_HIDEAPP_FLAG_KALLSYMS_UNAME_HIDE | KSU_HIDEAPP_FLAG_CUSTOM_VFS_PATHS | \
     KSU_HIDEAPP_FLAG_COMPANION_CLOAK     | KSU_HIDEAPP_FLAG_NOMOUNT_BYPASS | \
     KSU_HIDEAPP_FLAG_ZYGISK_ISOLATE)
#define KSU_HIDEAPP_FLAGS_DEFAULT KSU_HIDEAPP_FLAGS_ALL

#define KSU_HIDEAPP_FLAGS_PROFILE_BANKING KSU_HIDEAPP_FLAGS_ALL
#define KSU_HIDEAPP_FLAGS_PROFILE_GAMING \
    (KSU_HIDEAPP_FLAG_SUPERCALL_BLACKOUT | KSU_HIDEAPP_FLAG_VFS_AUTO_HIDE | \
     KSU_HIDEAPP_FLAG_MOUNT_FORCE_HIDE   | KSU_HIDEAPP_FLAG_PROC_UID_HIDE | \
     KSU_HIDEAPP_FLAG_COVER_ISOLATED     | KSU_HIDEAPP_FLAG_MAPS_SANITIZE | \
     KSU_HIDEAPP_FLAG_CUSTOM_VFS_PATHS   | KSU_HIDEAPP_FLAG_COMPANION_CLOAK | \
     KSU_HIDEAPP_FLAG_NOMOUNT_BYPASS     | KSU_HIDEAPP_FLAG_ZYGISK_ISOLATE)
#define KSU_HIDEAPP_FLAGS_PROFILE_LIGHT \
    (KSU_HIDEAPP_FLAG_SUPERCALL_BLACKOUT | KSU_HIDEAPP_FLAG_VFS_AUTO_HIDE | \
     KSU_HIDEAPP_FLAG_MOUNT_FORCE_HIDE   | KSU_HIDEAPP_FLAG_PROC_UID_HIDE | \
     KSU_HIDEAPP_FLAG_NOMOUNT_BYPASS     | KSU_HIDEAPP_FLAG_ZYGISK_ISOLATE)

/* Bitfields returned in cmd.buf_size by KSU_HIDEAPPS_IO_OP_AUDIT_UID */
#define KSU_HIDEAPPS_AUDIT_HIDDEN           (1u << 0)
#define KSU_HIDEAPPS_AUDIT_ISOLATED         (1u << 1)
#define KSU_HIDEAPPS_AUDIT_MANAGER          (1u << 2)
#define KSU_HIDEAPPS_AUDIT_CUSTOM_POLICY    (1u << 3)
#define KSU_HIDEAPPS_AUDIT_NOMOUNT_BYPASS   (1u << 4)
#define KSU_HIDEAPPS_AUDIT_LIVE_TASK_TIF    (1u << 5)
#define KSU_HIDEAPPS_AUDIT_VFS_MARKED       (1u << 6)
#define KSU_HIDEAPPS_AUDIT_COMPANION_CLOAK  (1u << 7)
#define KSU_HIDEAPPS_AUDIT_PROFILE_SHIFT    8u
#define KSU_HIDEAPPS_AUDIT_PROFILE_MASK     0xFF00u
#define KSU_HIDEAPPS_AUDIT_ZYGISK_ISOLATE   (1u << 16)

struct ksu_extension_hideapps_cmd {
    __u32 op;
    __u32 flags;
    __u32 uid;
    __u32 buf_size;
    __aligned_u64 arg;
};

struct ksu_hideapps_meta {
    __u32 uapi_version;
    __u32 supported_flags;
    __u32 global_flags;
    __u32 enabled;
    __u32 app_count;
    __u32 custom_path_count;
    __u32 cloak_pkg_count;
    __u32 active_vfs_inodes;
};

/* IOCTL command: one ioctl, extension handlers are enumerated above. */
static const __u32 KSU_IOCTL_EXTENSION =
    _IOC(_IOC_READ | _IOC_WRITE, 'K', 300, sizeof(struct ksu_extension_cmd));

/*
 * NOTE: the `force_extension=<id>:<value>` boot-config encoding is
 * kernel-internal ABI between `force_extension_param_set()` and the
 * per-handler `apply_forced` callback. It does NOT cross the
 * user/kernel boundary on this code path. Its macros and full
 * documentation live in kernel/extension/extension.h, not here.
 */

#endif /* __KSU_UAPI_EXTENSION_H */
