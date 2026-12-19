#!/system/bin/sh
# Complete SUSFS v2.4.0 + KazeSU persistent configuration for Redmi Note 10S (rosemary/secret).
# Install target on device: /data/adb/service.d/90_susfs_rosemary.sh (chmod 0755)
# Requires root (KazeSU + /data/adb/ksud).

set -u

KSUD="/data/adb/ksud"
KSU_DIR="/data/adb/ksu"
CMDLINE_FAKE="${KSU_DIR}/cmdline_or_bootconfig.txt"
LOG_TAG="SUSFS_ROSEMARY"

# Stock-like uname (preserves 4.19.325 ABI/bpfloader prefix; removes custom build tags)
SUSFS_UNAME_RELEASE="${SUSFS_UNAME_RELEASE:-4.19.325-perf-g8f2a1c4b9e0d}"
SUSFS_UNAME_VERSION="${SUSFS_UNAME_VERSION:-#1 SMP PREEMPT Fri Dec 18 12:00:00 UTC 2026}"

# Apps allowed to see sus_path / sus_loop_path entries
SUS_PATH_ALLOW_PKGS="${SUS_PATH_ALLOW_PKGS:-com.kazesu.manager,bin.mt.plus,com.termux}"

# Root/modding app UIDs hidden from getpriority/setpriority/ioprio probes
PRIORITY_HIDE_PKGS="${PRIORITY_HIDE_PKGS:-com.kazesu.manager,bin.mt.plus,com.termux,com.franco.kernel,com.agy}"

log_msg() {
    log -t "$LOG_TAG" "$1" 2>/dev/null || echo "[$LOG_TAG] $1"
}

[ -x "$KSUD" ] || { log_msg "ksud not found at $KSUD"; exit 0; }

# Warn if conflicting legacy susfs_manager module is still enabled
if [ -d /data/adb/modules/susfs_manager ] && [ ! -e /data/adb/modules/susfs_manager/disable ]; then
    log_msg "WARNING: /data/adb/modules/susfs_manager is enabled and may overwrite avc_log_spoofing/hide_sus_mnts!"
fi

apply_core_toggles() {
    "$KSUD" susfs enable-avc-log-spoofing 1 >/dev/null 2>&1 && log_msg "avc_log_spoofing=1"
    "$KSUD" susfs hide-sus-mnts-for-non-su-procs 1 >/dev/null 2>&1 && log_msg "hide_sus_mnts_for_non_su_procs=1"
}

apply_uid_filters() {
    [ -n "$SUS_PATH_ALLOW_PKGS" ] && \
        "$KSUD" susfs set-sus-path-uid-filter "$SUS_PATH_ALLOW_PKGS" >/dev/null 2>&1 && \
        log_msg "sus_path_uid_filter=$SUS_PATH_ALLOW_PKGS"
    [ -n "$PRIORITY_HIDE_PKGS" ] && \
        "$KSUD" susfs set-priority-uid-filter "$PRIORITY_HIDE_PKGS" >/dev/null 2>&1 && \
        log_msg "priority_uid_filter=$PRIORITY_HIDE_PKGS"
}

apply_static_sus_paths() {
    for p in \
        /data/adb \
        /data/adb/ksu \
        /data/adb/ksud \
        /data/adb/kpm \
        /data/adb/modules \
        /data/adb/service.d \
        /data/adb/ksu/kazezygisk \
        /data/system/kazezygisk \
        /data/local/tmp/kaorios_rkp \
        /data/local/tmp/buildprop_backup_mixm \
        /data/local/tmp/miuicamera_orig_oat_backup \
        /data/local/tmp/kc.dex \
        /data/local/tmp/ui_settings.xml \
        /data/local/tmp/verify_cam.vdex \
        /data/local/tmp/MiuiCamera_v3_bak.apk \
        /data/local/tmp/MiuiCamera_v4_bak.apk
    do
        [ -e "$p" ] && "$KSUD" susfs add-sus-path "$p" >/dev/null 2>&1
    done
}

apply_sus_maps() {
    for m in \
        /data/system/kazezygisk/lib64/libkazezygisk.so \
        /data/system/kazezygisk/lib/libkazezygisk.so \
        /data/adb/ksu/kazezygisk/lib64/libkazezygisk.so \
        /data/adb/ksu/kazezygisk/lib/libkazezygisk.so \
        /data/adb/ksu/lib/libadbroot.so \
        /data/adb/ksu/kazezygisk/bin/kazezygisk-ptrace64 \
        /data/adb/ksu/kazezygisk/bin/kazezygiskd64
    do
        [ -e "$m" ] && "$KSUD" susfs add-sus-map "$m" >/dev/null 2>&1
    done
}

apply_sus_kstat() {
    [ -e /system/etc/hosts ] && \
        "$KSUD" susfs add-sus-kstat /system/etc/hosts >/dev/null 2>&1
    [ -e /product/priv-app/MiuiCamera/MiuiCamera.apk ] && \
        "$KSUD" susfs add-sus-kstat-statically \
            /product/priv-app/MiuiCamera/MiuiCamera.apk \
            1725 64772 1 179606971 \
            1230764400 0 1230764400 0 1230764400 0 \
            350800 4096 >/dev/null 2>&1 && \
        log_msg "sus_kstat applied for MiuiCamera.apk"
}

apply_sus_loop_paths() {
    for lp in \
        /data/media/0/MT2 \
        /sdcard/MT2 \
        /data/media/0/HyperKernel_Backups \
        /sdcard/HyperKernel_Backups \
        /data/media/0/SuSFS_Config_20261218_235328.susfs_backup.json \
        /sdcard/SuSFS_Config_20261218_235328.susfs_backup.json
    do
        [ -e "$lp" ] && "$KSUD" susfs add-sus-path-loop "$lp" >/dev/null 2>&1
    done
}

# 1. Core SUSFS toggles (early pass)
apply_core_toggles

# 2. Spoof kernel uname
"$KSUD" susfs set-uname "$SUSFS_UNAME_RELEASE" "$SUSFS_UNAME_VERSION" >/dev/null 2>&1 && \
    log_msg "uname=$SUSFS_UNAME_RELEASE"

# 3. Build spoofed /proc/cmdline from real device cmdline (preserves hardware tokens)
if [ -r /proc/cmdline ]; then
    RAW_CMDLINE="$(cat /proc/cmdline)"
    CLEAN_CMDLINE="$(printf '%s' "$RAW_CMDLINE" | sed \
        -e 's/androidboot\.verifiedbootstate=orange/androidboot.verifiedbootstate=green/g' \
        -e 's/buildvariant=userdebug/buildvariant=user/g' \
        -e 's/slub_debug=[^ ]* //g' \
        -e 's/page_owner=on //g')"
    case "$CLEAN_CMDLINE" in
        *androidboot.flash.locked=*) ;;
        *) CLEAN_CMDLINE="$CLEAN_CMDLINE androidboot.flash.locked=1" ;;
    esac
    case "$CLEAN_CMDLINE" in
        *androidboot.vbmeta.device_state=*) ;;
        *) CLEAN_CMDLINE="$CLEAN_CMDLINE androidboot.vbmeta.device_state=locked" ;;
    esac
    case "$CLEAN_CMDLINE" in
        *androidboot.veritymode=*) ;;
        *) CLEAN_CMDLINE="$CLEAN_CMDLINE androidboot.veritymode=enforcing" ;;
    esac
    if [ ! -f "$CMDLINE_FAKE" ] || [ "$(cat "$CMDLINE_FAKE" 2>/dev/null)" != "$CLEAN_CMDLINE" ]; then
        printf '%s\n' "$CLEAN_CMDLINE" > "$CMDLINE_FAKE"
        chmod 600 "$CMDLINE_FAKE"
    fi
    "$KSUD" susfs set-cmdline-or-bootconfig "$CMDLINE_FAKE" >/dev/null 2>&1 && \
        log_msg "cmdline spoof applied from $CMDLINE_FAKE"
fi

# 4-7. Early pass for UID filters, static paths, maps, and kstat
apply_uid_filters
apply_static_sus_paths
apply_sus_maps
apply_sus_kstat

# 8. Wait for boot completion & decrypted /sdcard mount before final enforcement
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 45 ]; do
    sleep 2
    i=$((i + 1))
done
j=0
while [ ! -d /sdcard/Android ] && [ "$j" -lt 60 ]; do
    sleep 1
    j=$((j + 1))
done

# Re-apply toggles, filters, all static sus_paths (incl. /data/local/tmp/*),
# sus_maps, sus_kstat, and FUSE sus_loop_paths after boot unlock so late-running
# scripts or recreated files cannot leave SUSFS partially disabled.
apply_core_toggles
apply_uid_filters
apply_static_sus_paths
apply_sus_maps
apply_sus_kstat
apply_sus_loop_paths

# 9. Silence SUSFS kernel logs in production
"$KSUD" susfs enable-log 0 >/dev/null 2>&1 && log_msg "susfs enable-log=0"

log_msg "SUSFS v2.4.0 complete configuration applied (post-boot enforced)"
exit 0
