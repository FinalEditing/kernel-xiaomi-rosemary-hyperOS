#!/system/bin/sh
# Professional SUSFS v2.4.0 + KazeSU persistent configuration for Redmi Note 10S (rosemary/secret).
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

# Apps allowed to see sus_path entries (e.g., MT Manager keeps access to /sdcard/MT2)
SUS_PATH_ALLOW_PKGS="${SUS_PATH_ALLOW_PKGS:-com.kazesu.manager,bin.mt.plus}"

# Optional: hide root/backup artifacts in /sdcard if set to 1 (off by default to keep backups visible)
HIDE_KERNEL_BACKUPS="${HIDE_KERNEL_BACKUPS:-0}"

log_msg() {
    log -t "$LOG_TAG" "$1" 2>/dev/null || echo "[$LOG_TAG] $1"
}

[ -x "$KSUD" ] || { log_msg "ksud not found at $KSUD"; exit 0; }

# 1. Core SUSFS toggles
"$KSUD" susfs enable-avc-log-spoofing 1 >/dev/null 2>&1 && log_msg "avc_log_spoofing=1"
"$KSUD" susfs hide-sus-mnts-for-non-su-procs 1 >/dev/null 2>&1 && log_msg "hide_sus_mnts_for_non_su_procs=1"

# 2. Spoof kernel uname (and keep persistent ksud config in sync)
"$KSUD" susfs set-uname "$SUSFS_UNAME_RELEASE" "$SUSFS_UNAME_VERSION" >/dev/null 2>&1 && \
    log_msg "uname set to $SUSFS_UNAME_RELEASE"
"$KSUD" susfs config set uname_value "$SUSFS_UNAME_RELEASE" >/dev/null 2>&1 || true
"$KSUD" susfs config set build_time_value "$SUSFS_UNAME_VERSION" >/dev/null 2>&1 || true

# 3. Build spoofed /proc/cmdline from the real device cmdline (preserves hardware tokens)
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

# 4. Allow-list trusted root/file-manager apps from sus_path hiding
if [ -n "$SUS_PATH_ALLOW_PKGS" ]; then
    "$KSUD" susfs set-sus-path-uid-filter "$SUS_PATH_ALLOW_PKGS" >/dev/null 2>&1 && \
        log_msg "sus_path_uid_filter=$SUS_PATH_ALLOW_PKGS"
fi

# 5. Immediate core root/Zygisk paths (available before /sdcard unlock)
for p in /data/adb /data/system/kazezygisk; do
    if [ -e "$p" ]; then
        "$KSUD" susfs add-sus-path "$p" >/dev/null 2>&1 && log_msg "add-sus-path $p"
    fi
done

# 6. Wait for boot completion & /sdcard FUSE mount (max 90s) before hiding FUSE paths
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 45 ]; do
    sleep 2
    i=$((i + 1))
done
j=0
while [ ! -d /sdcard/Android ] && [ "$j" -lt 30 ]; do
    sleep 1
    j=$((j + 1))
done

# Re-register /data/system/kazezygisk in case KazeZygisk recreated it late
[ -e /data/system/kazezygisk ] && "$KSUD" susfs add-sus-path /data/system/kazezygisk >/dev/null 2>&1

# Hide MT Manager folder from detector/banking apps (MT Manager itself is in sus_path_uid_filter)
for p in /data/media/0/MT2 /sdcard/MT2; do
    if [ -e "$p" ]; then
        "$KSUD" susfs add-sus-path-loop "$p" >/dev/null 2>&1 && log_msg "add-sus-path-loop $p"
    fi
done

# Optional: hide kernel recovery backups from untrusted apps
if [ "$HIDE_KERNEL_BACKUPS" = "1" ]; then
    for p in /data/media/0/HyperKernel_Backups /sdcard/HyperKernel_Backups; do
        if [ -e "$p" ]; then
            "$KSUD" susfs add-sus-path-loop "$p" >/dev/null 2>&1 && log_msg "add-sus-path-loop $p"
        fi
    done
fi

# 7. Silence SUSFS kernel logs in production once all rules are applied
"$KSUD" susfs enable-log 0 >/dev/null 2>&1 && log_msg "susfs enable-log=0"

log_msg "SUSFS v2.4.0 configuration complete"
exit 0
