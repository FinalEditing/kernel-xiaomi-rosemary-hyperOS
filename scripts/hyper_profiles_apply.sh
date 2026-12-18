#!/system/bin/sh
# Companion helper script for Hyper Kernel Profiles (/sys/kernel/hyper_profiles/)
# Suitable for KernelSU / Magisk service.d (post-boot) or manual shell usage.
#
# Usage:
#   hyper_profiles_apply.sh                 # wait for boot_completed and reapply
#   hyper_profiles_apply.sh <name|id>       # switch active profile
#   hyper_profiles_apply.sh status          # dump live status & governor params
#   hyper_profiles_apply.sh list            # list available profiles
#   hyper_profiles_apply.sh gov [auto|name] # show or override CPU governor
#   hyper_profiles_apply.sh lock <bitmask>  # e.g. 0x0f (ppm|cpuset|uclamp|ged)

HP_DIR="/sys/kernel/hyper_profiles"

if [ ! -d "$HP_DIR" ]; then
    echo "error: $HP_DIR not found (CONFIG_HYPER_PROFILES disabled?)" >&2
    exit 1
fi

case "${1:-boot}" in
    boot)
        while [ "$(getprop sys.boot_completed)" != "1" ]; do
            sleep 2
        done
        sleep 3
        echo 1 > "$HP_DIR/reapply"
        ;;
    list)
        cat "$HP_DIR/available_profiles"
        ;;
    status)
        cat "$HP_DIR/status"
        echo "--- governor_params ---"
        cat "$HP_DIR/governor_params"
        ;;
    gov)
        if [ -z "$2" ]; then
            cat "$HP_DIR/governor_override"
            echo "available: $(cat "$HP_DIR/available_governors")"
        else
            echo "$2" > "$HP_DIR/governor_override"
            sleep 1
            cat "$HP_DIR/governor_params"
        fi
        ;;
    lock)
        if [ -z "$2" ]; then
            cat "$HP_DIR/lock_mode"
        else
            echo "$2" > "$HP_DIR/lock_mode"
        fi
        ;;
    *)
        echo "$1" > "$HP_DIR/active_profile"
        sleep 1
        cat "$HP_DIR/active_profile"
        ;;
esac
