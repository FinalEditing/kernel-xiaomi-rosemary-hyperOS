#!/sbin/sh
# Environment & Backup Discovery Probe for HyperKernel Rosemary Installer.
# Safe POSIX sh (BusyBox ash compatible). Supports mock env overrides for host tests.

KEY="${1:-}"
[ -n "$KEY" ] || exit 1

# Allow overriding search dirs during automated tests (colon-separated)
DEFAULT_BACKUP_DIRS="/data/media/0/HyperKernel_Backups:/sdcard/HyperKernel_Backups:/external_sd/HyperKernel_Backups:/usb-otg/HyperKernel_Backups"
SEARCH_DIRS="${BACKUP_SEARCH_DIRS:-$DEFAULT_BACKUP_DIRS}"

safe_getprop() {
  if command -v getprop >/dev/null 2>&1; then
    getprop "$1" 2>/dev/null | tr -d '\r' | head -n1
  fi
}

get_device_codename() {
  if [ -n "${MOCK_DEVICE:-}" ]; then
    printf '%s' "$MOCK_DEVICE" | tr '[:upper:]' '[:lower:]' | tr -d ' \t\r\n'
    return 0
  fi
  local p v
  for p in ro.product.device ro.build.product ro.product.vendor.device ro.product.system.device ro.product.odm.device; do
    v="$(safe_getprop "$p")"
    if [ -n "$v" ]; then
      printf '%s' "$v" | tr '[:upper:]' '[:lower:]' | tr -d ' \t\r\n'
      return 0
    fi
  done
  printf 'unknown'
}

is_device_supported() {
  local d
  d="$(get_device_codename)"
  case "$d" in
    rosemary|rosemary_p|maltose|secret) printf '1' ;;
    *) printf '0' ;;
  esac
}

get_slot() {
  if [ -n "${MOCK_SLOT:-}" ]; then
    case "$MOCK_SLOT" in
      _a|_b) printf '%s' "$MOCK_SLOT" ;;
      a|b)   printf '_%s' "$MOCK_SLOT" ;;
      *)     printf 'none' ;;
    esac
    return 0
  fi
  local s=""
  s="$(safe_getprop ro.boot.slot_suffix)"
  if [ -z "$s" ] && [ -r /proc/cmdline ]; then
    s="$(sed -n 's/.*androidboot\.slot_suffix=\([^ ]*\).*/\1/p' /proc/cmdline | head -n1)"
  fi
  if [ -z "$s" ]; then
    s="$(safe_getprop ro.boot.slot)"
    [ -z "$s" ] && [ -r /proc/cmdline ] && s="$(sed -n 's/.*androidboot\.slot=\([^ ]*\).*/\1/p' /proc/cmdline | head -n1)"
    case "$s" in
      a|b) s="_$s" ;;
    esac
  fi
  case "$s" in
    _a|_b) printf '%s' "$s" ;;
    *) printf 'none' ;;
  esac
}

get_boot_mode_label() {
  if [ -n "${MOCK_BOOTMODE:-}" ]; then
    printf '%s' "$MOCK_BOOTMODE"
    return 0
  fi
  if [ "${AROMA_VOLKEY:-0}" = "1" ]; then
    printf 'Volume-Key Mode'
  elif [ "${BOOTMODE:-false}" = "true" ] || [ "${BOOTMODE:-0}" = "1" ]; then
    printf 'Android App (BOOTMODE=1)'
  else
    printf 'Recovery (Touch GUI)'
  fi
}

get_battery_pct() {
  if [ -n "${MOCK_BATTERY:-}" ]; then
    printf '%s' "$MOCK_BATTERY"
    return 0
  fi
  local f cap=""
  for f in /sys/class/power_supply/battery/capacity /sys/class/power_supply/Battery/capacity /sys/class/power_supply/BAT0/capacity; do
    if [ -r "$f" ]; then
      cap="$(tr -d ' \t\r\n' < "$f" 2>/dev/null)"
      break
    fi
  done
  case "$cap" in
    ''|*[!0-9]*) printf 'unknown' ;;
    *) printf '%s' "$cap" ;;
  esac
}

get_battery_warn() {
  local b
  b="$(get_battery_pct)"
  case "$b" in
    ''|*[!0-9]*) printf '0' ;;
    *)
      if [ "$b" -lt 20 ]; then printf '1'; else printf '0'; fi
      ;;
  esac
}

get_kernel_release() {
  if [ -n "${MOCK_KERNEL_REL:-}" ]; then
    printf '%s' "$MOCK_KERNEL_REL"
    return 0
  fi
  uname -r 2>/dev/null || printf 'unknown'
}

get_android_ver() {
  if [ -n "${MOCK_ANDROID_VER:-}" ]; then
    printf '%s' "$MOCK_ANDROID_VER"
    return 0
  fi
  local v
  v="$(safe_getprop ro.build.version.release)"
  printf '%s' "${v:-unknown}"
}

get_rom_info() {
  if [ -n "${MOCK_ROM_PROP:-}" ]; then
    printf '%s' "$MOCK_ROM_PROP"
    return 0
  fi
  local v
  v="$(safe_getprop ro.build.display.id)"
  printf '%s' "${v:-unknown}"
}

get_variant() {
  if [ -n "${ZIP_VARIANT:-}" ]; then
    printf '%s' "$ZIP_VARIANT"
    return 0
  fi
  local meta_dir="${ANI_META_DIR:-/tmp/aroma-ak3/meta}"
  if [ -r "$meta_dir/variant.txt" ]; then
    tr -d '\r\n' < "$meta_dir/variant.txt"
    return 0
  fi
  printf 'KazeSU'
}

get_edition_summary() {
  local v
  v="$(get_variant)"
  if [ "$v" = "Vanilla" ]; then
    printf 'Vanilla build (stock security, no KazeSU / SUSFS / KPM / NoMount)'
  else
    printf 'KazeSU 35088, SUSFS v2.4.0, Hideapps SU ABI v3.1, True Stock SELinux Hide, NoMount & Native ARM64 KPM'
  fi
}

get_has_payload() {
  if [ -n "${MOCK_HAS_PAYLOAD:-}" ]; then
    printf '%s' "$MOCK_HAS_PAYLOAD"
    return 0
  fi
  if [ -n "${ZIP_HAS_PAYLOAD:-}" ]; then
    printf '%s' "$ZIP_HAS_PAYLOAD"
    return 0
  fi
  local z="${ZIPFILE:-${UPDATE_PACKAGE:-}}"
  if [ -n "$z" ] && [ -f "$z" ] && command -v unzip >/dev/null 2>&1; then
    if unzip -l "$z" Image.gz-dtb >/dev/null 2>&1; then
      printf '1'
      return 0
    fi
  fi
  printf '0'
}

# Check if a candidate HyperKernel_Backups directory resides on a writable persistent mount.
# Rejects /tmp and /dev/tmp unless ALLOW_TEST_TMP=1.
is_persistent_writable_dir() {
  local d="$1"
  local parent="" probe=""
  if [ "${ALLOW_TEST_TMP:-0}" != "1" ]; then
    case "$d" in
      /tmp|/tmp/*|/dev/tmp|/dev/tmp/*) return 1 ;;
    esac
  fi
  # Find nearest existing ancestor
  parent="$d"
  while [ ! -d "$parent" ] && [ "$parent" != "/" ] && [ -n "$parent" ]; do
    parent="$(dirname "$parent")"
  done
  [ -d "$parent" ] || return 1

  # Reject empty mount stub dirs on unmounted external_sd / usb-otg / data/media/0
  if [ "${ALLOW_TEST_TMP:-0}" != "1" ]; then
    case "$d" in
      /external_sd/*) grep -q ' /external_sd ' /proc/mounts 2>/dev/null || return 1 ;;
      /usb-otg/*)     grep -q ' /usb-otg ' /proc/mounts 2>/dev/null || return 1 ;;
      /data/media/0/*)
        [ -d /data/media/0 ] || return 1
        grep -q ' /data ' /proc/mounts 2>/dev/null || return 1
        ;;
      /sdcard/*)
        [ -e /sdcard ] || return 1
        if ! grep -qE ' (/sdcard|/data|/storage/emulated) ' /proc/mounts 2>/dev/null; then
          return 1
        fi
        ;;
    esac
  fi

  # Verify actual write/delete probe without creating empty backup folders on cancel
  local probe_dir="$d"
  [ -d "$probe_dir" ] || probe_dir="$parent"
  probe="$probe_dir/.hk_write_probe_$$"
  if ( : > "$probe" ) 2>/dev/null; then
    rm -f "$probe" 2>/dev/null
    return 0
  fi
  return 1
}

get_backup_target_dir() {
  local old_ifs="$IFS"
  IFS=':'
  for d in $SEARCH_DIRS; do
    [ -n "$d" ] || continue
    if is_persistent_writable_dir "$d"; then
      IFS="$old_ifs"
      printf '%s' "$d"
      return 0
    fi
  done
  IFS="$old_ifs"
  printf 'NONE'
}

get_free_mb() {
  local d="$1"
  if [ "$d" = "NONE" ] || [ ! -d "$d" ]; then
    printf '0'
    return 0
  fi
  local kb=""
  kb="$(df -Pk "$d" 2>/dev/null | awk 'NR==2 {print $4}')"
  case "$kb" in
    ''|*[!0-9]*) printf '0' ;;
    *) printf '%s' $((kb / 1024)) ;;
  esac
}

get_data_adb_ready() {
  if [ -n "${MOCK_DATA_ADB_READY:-}" ]; then
    printf '%s' "$MOCK_DATA_ADB_READY"
    return 0
  fi
  local root="${DATA_ADB_DIR:-/data/adb}"
  if [ -d "$root" ] && [ -w "$root" ]; then
    printf '1'
  else
    printf '0'
  fi
}

meta_get() {
  local f="$1" k="$2"
  [ -r "$f" ] || return 0
  sed -n "s/^${k}=//p" "$f" | head -n1 | tr -d "\r\"'"
}

# List valid backup directories sorted newest-first (by BACKUP_ID descending),
# deduplicated by BACKUP_ID and resolved directory path.
list_valid_backups() {
  local old_ifs="$IFS" d sub bid seen_ids=" " seen_real=" " real=""
  local tmp_list=""
  tmp_list="$(mktemp 2>/dev/null || printf '/tmp/.hk_blist_%s' "$$")"
  : > "$tmp_list"

  IFS=':'
  for d in $SEARCH_DIRS; do
    [ -d "$d" ] || continue
    for sub in "$d"/HyperKernel_Backup_*; do
      [ -d "$sub" ] || continue
      [ -r "$sub/metadata.env" ] && [ -r "$sub/manifest.sha256" ] || continue
      case "$sub" in
        */.tmp_*) continue ;;
      esac
      bid="$(meta_get "$sub/metadata.env" BACKUP_ID)"
      [ -n "$bid" ] || bid="$(basename "$sub")"
      real="$(cd "$sub" 2>/dev/null && pwd -P)"
      [ -n "$real" ] || real="$sub"
      case "$seen_ids" in *" $bid "*) continue ;; esac
      case "$seen_real" in *" $real "*) continue ;; esac
      seen_ids="${seen_ids}${bid} "
      seen_real="${seen_real}${real} "
      printf '%s|%s\n' "$bid" "$sub" >> "$tmp_list"
    done
  done
  IFS="$old_ifs"

  LC_ALL=C sort -r "$tmp_list" 2>/dev/null
  rm -f "$tmp_list" 2>/dev/null
}

backup_entry_field() {
  local idx="$1" field="$2"
  local line="" bid="" path="" slot="" krel="" ts=""
  line="$(list_valid_backups | sed -n "${idx}p")"
  if [ -z "$line" ]; then
    case "$field" in
      exists) printf '0' ;;
      *)      printf '' ;;
    esac
    return 0
  fi
  bid="${line%%|*}"
  path="${line#*|}"
  slot="$(meta_get "$path/metadata.env" SLOT)"
  krel="$(meta_get "$path/metadata.env" KERNEL_RELEASE)"
  ts="$(meta_get "$path/metadata.env" TIMESTAMP)"
  case "$field" in
    exists) printf '1' ;;
    id)     printf '%s' "$bid" ;;
    path)   printf '%s' "$path" ;;
    slot)   printf '%s' "${slot:-unknown}" ;;
    label)  printf '%s (slot %s)' "$bid" "${slot:-?}" ;;
    desc)   printf 'Kernel: %s | Date: %s | %s' "${krel:-unknown}" "${ts:-unknown}" "$path" ;;
  esac
}

case "$KEY" in
  device_codename)  get_device_codename ;;
  device_supported) is_device_supported ;;
  slot)             get_slot ;;
  boot_mode_label)  get_boot_mode_label ;;
  battery_pct)      get_battery_pct ;;
  battery_warn)     get_battery_warn ;;
  kernel_release)   get_kernel_release ;;
  android_ver)      get_android_ver ;;
  rom_info)         get_rom_info ;;
  variant)          get_variant ;;
  edition_summary)  get_edition_summary ;;
  has_payload)      get_has_payload ;;
  backup_target_dir) get_backup_target_dir ;;
  backup_writable)
    t="$(get_backup_target_dir)"
    if [ "$t" != "NONE" ]; then printf '1'; else printf '0'; fi
    ;;
  backup_free_mb)
    t="$(get_backup_target_dir)"
    get_free_mb "$t"
    ;;
  data_adb_ready)   get_data_adb_ready ;;
  has_backup)
    cnt="$(list_valid_backups | wc -l | tr -d ' ')"
    if [ "${cnt:-0}" -gt 0 ]; then printf '1'; else printf '0'; fi
    ;;
  backup_count)
    list_valid_backups | wc -l | tr -d ' '
    ;;
  latest_backup_id)
    v="$(backup_entry_field 1 id)"
    printf '%s' "${v:-none}"
    ;;
  latest_backup_path)
    v="$(backup_entry_field 1 path)"
    printf '%s' "${v:-}"
    ;;
  latest_backup_slot)
    v="$(backup_entry_field 1 slot)"
    printf '%s' "${v:-none}"
    ;;
  backup_exists_[1-5]) backup_entry_field "${KEY#backup_exists_}" exists ;;
  backup_id_[1-5])     backup_entry_field "${KEY#backup_id_}" id ;;
  backup_path_[1-5])   backup_entry_field "${KEY#backup_path_}" path ;;
  backup_label_[1-5])  backup_entry_field "${KEY#backup_label_}" label ;;
  backup_desc_[1-5])   backup_entry_field "${KEY#backup_desc_}" desc ;;
  list_all_backups)    list_valid_backups ;;
  *)
    exit 1
    ;;
esac
printf '\n'
