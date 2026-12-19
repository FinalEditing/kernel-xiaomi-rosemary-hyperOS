#!/sbin/sh
# Pre-Flash Old Kernel Backup Script — HyperKernel Rosemary Installer.
# Backs up boot (+ dtbo, vbmeta, optional vbmeta_system/vbmeta_vendor) for the
# active A/B slot into persistent storage with metadata.env & SHA-256 manifest.
#
# Never silently falls back to /tmp RAM storage!

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
DEST_OVERRIDE="${1:-}"
MARGIN_PCT="${BACKUP_MIN_FREE_MARGIN_PCT:-25}"

log_msg() {
  printf '%s\n' "$1"
  if [ -n "${OUTFD:-}" ] && [ -e "/proc/self/fd/${OUTFD}" ]; then
    printf 'ui_print %s\nui_print\n' "$1" > "/proc/self/fd/${OUTFD}" 2>/dev/null || true
  fi
}

die() {
  log_msg "! BACKUP ERROR: $1"
  if [ -n "${TMP_BACKUP_DIR:-}" ] && [ -d "${TMP_BACKUP_DIR:-}" ]; then
    rm -rf "$TMP_BACKUP_DIR" 2>/dev/null || true
  fi
  exit 1
}

find_by_name_dir() {
  if [ -n "${BACKUP_BLOCK_DIR:-}" ]; then
    [ -d "$BACKUP_BLOCK_DIR" ] && printf '%s' "$BACKUP_BLOCK_DIR" && return 0
    return 1
  fi
  local d
  for d in /dev/block/by-name /dev/block/bootdevice/by-name; do
    if [ -d "$d" ]; then
      printf '%s' "$d"
      return 0
    fi
  done
  d="$(find /dev/block/platform -type d -name by-name 2>/dev/null | head -n1)"
  [ -n "$d" ] && [ -d "$d" ] && printf '%s' "$d" && return 0
  return 1
}

get_node_size_bytes() {
  local node="$1" sz=""
  if [ -b "$node" ] && command -v blockdev >/dev/null 2>&1; then
    sz="$(blockdev --getsize64 "$node" 2>/dev/null)"
  fi
  if [ -z "$sz" ] || [ "$sz" = "0" ]; then
    sz="$(wc -c < "$node" 2>/dev/null | tr -d ' \t\r\n')"
  fi
  case "$sz" in
    ''|*[!0-9]*) printf '0' ;;
    *) printf '%s' "$sz" ;;
  esac
}

get_free_kb() {
  local d="$1" kb=""
  kb="$(df -Pk "$d" 2>/dev/null | awk 'NR==2 {print $4}')"
  case "$kb" in
    ''|*[!0-9]*) printf '0' ;;
    *) printf '%s' "$kb" ;;
  esac
}

dump_partition() {
  local src="$1" dst="$2"
  if dd if="$src" of="$dst" bs=4194304 2>/dev/null; then
    return 0
  fi
  if dd if="$src" of="$dst" bs=1048576 2>/dev/null; then
    return 0
  fi
  dd if="$src" of="$dst" bs=65536
}

# 1. Resolve destination (refuse /tmp unless ALLOW_TEST_TMP=1)
DEST_DIR="$DEST_OVERRIDE"
if [ -z "$DEST_DIR" ]; then
  DEST_DIR="$(sh "$SCRIPT_DIR/probe_env.sh" backup_target_dir | tr -d '\r\n')"
fi
[ -n "$DEST_DIR" ] && [ "$DEST_DIR" != "NONE" ] || die "No writable persistent backup directory found (decrypt /data or insert MicroSD/USB OTG)."

if [ "${ALLOW_TEST_TMP:-0}" != "1" ]; then
  case "$DEST_DIR" in
    /tmp|/tmp/*|/dev/tmp|/dev/tmp/*)
      die "Refusing to store backup in non-persistent RAM path: $DEST_DIR"
      ;;
  esac
fi

mkdir -p "$DEST_DIR" 2>/dev/null || die "Cannot create backup directory: $DEST_DIR"
PROBE="$DEST_DIR/.hk_bk_probe_$$"
( : > "$PROBE" ) 2>/dev/null || die "Backup directory is not writable: $DEST_DIR"
rm -f "$PROBE" 2>/dev/null || true

# 2. Resolve block directory, device & active slot
BYNAME="$(find_by_name_dir)" || die "Cannot locate partition by-name directory."
DEVICE="$(sh "$SCRIPT_DIR/probe_env.sh" device_codename | tr -d '\r\n')"
if [ -n "${BACKUP_OVERRIDE_SLOT:-}" ]; then
  SLOT="$BACKUP_OVERRIDE_SLOT"
else
  SLOT="$(sh "$SCRIPT_DIR/probe_env.sh" slot | tr -d '\r\n')"
fi
[ "$SLOT" = "none" ] && SLOT=""

KERNEL_REL="$(sh "$SCRIPT_DIR/probe_env.sh" kernel_release | tr -d '\r\n')"
ANDROID_VER="$(sh "$SCRIPT_DIR/probe_env.sh" android_ver | tr -d '\r\n')"
ROM_PROP="$(sh "$SCRIPT_DIR/probe_env.sh" rom_info | tr -d '\r\n')"
INSTALLER_VER="${INSTALLER_VERSION:-1.0.0}"

# 3. Discover partitions (boot is mandatory; dtbo/vbmeta* are backed up when present)
PARTS=""
TOTAL_BYTES=0
BOOT_CAND=""
if [ -n "$SLOT" ] && [ -e "$BYNAME/boot${SLOT}" ]; then
  BOOT_CAND="boot${SLOT}"
elif [ -e "$BYNAME/boot" ]; then
  BOOT_CAND="boot"
fi
[ -n "$BOOT_CAND" ] || die "Active boot partition not found in $BYNAME (slot='${SLOT:-none}')."

for base in boot dtbo vbmeta vbmeta_system vbmeta_vendor; do
  pname=""
  if [ -n "$SLOT" ] && [ -e "$BYNAME/${base}${SLOT}" ]; then
    pname="${base}${SLOT}"
  elif [ -z "$SLOT" ] && [ -e "$BYNAME/${base}" ]; then
    pname="${base}"
  fi
  [ -n "$pname" ] || continue
  sz="$(get_node_size_bytes "$BYNAME/$pname")"
  [ "$sz" -gt 0 ] || die "Partition $pname reported size 0 bytes."
  PARTS="${PARTS}${PARTS:+ }${pname}"
  TOTAL_BYTES=$((TOTAL_BYTES + sz))
done

# 4. Enforce free-space check in KB with safety margin (avoids 32-bit overflow in mksh)
TOTAL_KB=$(((TOTAL_BYTES + 1023) / 1024))
REQ_KB=$((TOTAL_KB + (TOTAL_KB * MARGIN_PCT / 100) + 1024))
FREE_KB="$(get_free_kb "$DEST_DIR")"
if [ "$FREE_KB" -lt "$REQ_KB" ]; then
  die "Insufficient free space in $DEST_DIR (need ~$((REQ_KB / 1024)) MB, have $((FREE_KB / 1024)) MB)."
fi

# 5. Stage atomically into .tmp_<BACKUP_ID>
TS="$(date '+%Y%m%d-%H%M%S' 2>/dev/null || printf '00000000-000000')"
SLOT_TAG="${SLOT:-noslot}"
BACKUP_ID="HyperKernel_Backup_${TS}_slot${SLOT_TAG#_}"
# Avoid collision if run twice in the same second
if [ -e "$DEST_DIR/$BACKUP_ID" ]; then
  BACKUP_ID="${BACKUP_ID}_$$"
fi
TMP_BACKUP_DIR="$DEST_DIR/.tmp_${BACKUP_ID}"
FINAL_DIR="$DEST_DIR/$BACKUP_ID"
mkdir -p "$TMP_BACKUP_DIR" || die "Failed to create staging directory $TMP_BACKUP_DIR"

log_msg "- Creating verified backup: $BACKUP_ID"
log_msg "  Destination: $DEST_DIR"
log_msg "  Partitions : $PARTS"

META_FILE="$TMP_BACKUP_DIR/metadata.env"
{
  printf 'BACKUP_ID=%s\n' "$BACKUP_ID"
  printf 'TIMESTAMP=%s\n' "$TS"
  printf 'DEVICE=%s\n' "$DEVICE"
  printf 'SLOT=%s\n' "${SLOT:-none}"
  printf 'KERNEL_RELEASE=%s\n' "$KERNEL_REL"
  printf 'ANDROID_VER=%s\n' "$ANDROID_VER"
  printf 'ROM_PROP=%s\n' "$ROM_PROP"
  printf 'INSTALLER_VER=%s\n' "$INSTALLER_VER"
  printf 'BACKUP_PARTITIONS=%s\n' "$PARTS"
} > "$META_FILE" || die "Failed to write metadata.env"

for pname in $PARTS; do
  img="$TMP_BACKUP_DIR/${pname}.img"
  log_msg "  -> Dumping $pname..."
  dump_partition "$BYNAME/$pname" "$img" || die "dd failed while dumping $BYNAME/$pname"
  img_sz="$(wc -c < "$img" | tr -d ' \t\r\n')"
  [ "${img_sz:-0}" -gt 0 ] || die "Dumped image is empty: ${pname}.img"
  printf 'SIZE_%s=%s\n' "$pname" "$img_sz" >> "$META_FILE"
done

sync 2>/dev/null || true

# 6. Build and verify SHA-256 manifest before committing
log_msg "  -> Generating & verifying SHA-256 manifest..."
(
  cd "$TMP_BACKUP_DIR" || exit 1
  for pname in $PARTS; do
    sha256sum "${pname}.img" || exit 1
  done
  sha256sum metadata.env || exit 1
) > "$TMP_BACKUP_DIR/manifest.sha256" || die "Failed to generate manifest.sha256"

(
  cd "$TMP_BACKUP_DIR" || exit 1
  sha256sum -c manifest.sha256 >/dev/null 2>&1
) || die "Backup SHA-256 verification failed!"

# 7. Commit atomically & update convenience pointer
mv "$TMP_BACKUP_DIR" "$FINAL_DIR" || die "Failed to finalize backup directory $FINAL_DIR"
TMP_BACKUP_DIR=""
{
  printf 'LATEST_BACKUP_ID=%s\n' "$BACKUP_ID"
  printf 'LATEST_BACKUP_PATH=%s\n' "$FINAL_DIR"
  printf 'LATEST_BACKUP_SLOT=%s\n' "${SLOT:-none}"
} > "$DEST_DIR/latest.env" 2>/dev/null || true

sync 2>/dev/null || true
log_msg "+ Backup complete & verified: $FINAL_DIR"
printf 'BACKUP_RESULT_DIR=%s\n' "$FINAL_DIR"
exit 0
