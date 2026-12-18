#!/sbin/sh
# Verified Old Kernel Restore Script — HyperKernel Rosemary Installer.
# Verifies manifest.sha256 BEFORE writing a single byte, checks device & slot
# safety guards, writes partitions back, and verifies read-back SHA-256.

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
BACKUP_ARG="${1:-latest}"
ALLOW_SLOT_MISMATCH="${RESTORE_ALLOW_SLOT_MISMATCH:-0}"
shift 1 2>/dev/null || true
for opt in "$@"; do
  case "$opt" in
    --allow-slot-mismatch) ALLOW_SLOT_MISMATCH=1 ;;
  esac
done

log_msg() {
  printf '%s\n' "$1"
  if [ -n "${OUTFD:-}" ] && [ -e "/proc/self/fd/${OUTFD}" ]; then
    printf 'ui_print %s\nui_print\n' "$1" > "/proc/self/fd/${OUTFD}" 2>/dev/null || true
  fi
}

die() {
  log_msg "! RESTORE ERROR: $1"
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

meta_get() {
  local f="$1" k="$2"
  sed -n "s/^${k}=//p" "$f" | head -n1 | tr -d "\r\"'"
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

# 1. Resolve backup folder
if [ "$BACKUP_ARG" = "latest" ]; then
  BACKUP_DIR="$(sh "$SCRIPT_DIR/probe_env.sh" latest_backup_path | tr -d '\r\n')"
else
  BACKUP_DIR="$BACKUP_ARG"
fi

[ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ] || die "Backup directory not found: ${BACKUP_ARG:-empty}"
case "$BACKUP_DIR" in
  *..*) die "Refusing path containing '..': $BACKUP_DIR" ;;
esac
META_FILE="$BACKUP_DIR/metadata.env"
MANIFEST="$BACKUP_DIR/manifest.sha256"
[ -r "$META_FILE" ] || die "Missing metadata.env in $BACKUP_DIR"
[ -r "$MANIFEST" ] || die "Missing manifest.sha256 in $BACKUP_DIR"

# 2. Verify SHA-256 manifest BEFORE touching any block device
log_msg "- Verifying backup manifest.sha256..."
if grep -qE '(^|/)\.\.(/|$)' "$MANIFEST"; then
  die "Unsafe relative path found in manifest.sha256"
fi
(
  cd "$BACKUP_DIR" || exit 1
  sha256sum -c manifest.sha256 >/dev/null 2>&1
) || die "SHA-256 integrity check FAILED! Backup is corrupted — refusing to flash."
log_msg "  + All backup files passed SHA-256 check."

# 3. Validate device & slot guards
CUR_DEVICE="$(sh "$SCRIPT_DIR/probe_env.sh" device_codename | tr -d '\r\n')"
BK_DEVICE="$(meta_get "$META_FILE" DEVICE)"
if [ -n "$BK_DEVICE" ] && [ "$BK_DEVICE" != "unknown" ] && [ "$CUR_DEVICE" != "unknown" ] && [ "$BK_DEVICE" != "$CUR_DEVICE" ]; then
  die "Device mismatch! Backup is for '$BK_DEVICE', current device is '$CUR_DEVICE'."
fi

if [ -n "${BACKUP_OVERRIDE_SLOT:-}" ]; then
  CUR_SLOT="$BACKUP_OVERRIDE_SLOT"
else
  CUR_SLOT="$(sh "$SCRIPT_DIR/probe_env.sh" slot | tr -d '\r\n')"
fi
BK_SLOT="$(meta_get "$META_FILE" SLOT)"
[ "$CUR_SLOT" = "none" ] && CUR_SLOT=""
[ "$BK_SLOT" = "none" ] && BK_SLOT=""

if [ -n "$BK_SLOT" ] && [ -n "$CUR_SLOT" ] && [ "$BK_SLOT" != "$CUR_SLOT" ]; then
  if [ "$ALLOW_SLOT_MISMATCH" != "1" ]; then
    die "Slot mismatch! Backup is from slot '$BK_SLOT', active slot is '$CUR_SLOT'. Enable cross-slot override to force."
  fi
  log_msg "  ! WARNING: Cross-slot restore explicitly allowed ($BK_SLOT -> $CUR_SLOT)."
fi

# 4. Resolve block directory and partition list
BYNAME="$(find_by_name_dir)" || die "Cannot locate partition by-name directory."
PARTS="$(meta_get "$META_FILE" BACKUP_PARTITIONS)"
[ -n "$PARTS" ] || die "BACKUP_PARTITIONS missing in metadata.env"

# Pre-flight verify all target partitions exist and are large enough before writing anything
for pname in $PARTS; do
  img="$BACKUP_DIR/${pname}.img"
  [ -r "$img" ] || die "Missing image file: $img"
  target_name="$pname"
  if [ "$ALLOW_SLOT_MISMATCH" = "1" ] && [ -n "$BK_SLOT" ] && [ -n "$CUR_SLOT" ] && [ "$BK_SLOT" != "$CUR_SLOT" ]; then
    case "$pname" in
      *"$BK_SLOT") target_name="${pname%"$BK_SLOT"}${CUR_SLOT}" ;;
    esac
  fi
  target_dev="$BYNAME/$target_name"
  [ -e "$target_dev" ] || die "Target partition does not exist: $target_dev"
  img_sz="$(wc -c < "$img" | tr -d ' \t\r\n')"
  dev_sz="$(get_node_size_bytes "$target_dev")"
  if [ "$dev_sz" -gt 0 ] && [ "$dev_sz" -lt "$img_sz" ]; then
    die "Target partition $target_name ($dev_sz bytes) is smaller than backup image ($img_sz bytes)."
  fi
done

# 5. Write back partitions & perform read-back SHA-256 verification
log_msg "- Restoring backup: $(meta_get "$META_FILE" BACKUP_ID)"
for pname in $PARTS; do
  img="$BACKUP_DIR/${pname}.img"
  target_name="$pname"
  if [ "$ALLOW_SLOT_MISMATCH" = "1" ] && [ -n "$BK_SLOT" ] && [ -n "$CUR_SLOT" ] && [ "$BK_SLOT" != "$CUR_SLOT" ]; then
    case "$pname" in
      *"$BK_SLOT") target_name="${pname%"$BK_SLOT"}${CUR_SLOT}" ;;
    esac
  fi
  target_dev="$BYNAME/$target_name"
  img_sz="$(wc -c < "$img" | tr -d ' \t\r\n')"
  expected_hash="$(awk -v f="${pname}.img" '$2 == f || $2 == "*"f {print $1; exit}' "$MANIFEST")"
  [ -n "$expected_hash" ] || die "Hash missing in manifest for ${pname}.img"

  log_msg "  -> Restoring ${pname}.img -> $target_name..."
  if ! dd if="$img" of="$target_dev" bs=4194304 conv=fsync 2>/dev/null; then
    if ! dd if="$img" of="$target_dev" bs=1048576 2>/dev/null; then
      dd if="$img" of="$target_dev" bs=65536 || die "dd failed writing $target_dev"
    fi
  fi
  sync 2>/dev/null || true

  # Verify read-back SHA-256 over exact image length
  got_hash="$(head -c "$img_sz" "$target_dev" 2>/dev/null | sha256sum | awk '{print $1}')"
  if [ "$got_hash" != "$expected_hash" ]; then
    die "Read-back SHA-256 mismatch on $target_name! (expected $expected_hash, got $got_hash)"
  fi
  log_msg "  + Verified $target_name (SHA-256 OK)"
done

sync 2>/dev/null || true
log_msg "+ Old kernel restored and verified cleanly!"
exit 0
