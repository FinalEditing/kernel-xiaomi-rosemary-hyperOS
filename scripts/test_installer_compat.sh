#!/usr/bin/env bash
# Automated compatibility probe & installer validation suite for HyperKernel Rosemary.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
PROBE="$REPO_ROOT/installer/scripts/probe_env.sh"
HOOK="$REPO_ROOT/installer/scripts/apply_profile_hook.sh"
WIZ="$REPO_ROOT/installer/META-INF/com/google/android/ani-wizard.json"
BACKEND="$REPO_ROOT/installer/META-INF/com/google/android/update-binary-installer"
PKG="$REPO_ROOT/scripts/package_installer.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. Syntax checks
sh -n "$PROBE"
sh -n "$HOOK"
sh -n "$BACKEND"
bash -n "$PKG"
echo "[PASS] shell syntax checks"

# 2. ani-wizard.json valid JSON after stripping // comments
python3 - "$WIZ" <<'EOF'
import json, re, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text(encoding="utf-8")
clean = re.sub(r'^\s*//.*$', '', raw, flags=re.M)
data = json.loads(clean)
probe_keys = {p["key"] for p in data["probes"]}
for req in ["rom_type", "rom_label", "android_sdk", "fs_summary", "erofs_incompat_hex", "erofs_compat_ok", "compat_status"]:
    assert req in probe_keys, f"missing probe {req}"
page_ids = {p["id"] for p in data["pages"]}
for pid in ["rom_target_pick", "compat_block_banner", "compat_warn_banner", "rom_mismatch_hyperos", "rom_mismatch_aosp"]:
    assert pid in page_ids, f"missing page {pid}"
print("[PASS] ani-wizard.json schema & probes")
EOF

# Create synthetic kernel_caps.env matching current 4.19.325 kernel
META="$TMP/meta"
mkdir -p "$META"
cat > "$META/kernel_caps.env" <<'EOF'
SUPPORTED_EROFS_INCOMPAT=0x3
SUPPORTED_EROFS_COMPR_ALGS=0x1
HAS_EROFS=1
HAS_EXT4=1
HAS_F2FS=1
HAS_F2FS_COMPRESSION=1
HAS_SQUASHFS=0
HAS_OVERLAY_FS=1
HAS_TMPFS_XATTR=1
KERNEL_MAJOR_MINOR=4.19
ANDROID_MIN=12
ANDROID_MAX=17
EOF

make_erofs_sb() {
  local path="$1" incompat="$2" algs="$3"
  python3 - "$path" "$incompat" "$algs" <<'EOF'
import struct, sys
p, inc, alg = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
buf = bytearray(2048)
struct.pack_into("<I", buf, 1024, 0xE0F5E1E2)
struct.pack_into("<I", buf, 1104, inc)
struct.pack_into("<H", buf, 1108, alg)
open(p, "wb").write(buf)
EOF
}

make_squashfs() {
  python3 -c 'import sys; b=bytearray(2048); b[0:4]=b"hsqs"; open(sys.argv[1],"wb").write(b)' "$1"
}

assert_eq() {
  local label="$1" got="$2" exp="$3"
  if [ "$got" != "$exp" ]; then
    echo "[FAIL] $label: got='$got' expected='$exp'" >&2
    exit 1
  fi
  echo "[PASS] $label = $got"
}

# 3. HyperOS 4 (API 37) + EROFS (0x3 / LZ4 0x1) => COMPATIBLE
make_erofs_sb "$TMP/sb_ok.img" 0x3 0x1
PROP_HYPER="$TMP/hyper.prop"
printf 'ro.mi.os.version.name=OS4.0.8.0\nro.build.version.release=17\nro.build.version.sdk=37\n' > "$PROP_HYPER"
ENV_H=(env ANI_META_DIR="$META" MOCK_DEVICE=secret MOCK_SLOT=_a MOCK_KERNEL_REL=4.19.325 MOCK_BUILD_PROPS="$PROP_HYPER" MOCK_DISABLE_LIVE_MOUNTS=1 MOCK_EROFS_SB_SYSTEM="$TMP/sb_ok.img" MOCK_EROFS_SB_VENDOR="$TMP/sb_ok.img")
assert_eq "hyperos rom_type" "$("${ENV_H[@]}" sh "$PROBE" rom_type)" "hyperos"
assert_eq "hyperos erofs_compat_ok" "$("${ENV_H[@]}" sh "$PROBE" erofs_compat_ok auto)" "1"
assert_eq "hyperos compat_status" "$("${ENV_H[@]}" sh "$PROBE" compat_status auto)" "COMPATIBLE"
assert_eq "hyperos effective_target" "$("${ENV_H[@]}" sh "$PROBE" effective_rom_target auto)" "hyperos"
assert_eq "hyperos mismatch if user picks aosp" "$("${ENV_H[@]}" sh "$PROBE" rom_mismatch aosp)" "1"
assert_eq "hyperos status if user picks aosp" "$("${ENV_H[@]}" sh "$PROBE" compat_status aosp)" "WARN"

# 4. AOSP / LineageOS 23 (API 36) + EROFS (0x3 / LZ4 0x1) => COMPATIBLE
PROP_AOSP="$TMP/aosp.prop"
printf 'ro.lineage.version=23.0-20261220\nro.build.version.release=16\nro.build.version.sdk=36\n' > "$PROP_AOSP"
ENV_A=(env ANI_META_DIR="$META" MOCK_DEVICE=rosemary MOCK_SLOT=_b MOCK_KERNEL_REL=4.19.325 MOCK_BUILD_PROPS="$PROP_AOSP" MOCK_DISABLE_LIVE_MOUNTS=1 MOCK_EROFS_SB_SYSTEM="$TMP/sb_ok.img")
assert_eq "aosp rom_type" "$("${ENV_A[@]}" sh "$PROBE" rom_type)" "aosp"
assert_eq "aosp compat_status" "$("${ENV_A[@]}" sh "$PROBE" compat_status auto)" "COMPATIBLE"
assert_eq "aosp effective_target" "$("${ENV_A[@]}" sh "$PROBE" effective_rom_target auto)" "aosp"
assert_eq "aosp mismatch if user picks hyperos" "$("${ENV_A[@]}" sh "$PROBE" rom_mismatch hyperos)" "1"

# 5. AOSP + EXT4 + F2FS => COMPATIBLE
ENV_E=(env ANI_META_DIR="$META" MOCK_DEVICE=rosemary MOCK_SLOT=_a MOCK_KERNEL_REL=4.19.325 MOCK_BUILD_PROPS="$PROP_AOSP" MOCK_FS_LIST="system=ext4,vendor=ext4,data=f2fs")
assert_eq "ext4+f2fs compat_status" "$("${ENV_E[@]}" sh "$PROBE" compat_status auto)" "COMPATIBLE"

# 6. Unsupported EROFS feature_incompat (0x7 => ztailpacking bit 0x4) => INCOMPATIBLE
make_erofs_sb "$TMP/sb_ztail.img" 0x7 0x1
ENV_BAD=(env ANI_META_DIR="$META" MOCK_DEVICE=rosemary MOCK_SLOT=_a MOCK_KERNEL_REL=4.19.325 MOCK_BUILD_PROPS="$PROP_AOSP" MOCK_DISABLE_LIVE_MOUNTS=1 MOCK_EROFS_SB_SYSTEM="$TMP/sb_ztail.img")
assert_eq "erofs ztailpacking ok" "$("${ENV_BAD[@]}" sh "$PROBE" erofs_compat_ok auto)" "0"
assert_eq "erofs ztailpacking unsupported" "$("${ENV_BAD[@]}" sh "$PROBE" erofs_unsupported_hex auto)" "0x4"
assert_eq "erofs ztailpacking status" "$("${ENV_BAD[@]}" sh "$PROBE" compat_status auto)" "INCOMPATIBLE"

# 7. Unsupported EROFS compression alg (0x2 => LZMA) => INCOMPATIBLE
make_erofs_sb "$TMP/sb_lzma.img" 0x3 0x2
ENV_LZMA=(env ANI_META_DIR="$META" MOCK_DEVICE=rosemary MOCK_SLOT=_a MOCK_KERNEL_REL=4.19.325 MOCK_BUILD_PROPS="$PROP_AOSP" MOCK_DISABLE_LIVE_MOUNTS=1 MOCK_EROFS_SB_SYSTEM="$TMP/sb_lzma.img")
assert_eq "erofs lzma ok" "$("${ENV_LZMA[@]}" sh "$PROBE" erofs_compat_ok auto)" "0"
assert_eq "erofs lzma unsupported alg" "$("${ENV_LZMA[@]}" sh "$PROBE" erofs_unsupported_algs_hex auto)" "0x2"
assert_eq "erofs lzma status" "$("${ENV_LZMA[@]}" sh "$PROBE" compat_status auto)" "INCOMPATIBLE"

# 8. SquashFS system partition => INCOMPATIBLE (CONFIG_SQUASHFS=0)
make_squashfs "$TMP/sb_sq.img"
ENV_SQ=(env ANI_META_DIR="$META" MOCK_DEVICE=rosemary MOCK_SLOT=_a MOCK_KERNEL_REL=4.19.325 MOCK_BUILD_PROPS="$PROP_AOSP" MOCK_DISABLE_LIVE_MOUNTS=1 MOCK_EROFS_SB_SYSTEM="$TMP/sb_sq.img")
assert_eq "squashfs_detected" "$("${ENV_SQ[@]}" sh "$PROBE" squashfs_detected auto)" "1"
assert_eq "squashfs status" "$("${ENV_SQ[@]}" sh "$PROBE" compat_status auto)" "INCOMPATIBLE"

# 9. Unknown ROM / unmounted FS in Recovery => WARN (not hard-blocked)
ENV_U=(env ANI_META_DIR="$META" MOCK_DEVICE=rosemary MOCK_SLOT=_a MOCK_KERNEL_REL=4.19.325 MOCK_BUILD_PROPS="/nonexistent" MOCK_DISABLE_LIVE_MOUNTS=1)
assert_eq "unknown rom status" "$("${ENV_U[@]}" sh "$PROBE" compat_status auto)" "WARN"
assert_eq "unknown rom erofs ok" "$("${ENV_U[@]}" sh "$PROBE" erofs_compat_ok auto)" "1"

# 10. apply_profile_hook.sh records ROM_TARGET cleanly
mkdir -p "$TMP/adb"
DATA_ADB_DIR="$TMP/adb" sh "$HOOK" balanced 1 1 auto aosp >/dev/null
grep -q 'ROM_TARGET="aosp"' "$TMP/adb/service.d/99_hyper_profiles.sh"
sh -n "$TMP/adb/service.d/99_hyper_profiles.sh"
echo "[PASS] apply_profile_hook.sh (aosp)"

echo "ALL COMPATIBILITY TESTS PASSED!"
