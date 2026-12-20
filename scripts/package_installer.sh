#!/usr/bin/env bash
# Package HyperKernel Rosemary GUI Installer ZIP (AROMA-Next V26.12-RC7 + AnyKernel3)
#
# Usage:
#   scripts/package_installer.sh [options]
#
# Options:
#   --image <path>          Path to Image.gz-dtb (optional; omit for --dry-run installer ZIP)
#   --dry-run               Allow building installer ZIP without Image.gz-dtb payload
#   --variant <name>        Edition label: KazeSU | Vanilla (default: KazeSU)
#   --title <str>           Kernel title (default from installer/meta/branding.env)
#   --version <str>         Kernel version/build string (default from branding.env)
#   --author <str>          Kernel author name (default from branding.env)
#   --output <path>         Output ZIP path (default: HyperKernel_Rosemary-<variant>.zip)
#   --ani-zip <path>        Local AROMA-Next-Installer.zip (offline / cached)
#   --ak3-dir <path>        Local AnyKernel3 checkout (offline / cached)
#   --manager-apk <path>    Optional APK to bundle inside extras/ (not installed automatically)
#   --config <path>         Kernel .config to derive meta/kernel_caps.env (auto-detected)
#   --cache-dir <path>      Download cache directory (default: .installer-cache)
#   --skip-verify           Skip SHA-256 verification of downloaded ANI ZIP (not recommended)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
INSTALLER_DIR="$REPO_ROOT/installer"
BRANDING_FILE="$INSTALLER_DIR/meta/branding.env"

# Pinned upstream versions & integrity hashes
ANI_TAG="V26.12-RC7"
ANI_ZIP_URL="https://github.com/Miustone/AROMA-Next-Installer/releases/download/${ANI_TAG}/AROMA-Next-Installer.zip"
ANI_ZIP_SHA256="dec8080ec738758422dd5e5f8af1f2d0581f247b57f00ef38f531c73f1fa399e"
AK3_REPO="https://github.com/osm0sis/AnyKernel3.git"
AK3_COMMIT="41f04bdb4ee30a44e429c2c1131d5e8bb32b15f1"

# Load defaults from branding.env
if [ -f "$BRANDING_FILE" ]; then
  # shellcheck disable=SC1090
  . "$BRANDING_FILE"
fi

IMAGE_PATH=""
DRY_RUN=0
VARIANT="${KERNEL_VARIANT:-KazeSU}"
TITLE="${KERNEL_TITLE:-HyperKernel Rosemary}"
VERSION="${KERNEL_VERSION:-4.19.325}"
AUTHOR="${KERNEL_AUTHOR:-FinalEditing}"
OUT_ZIP=""
ANI_ZIP=""
AK3_DIR=""
MANAGER_APK=""
KERNEL_CONFIG=""
CACHE_DIR="$REPO_ROOT/.installer-cache"
SKIP_VERIFY=0

while [ $# -gt 0 ]; do
  case "$1" in
    --image)       IMAGE_PATH="$2"; shift 2 ;;
    --dry-run)     DRY_RUN=1; shift ;;
    --variant)     VARIANT="$2"; shift 2 ;;
    --title)       TITLE="$2"; shift 2 ;;
    --version)     VERSION="$2"; shift 2 ;;
    --author)      AUTHOR="$2"; shift 2 ;;
    --output)      OUT_ZIP="$2"; shift 2 ;;
    --ani-zip)     ANI_ZIP="$2"; shift 2 ;;
    --ak3-dir)     AK3_DIR="$2"; shift 2 ;;
    --manager-apk) MANAGER_APK="$2"; shift 2 ;;
    --config)      KERNEL_CONFIG="$2"; shift 2 ;;
    --cache-dir)   CACHE_DIR="$2"; shift 2 ;;
    --skip-verify) SKIP_VERIFY=1; shift ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [ -z "$IMAGE_PATH" ] && [ "$DRY_RUN" != "1" ]; then
  echo "ERROR: Specify --image <Image.gz-dtb> or --dry-run." >&2
  exit 1
fi
if [ -n "$IMAGE_PATH" ] && [ ! -f "$IMAGE_PATH" ]; then
  echo "ERROR: Kernel image not found: $IMAGE_PATH" >&2
  exit 1
fi
if [ -n "$MANAGER_APK" ] && [ ! -f "$MANAGER_APK" ]; then
  echo "ERROR: Manager APK not found: $MANAGER_APK" >&2
  exit 1
fi
if [ -z "$OUT_ZIP" ]; then
  if [ "$DRY_RUN" = "1" ] && [ -z "$IMAGE_PATH" ]; then
    OUT_ZIP="$REPO_ROOT/HyperKernel_Rosemary-${VARIANT}-DRYRUN.zip"
  else
    OUT_ZIP="$REPO_ROOT/HyperKernel_Rosemary-${VARIANT}.zip"
  fi
fi

mkdir -p "$CACHE_DIR"

# 1. Resolve & verify AROMA-Next-Installer.zip
if [ -z "$ANI_ZIP" ]; then
  ANI_ZIP="$CACHE_DIR/${ANI_TAG}-AROMA-Next-Installer.zip"
  if [ ! -f "$ANI_ZIP" ]; then
    echo "-> Downloading AROMA-Next-Installer ${ANI_TAG}..."
    curl -fSL "$ANI_ZIP_URL" -o "$ANI_ZIP"
  fi
fi
[ -f "$ANI_ZIP" ] || { echo "ERROR: ANI ZIP missing: $ANI_ZIP" >&2; exit 1; }
if [ "$SKIP_VERIFY" != "1" ]; then
  GOT_ANI_HASH="$(sha256sum "$ANI_ZIP" | awk '{print $1}')"
  if [ "$GOT_ANI_HASH" != "$ANI_ZIP_SHA256" ]; then
    echo "ERROR: ANI ZIP SHA-256 mismatch!" >&2
    echo "  Expected: $ANI_ZIP_SHA256" >&2
    echo "  Got     : $GOT_ANI_HASH" >&2
    exit 1
  fi
  echo "-> Verified ANI ZIP SHA-256 OK."
fi

# 2. Resolve AnyKernel3 (pinned commit)
if [ -z "$AK3_DIR" ]; then
  AK3_DIR="$CACHE_DIR/AnyKernel3-${AK3_COMMIT:0:12}"
  if [ ! -d "$AK3_DIR" ]; then
    echo "-> Fetching AnyKernel3 (${AK3_COMMIT:0:12})..."
    git clone --no-checkout "$AK3_REPO" "$AK3_DIR"
    git -C "$AK3_DIR" fetch --depth=1 origin "$AK3_COMMIT"
    git -C "$AK3_DIR" checkout --detach "$AK3_COMMIT"
  fi
fi
[ -d "$AK3_DIR/tools" ] || { echo "ERROR: AnyKernel3 tools/ missing in $AK3_DIR" >&2; exit 1; }
[ -f "$AK3_DIR/META-INF/com/google/android/update-binary" ] || { echo "ERROR: AnyKernel3 update-binary missing in $AK3_DIR" >&2; exit 1; }

# 3. Stage combined ZIP tree
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# Base layer: AROMA-Next-Installer binaries & UI assets (exclude module demo files)
unzip -qo "$ANI_ZIP" -d "$STAGE"
rm -f "$STAGE/module.prop" "$STAGE/customize.sh" "$STAGE/META-INF/com/google/android/aroma-config"

# Middle layer: AnyKernel3 tools/ & runner script
cp -a "$AK3_DIR/tools" "$STAGE/tools"
cp -f "$AK3_DIR/META-INF/com/google/android/update-binary" "$STAGE/ak3-runner.sh"
[ -f "$AK3_DIR/LICENSE" ] && cp -f "$AK3_DIR/LICENSE" "$STAGE/LICENSE.AnyKernel3"

# Top layer: HyperKernel Rosemary installer overlay
cp -a "$INSTALLER_DIR/." "$STAGE/"
printf '%s\n' "$VARIANT" > "$STAGE/meta/variant.txt"

# Generate meta/kernel_caps.env directly from kernel .config and fs/erofs/erofs_fs.h
if [ -z "$KERNEL_CONFIG" ]; then
  if [ -n "$IMAGE_PATH" ]; then
    CAND_CFG="$(dirname "$IMAGE_PATH")/../../../.config"
    [ -f "$CAND_CFG" ] && KERNEL_CONFIG="$CAND_CFG"
  fi
  [ -z "$KERNEL_CONFIG" ] && [ -f "$REPO_ROOT/out/.config" ] && KERNEL_CONFIG="$REPO_ROOT/out/.config"
  [ -z "$KERNEL_CONFIG" ] && [ -f "$REPO_ROOT/arch/arm64/configs/rosemary_defconfig" ] && KERNEL_CONFIG="$REPO_ROOT/arch/arm64/configs/rosemary_defconfig"
fi
python3 - "$REPO_ROOT/fs/erofs/erofs_fs.h" "$KERNEL_CONFIG" "$STAGE/meta/kernel_caps.env" <<'EOF'
import re, sys
from pathlib import Path

erofs_h = Path(sys.argv[1])
cfg_path = Path(sys.argv[2]) if sys.argv[2] else None
out_path = Path(sys.argv[3])

erofs_incompat = 0
erofs_compr = 0x1  # LZ4 default when EROFS_FS_ZIP=y
if erofs_h.is_file():
    h = erofs_h.read_text(encoding="utf-8", errors="ignore")
    defs = {m.group(1): int(m.group(2), 0) for m in re.finditer(r'#define\s+(EROFS_FEATURE_INCOMPAT_\w+)\s+(0x[0-9a-fA-F]+|\d+)', h)}
    m = re.search(r'#define\s+EROFS_ALL_FEATURE_INCOMPAT\s+((?:[^\n\\]|\\\n)+)', h)
    if m:
        expr = m.group(1).replace("\\\n", " ")
        for tok in re.findall(r'EROFS_FEATURE_INCOMPAT_\w+', expr):
            erofs_incompat |= defs.get(tok, 0)
    if "Z_EROFS_COMPRESSION_LZMA" in h:
        erofs_compr |= 0x2
    if "Z_EROFS_COMPRESSION_DEFLATE" in h:
        erofs_compr |= 0x4
    if "Z_EROFS_COMPRESSION_ZSTD" in h:
        erofs_compr |= 0x8

cfg_text = cfg_path.read_text(encoding="utf-8", errors="ignore") if (cfg_path and cfg_path.is_file()) else ""
def has_y(sym: str) -> str:
    return "1" if re.search(rf'^{re.escape(sym)}=y$', cfg_text, re.M) else "0"

has_erofs_zip = has_y("CONFIG_EROFS_FS_ZIP")
if has_erofs_zip != "1":
    erofs_compr = 0

lines = [
    "# Auto-generated by scripts/package_installer.sh",
    f"SUPPORTED_EROFS_INCOMPAT=0x{erofs_incompat:x}",
    f"SUPPORTED_EROFS_COMPR_ALGS=0x{erofs_compr:x}",
    f"HAS_EROFS={has_y('CONFIG_EROFS_FS')}",
    f"HAS_EROFS_ZIP={has_erofs_zip}",
    f"HAS_EXT4={has_y('CONFIG_EXT4_FS')}",
    f"HAS_F2FS={has_y('CONFIG_F2FS_FS')}",
    f"HAS_F2FS_COMPRESSION={has_y('CONFIG_F2FS_FS_COMPRESSION')}",
    f"HAS_SQUASHFS={has_y('CONFIG_SQUASHFS')}",
    f"HAS_OVERLAY_FS={has_y('CONFIG_OVERLAY_FS')}",
    f"HAS_TMPFS_XATTR={has_y('CONFIG_TMPFS_XATTR')}",
    f"HAS_CRYPTO_LZ4HC={has_y('CONFIG_CRYPTO_LZ4HC')}",
    "KERNEL_MAJOR_MINOR=4.19",
    "ANDROID_MIN=12",
    "ANDROID_MAX=17",
]
out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("-> Generated meta/kernel_caps.env (" + ", ".join(lines[1:4]) + f", f2fs_comp={has_y('CONFIG_F2FS_FS_COMPRESSION')}, squashfs={has_y('CONFIG_SQUASHFS')})")
EOF

# Template branding into ani-wizard.json and anykernel.sh safely using Python
python3 - "$STAGE" "$TITLE" "$VERSION" "$AUTHOR" "$VARIANT" <<'EOF'
import re, sys
from pathlib import Path

stage = Path(sys.argv[1])
title, version, author, variant = sys.argv[2:6]

wiz_path = stage / "META-INF/com/google/android/ani-wizard.json"
txt = wiz_path.read_text(encoding="utf-8")
txt = re.sub(r'("title"\s*:\s*)"[^"]*"', lambda m: f'{m.group(1)}"{title}"', txt, count=1)
txt = re.sub(r'("version"\s*:\s*)"[^"]*"', lambda m: f'{m.group(1)}"{version}"', txt, count=1)
txt = re.sub(r'("author"\s*:\s*)"[^"]*"', lambda m: f'{m.group(1)}"{author}"', txt, count=1)
wiz_path.write_text(txt, encoding="utf-8")

ak_path = stage / "anykernel.sh"
ak = ak_path.read_text(encoding="utf-8")
ak = re.sub(r'^kernel\.string=.*$', f'kernel.string={title} {version} [{variant}] (Rosemary)', ak, flags=re.M)
ak_path.write_text(ak, encoding="utf-8")
EOF

# Optional kernel payload + integrity hash
if [ -n "$IMAGE_PATH" ]; then
  cp -f "$IMAGE_PATH" "$STAGE/Image.gz-dtb"
  (cd "$STAGE" && sha256sum Image.gz-dtb > Image.gz-dtb.sha256)
  echo "-> Bundled Image.gz-dtb ($(wc -c < "$STAGE/Image.gz-dtb") bytes) + Image.gz-dtb.sha256"
else
  echo "-> Dry-run build: no Image.gz-dtb bundled."
fi

# Optional Manager APK (stored in extras/, not auto-installed from recovery)
if [ -n "$MANAGER_APK" ]; then
  mkdir -p "$STAGE/extras"
  cp -f "$MANAGER_APK" "$STAGE/extras/$(basename "$MANAGER_APK")"
  echo "-> Bundled optional Manager APK into extras/"
fi

# Normalize LF line endings and permissions via Python zipfile (deterministic & clean Unix modes)
mkdir -p "$(dirname "$OUT_ZIP")"
python3 - "$STAGE" "$OUT_ZIP" <<'EOF'
import os, stat, zipfile, sys
from pathlib import Path

stage = Path(sys.argv[1]).resolve()
out_zip = Path(sys.argv[2]).resolve()

LF_EXT = {".sh", ".json", ".prop", ".txt", ".env", ".lang", ".rc"}
LF_NAMES = {"updater-script", "update-binary", "update-binary-installer", "anykernel.sh", "ak3-runner.sh"}
EXEC_NAMES = {
    "update-binary", "update-binary-installer", "ak3-runner.sh", "anykernel.sh",
    "busybox", "busybox-arm64", "busybox-arm32",
    "aroma_installer-arm64", "aroma_installer-arm32",
    "magiskboot", "magiskpolicy", "fec",
    "httools_static", "lptools_static", "snapshotupdater_static",
}

if out_zip.exists():
    out_zip.unlink()

with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for root, dirs, files in os.walk(stage):
        dirs.sort()
        files.sort()
        for fname in files:
            fpath = Path(root) / fname
            rel = fpath.relative_to(stage).as_posix()
            data = fpath.read_bytes()
            if fpath.name in LF_NAMES or fpath.suffix in LF_EXT:
                data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            zi = zipfile.ZipInfo(rel, date_time=(2026, 12, 18, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3  # Unix
            is_exec = (fpath.name in EXEC_NAMES) or (fpath.suffix == ".sh")
            mode = 0o100755 if is_exec else 0o100644
            zi.external_attr = mode << 16
            zf.writestr(zi, data)
EOF

echo "-> Created: $OUT_ZIP ($(du -h "$OUT_ZIP" | awk '{print $1}'))"
unzip -tq "$OUT_ZIP"
echo "-> ZIP integrity test PASSED."
