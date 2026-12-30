#!/usr/bin/env bash
# BootTrust Toolkit — deploy_uefi_apps.sh
# Stages the two UEFI applications into an existing EDK2 tree, registers them
# under an explicit [Components] section in MdeModulePkg.dsc, builds them, and
# copies the .efi outputs into uefi/build/ and $BTT_WORKSPACE/esp/.
# Does NOT generate or touch PKI keys (run ./setup_certs.sh separately).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
cd "$ROOT"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
EDK2_ROOT="${EDK2_ROOT:-${HOME}/src/edk2}"
TARGET_ARCH="${TARGET_ARCH:-X64}"
TARGET_TOOLCHAIN="${TARGET_TOOLCHAIN:-GCC5}"
BUILD_TARGET="${BUILD_TARGET:-DEBUG}"

PrintHelp() {
    cat <<EOF
Usage: EDK2_ROOT=/path/to/edk2 $0 [-h|--help]

Copies SecureManagerApp, SignatureParserApp, and LabShimApp into an existing
EDK2 checkout, registers them under a [Components] section of MdeModulePkg.dsc,
builds all three EFI applications, and copies them to uefi/build/ and
\$BTT_WORKSPACE/esp/.

Note: This script never generates or overwrites PKI keys. Run ./setup_certs.sh
      explicitly to initialize laboratory keys.

Environment:
  EDK2_ROOT         Path to existing EDK2 checkout (default: \$HOME/src/edk2)
  BTT_WORKSPACE     Workspace root (default: ./workspace)
  TARGET_ARCH       EDK2 target arch (default: X64)
  TARGET_TOOLCHAIN  EDK2 toolchain tag (default: GCC5)
  BUILD_TARGET      DEBUG or RELEASE (default: DEBUG)

Reads:
  uefi/SecureManagerApp/*
  uefi/SignatureParserApp/*
  uefi/LabShimApp/*

Writes:
  uefi/build/{SecureManagerApp.efi,SignatureParserApp.efi,LabShimApp.efi}
  \$BTT_WORKSPACE/esp/{SecureManagerApp.efi,SignatureParserApp.efi,LabShimApp.efi}

Exit codes:
  0  Build and staging succeeded (or --help)
  1  Usage error, missing EDK2 checkout, or build failure
  2  Required host dependencies missing
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            PrintHelp
            exit 0
            ;;
        *)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
    esac
done

btt_require_cmds gcc g++ make python3 nasm iasl

NASM_VER="$(nasm -v 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -n 1 || true)"
if [ -n "$NASM_VER" ] && [ "$(printf '%s\n2.15\n' "$NASM_VER" | sort -V | head -n 1)" != "2.15" ]; then
    echo "[!] Warning: nasm ${NASM_VER} is older than 2.15; edk2-stable202508 requires nasm >= 2.15." >&2
fi

btt_print_banner 32 "EDK2 UEFI Application Builder"
echo "========================================================================="
echo "[+] BootTrust Toolkit: UEFI Application Build & Staging"
echo "========================================================================="

if [ ! -f "$EDK2_ROOT/edksetup.sh" ]; then
    echo "[-] Error: valid EDK2 checkout not found at $EDK2_ROOT (edksetup.sh missing)." >&2
    echo "    Export EDK2_ROOT to your edk2 checkout, or run ./build_uefi.sh to clone it." >&2
    exit 1
fi

APPS_SRC_DIR="${EDK2_ROOT}/MdeModulePkg/Application"
mkdir -p "${APPS_SRC_DIR}/SecureManagerApp" "${APPS_SRC_DIR}/SignatureParserApp" "${APPS_SRC_DIR}/LabShimApp"
cp "$ROOT/uefi/SecureManagerApp/SecureManagerApp.c" \
   "$ROOT/uefi/SecureManagerApp/SecureManagerApp.inf" \
   "${APPS_SRC_DIR}/SecureManagerApp/"
cp "$ROOT/uefi/SignatureParserApp/SignatureParserApp.c" \
   "$ROOT/uefi/SignatureParserApp/SignatureParserApp.inf" \
   "${APPS_SRC_DIR}/SignatureParserApp/"
cp "$ROOT/uefi/LabShimApp/LabShimApp.c" \
   "$ROOT/uefi/LabShimApp/LabShimApp.inf" \
   "${APPS_SRC_DIR}/LabShimApp/"

# Append inside an explicit [Components] block so entries never land in [BuildOptions].
DSC="${EDK2_ROOT}/MdeModulePkg/MdeModulePkg.dsc"
for comp in \
    "MdeModulePkg/Application/SecureManagerApp/SecureManagerApp.inf" \
    "MdeModulePkg/Application/SignatureParserApp/SignatureParserApp.inf" \
    "MdeModulePkg/Application/LabShimApp/LabShimApp.inf"
do
    if ! grep -qF "$comp" "$DSC"; then
        printf '\n[Components]\n  %s\n' "$comp" >> "$DSC"
        echo "[*] Registered $comp under [Components] in MdeModulePkg.dsc"
    fi
done

echo "[*] Building UEFI applications with EDK2 (${TARGET_ARCH} / ${TARGET_TOOLCHAIN} / ${BUILD_TARGET})..."
(
    cd "$EDK2_ROOT"
    export EDK_TOOLS_PATH="${EDK2_ROOT}/BaseTools"
    # Upstream EDK2 edksetup.sh reads WORKSPACE/CONF_PATH/PACKAGES_PATH unset.
    set +u
    # shellcheck disable=SC1091
    source edksetup.sh BaseTools
    set -u
    build -a "$TARGET_ARCH" -t "$TARGET_TOOLCHAIN" -b "$BUILD_TARGET" \
          -p MdeModulePkg/MdeModulePkg.dsc \
          -m MdeModulePkg/Application/SecureManagerApp/SecureManagerApp.inf
    build -a "$TARGET_ARCH" -t "$TARGET_TOOLCHAIN" -b "$BUILD_TARGET" \
          -p MdeModulePkg/MdeModulePkg.dsc \
          -m MdeModulePkg/Application/SignatureParserApp/SignatureParserApp.inf
    build -a "$TARGET_ARCH" -t "$TARGET_TOOLCHAIN" -b "$BUILD_TARGET" \
          -p MdeModulePkg/MdeModulePkg.dsc \
          -m MdeModulePkg/Application/LabShimApp/LabShimApp.inf
)

OUTPUT_BIN_DIR="${EDK2_ROOT}/Build/MdeModule/${BUILD_TARGET}_${TARGET_TOOLCHAIN}/${TARGET_ARCH}"
if [ ! -f "${OUTPUT_BIN_DIR}/SecureManagerApp.efi" ] || [ ! -f "${OUTPUT_BIN_DIR}/SignatureParserApp.efi" ] || [ ! -f "${OUTPUT_BIN_DIR}/LabShimApp.efi" ]; then
    echo "[-] Error: build completed but .efi targets were not found in ${OUTPUT_BIN_DIR}." >&2
    exit 1
fi

mkdir -p "$ROOT/uefi/build" "$BTT_WORKSPACE/esp"
cp "${OUTPUT_BIN_DIR}/SecureManagerApp.efi"   "$ROOT/uefi/build/"
cp "${OUTPUT_BIN_DIR}/SignatureParserApp.efi" "$ROOT/uefi/build/"
cp "${OUTPUT_BIN_DIR}/LabShimApp.efi"         "$ROOT/uefi/build/"
cp "${OUTPUT_BIN_DIR}/SecureManagerApp.efi"   "$BTT_WORKSPACE/esp/"
cp "${OUTPUT_BIN_DIR}/SignatureParserApp.efi" "$BTT_WORKSPACE/esp/"
cp "${OUTPUT_BIN_DIR}/LabShimApp.efi"         "$BTT_WORKSPACE/esp/"

echo "[+] Staged SecureManagerApp.efi, SignatureParserApp.efi, and LabShimApp.efi to:"
echo "    $ROOT/uefi/build/"
echo "    $BTT_WORKSPACE/esp/"
echo "[*] Next: ./run_qemu.sh   (FS0: -> SecureManagerApp.efi)"
