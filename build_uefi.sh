#!/usr/bin/env bash
# BootTrust Toolkit — build_uefi.sh
# Probes host dependencies (without auto-installing unless --install-deps is
# passed), clones EDK2 if absent, builds BaseTools if needed, registers the two
# UEFI apps in a valid [Components] section of MdeModulePkg.dsc, and stages the
# compiled .efi binaries under uefi/build/ and $BTT_WORKSPACE/esp/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
cd "$ROOT"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
EDK2_ROOT="${EDK2_ROOT:-${HOME}/src/edk2}"
EDK2_TAG="${EDK2_TAG:-edk2-stable202508}"
TARGET_ARCH="${TARGET_ARCH:-X64}"
TARGET_TOOLCHAIN="${TARGET_TOOLCHAIN:-GCC5}"
BUILD_TARGET="${BUILD_TARGET:-DEBUG}"

CHECK_ONLY=0
INSTALL_DEPS=0

PrintHelp() {
    cat <<EOF
Usage: $0 [--check-only] [--install-deps] [-h|--help]

Probes the Linux build toolchain, builds SecureManagerApp.efi,
SignatureParserApp.efi, and LabShimApp.efi via EDK2, and stages them into
uefi/build/ and \$BTT_WORKSPACE/esp/ (the guest FS0: directory).

Options:
  --check-only    Probe host commands, OVMF images, and sources; exit 0 if ready, 2 if missing.
  --install-deps  Opt-in package installation via apt-get, dnf, or pacman when tools are missing.
                  Without this flag, missing tools are reported with exact install commands.
  -h, --help      Show this help and exit 0.

Environment:
  BTT_WORKSPACE     Workspace root (default: ./workspace)
  EDK2_ROOT         EDK2 checkout path (default: \$HOME/src/edk2)
  EDK2_TAG          Git tag used only when cloning EDK2 (default: edk2-stable202508)
  TARGET_ARCH       EDK2 target arch (default: X64)
  TARGET_TOOLCHAIN  EDK2 toolchain tag (default: GCC5)
  BUILD_TARGET      DEBUG or RELEASE (default: DEBUG)

Reads:
  uefi/SecureManagerApp/{SecureManagerApp.c,SecureManagerApp.inf}
  uefi/SignatureParserApp/{SignatureParserApp.c,SignatureParserApp.inf}

Writes:
  uefi/build/{SecureManagerApp.efi,SignatureParserApp.efi}
  \$BTT_WORKSPACE/esp/{SecureManagerApp.efi,SignatureParserApp.efi}

Exit codes:
  0  Build succeeded (or --help / --check-only passed)
  1  Usage error, missing source file, or build failure
  2  Required host dependencies missing
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --check-only)   CHECK_ONLY=1 ;;
        --install-deps) INSTALL_DEPS=1 ;;
        -h|--help)      PrintHelp; exit 0 ;;
        *)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
    esac
    shift
done

find_ovmf() {
    OVMF_CODE=""
    OVMF_VARS=""
    local candidate
    for candidate in \
        /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
        /usr/share/OVMF/OVMF_CODE_4M.fd \
        /usr/share/OVMF/OVMF_CODE.secboot.fd \
        /usr/share/OVMF/OVMF_CODE.fd \
        /usr/share/edk2/ovmf/OVMF_CODE.fd \
        /usr/share/qemu/OVMF_CODE.fd
    do
        if [ -f "$candidate" ]; then
            OVMF_CODE="$candidate"
            break
        fi
    done
    for candidate in \
        /usr/share/OVMF/OVMF_VARS_4M.fd \
        /usr/share/OVMF/OVMF_VARS.fd \
        /usr/share/edk2/ovmf/OVMF_VARS.fd \
        /usr/share/qemu/OVMF_VARS.fd
    do
        if [ -f "$candidate" ]; then
            OVMF_VARS="$candidate"
            break
        fi
    done
}

install_packages() {
    local pm sudo_cmd=""
    pm="$(btt_detect_pm)"
    if [ "$(id -u)" -ne 0 ]; then
        sudo_cmd="${SUDO:-sudo}"
    fi
    case "$pm" in
        apt)
            $sudo_cmd apt-get update
            $sudo_cmd apt-get install -y \
                build-essential uuid-dev nasm acpica-tools \
                python3 git gcc g++ make \
                qemu-system-x86 qemu-utils ovmf \
                openssl xxd uuid-runtime \
                efitools pesign libnss3-tools \
                dosfstools mtools xorriso wimtools \
                swtpm swtpm-tools libtpms0 tpm2-tools \
                sbsigntool
            ;;
        dnf)
            $sudo_cmd dnf install -y \
                gcc gcc-c++ make git python3 nasm acpica-tools \
                libuuid-devel vim-common util-linux \
                qemu-system-x86 qemu-img edk2-ovmf \
                openssl efitools sbsigntools pesign nss-tools \
                dosfstools mtools xorriso wimlib-utils \
                swtpm swtpm-tools libtpms tpm2-tools
            ;;
        pacman)
            $sudo_cmd pacman -Sy --needed --noconfirm \
                base-devel git python nasm acpica \
                qemu-system-x86 edk2-ovmf \
                openssl util-linux vim \
                sbsigntools nss dosfstools mtools xorriso wimlib \
                swtpm tpm2-tools
            echo "[*] Note (Arch): efitools and pesign may require AUR if not in official repos."
            ;;
        *)
            echo "[-] Unsupported package manager; install dependencies manually." >&2
            exit 2
            ;;
    esac
}

EDK2_BUILD_CMDS=(gcc g++ make python3 git nasm iasl)

btt_print_banner 32 "EDK2 UEFI Build & BaseTools Setup"
echo "========================================================================="
echo "[+] BootTrust Toolkit — UEFI Build & Environment Probe"
echo "========================================================================="
echo "[*] Repository : $ROOT"
echo "[*] Workspace  : $BTT_WORKSPACE"
echo "[*] EDK2_ROOT  : $EDK2_ROOT"
echo "[*] Arch/tool  : ${TARGET_ARCH} / ${TARGET_TOOLCHAIN} / ${BUILD_TARGET}"
echo

for src in \
    uefi/SecureManagerApp/SecureManagerApp.c \
    uefi/SecureManagerApp/SecureManagerApp.inf \
    uefi/SignatureParserApp/SignatureParserApp.c \
    uefi/SignatureParserApp/SignatureParserApp.inf
do
    if [ ! -f "$ROOT/$src" ]; then
        echo "[-] Required source missing: $src" >&2
        exit 1
    fi
done

find_ovmf
echo "[*] OVMF CODE  : ${OVMF_CODE:-missing}"
echo "[*] OVMF VARS  : ${OVMF_VARS:-missing}"

missing_build=()
for cmd in "${EDK2_BUILD_CMDS[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        missing_build+=("$cmd")
    fi
done

if [ "${#missing_build[@]}" -gt 0 ] || [ -z "$OVMF_CODE" ] || [ -z "$OVMF_VARS" ]; then
    if [ "$INSTALL_DEPS" -eq 1 ] && [ "$CHECK_ONLY" -eq 0 ]; then
        echo "[*] --install-deps set: installing missing packages..."
        install_packages
        find_ovmf
    else
        if [ "${#missing_build[@]}" -gt 0 ]; then
            btt_require_cmds "${EDK2_BUILD_CMDS[@]}" || exit 2
        fi
        if [ -z "$OVMF_CODE" ] || [ -z "$OVMF_VARS" ]; then
            echo "[-] OVMF firmware images missing (install ovmf / edk2-ovmf, or pass --install-deps)." >&2
            exit 2
        fi
    fi
fi

btt_require_cmds "${EDK2_BUILD_CMDS[@]}"
nasm_ver="$(nasm -v 2>/dev/null | awk '{print $3}')"
if [ -n "$nasm_ver" ]; then
    echo "[*] NASM ver   : $nasm_ver"
    nasm_maj="${nasm_ver%%.*}"
    nasm_rest="${nasm_ver#*.}"
    nasm_min="${nasm_rest%%.*}"
    if [[ "$nasm_maj" =~ ^[0-9]+$ ]] && [[ "$nasm_min" =~ ^[0-9]+$ ]]; then
        if [ "$nasm_maj" -lt 2 ] || { [ "$nasm_maj" -eq 2 ] && [ "$nasm_min" -lt 15 ]; }; then
            echo "[!] Warning: NASM ${nasm_ver} < 2.15 may fail on ${EDK2_TAG} CET/BaseLib instructions (install NASM >= 2.15.05)." >&2
        fi
    fi
fi
if [ "$CHECK_ONLY" -eq 1 ]; then
    echo "[+] EDK2 build toolchain and OVMF images are present."
    exit 0
fi

if [ -f "$EDK2_ROOT/edksetup.sh" ]; then
    echo "[*] Reusing existing EDK2 tree at $EDK2_ROOT."
else
    echo "[*] Cloning EDK2 (${EDK2_TAG}) into $EDK2_ROOT..."
    mkdir -p "$(dirname "$EDK2_ROOT")"
    git clone --depth 1 --branch "$EDK2_TAG" https://github.com/tianocore/edk2.git "$EDK2_ROOT"
    git -C "$EDK2_ROOT" submodule update --init --depth 1
fi

if [ ! -f "$EDK2_ROOT/edksetup.sh" ]; then
    echo "[-] $EDK2_ROOT is not a valid EDK2 checkout (edksetup.sh missing)." >&2
    exit 1
fi

echo "[*] Checking EDK2 BaseTools..."
export EDK_TOOLS_PATH="${EDK2_ROOT}/BaseTools"
export PYTHON_COMMAND="${PYTHON_COMMAND:-python3}"
if [ ! -x "${EDK_TOOLS_PATH}/Source/C/bin/GenFw" ]; then
    make -C "${EDK_TOOLS_PATH}" -j"$(nproc)"
else
    echo "[*] BaseTools already built."
fi

echo "[*] Staging UEFI application sources into EDK2..."
APPS="${EDK2_ROOT}/MdeModulePkg/Application"
mkdir -p "${APPS}/SecureManagerApp" "${APPS}/SignatureParserApp" "${APPS}/LabShimApp"
cp "$ROOT/uefi/SecureManagerApp/SecureManagerApp.c" \
   "$ROOT/uefi/SecureManagerApp/SecureManagerApp.inf" \
   "${APPS}/SecureManagerApp/"
cp "$ROOT/uefi/SignatureParserApp/SignatureParserApp.c" \
   "$ROOT/uefi/SignatureParserApp/SignatureParserApp.inf" \
   "${APPS}/SignatureParserApp/"
cp "$ROOT/uefi/LabShimApp/LabShimApp.c" \
   "$ROOT/uefi/LabShimApp/LabShimApp.inf" \
   "${APPS}/LabShimApp/"

# Always insert inside an explicit [Components] section so entries never land
# inside a trailing [BuildOptions] section of upstream MdeModulePkg.dsc.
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

echo "[*] Compiling UEFI applications..."
(
    cd "$EDK2_ROOT"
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

OUT_DIR="${EDK2_ROOT}/Build/MdeModule/${BUILD_TARGET}_${TARGET_TOOLCHAIN}/${TARGET_ARCH}"
if [ ! -f "${OUT_DIR}/SecureManagerApp.efi" ] || [ ! -f "${OUT_DIR}/SignatureParserApp.efi" ] || [ ! -f "${OUT_DIR}/LabShimApp.efi" ]; then
    echo "[-] Build completed but .efi products were not found in ${OUT_DIR}" >&2
    exit 1
fi

mkdir -p "$ROOT/uefi/build" "$BTT_WORKSPACE/esp"
cp "${OUT_DIR}/SecureManagerApp.efi"   "$ROOT/uefi/build/"
cp "${OUT_DIR}/SignatureParserApp.efi" "$ROOT/uefi/build/"
cp "${OUT_DIR}/LabShimApp.efi"         "$ROOT/uefi/build/"
cp "${OUT_DIR}/SecureManagerApp.efi"   "$BTT_WORKSPACE/esp/"
cp "${OUT_DIR}/SignatureParserApp.efi" "$BTT_WORKSPACE/esp/"
cp "${OUT_DIR}/LabShimApp.efi"         "$BTT_WORKSPACE/esp/"

echo
echo "========================================================================="
echo "[+] UEFI applications built and staged:"
echo "    $ROOT/uefi/build/SecureManagerApp.efi"
echo "    $ROOT/uefi/build/SignatureParserApp.efi"
echo "    $ROOT/uefi/build/LabShimApp.efi"
echo "    $BTT_WORKSPACE/esp/SecureManagerApp.efi"
echo "    $BTT_WORKSPACE/esp/SignatureParserApp.efi"
echo "    $BTT_WORKSPACE/esp/LabShimApp.efi"
echo "[*] Next: ./run_qemu.sh   (Setup Mode default; FS0: -> SecureManagerApp.efi)"
echo "========================================================================="
