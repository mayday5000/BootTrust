#!/usr/bin/env bash
# BootTrust Toolkit — check_deps.sh
# Single read-only multi-platform dependency, version, library, and firmware
# probe across all lab workflows. Never runs sudo or installs packages.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
# shellcheck source=scripts/lib/detect_env.sh
source "$ROOT/scripts/lib/detect_env.sh"

PROFILE="all"
AS_JSON=0

PrintHelp() {
    cat <<EOF
Usage: $0 [--profile core|audit|signing|qemu|aarch64|iso|edk2|win32|labs|all] [--json] [-h|--help]

Read-only host dependency, toolchain version, library, and firmware probe for
BootTrust Toolkit. Never runs sudo or installs packages automatically;
prints exact distro install commands for missing tools.

Profiles:
  core     openssl, python3, xxd, uuidgen, curl (alias: audit, minimal)
  signing  cert-to-efi-sig-list, sbattach, sbsign, sbverify, pesign, certutil, pk12util
  qemu     qemu-system-x86_64, qemu-img, swtpm, swtpm_setup
  aarch64  qemu-system-aarch64, qemu-img, swtpm, swtpm_setup
  iso      xorriso, wimlib-imagex, mkfs.vfat, mcopy, mmd, mdir
  edk2     gcc, g++, make, git, nasm, iasl
  win32    x86_64-w64-mingw32-g++
  labs     Tools required for the guided QEMU/OVMF purple-team labs
  all      All x86_64 suite tools (default)

Options:
  --json   Emit machine-readable JSON capability report to stdout.
  -h,--help Show this help and exit 0.

Exit codes:
  0  Every command in the selected profile is present (or --help)
  1  Unknown argument or invalid profile
  2  One or more required commands are missing
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --profile)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --profile requires a value." >&2
                exit 1
            fi
            PROFILE="$2"
            shift 2
            ;;
        --json)
            AS_JSON=1
            shift
            ;;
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

if ! btt_detect_all "$ROOT" "$PROFILE"; then
    echo "[-] Unknown profile: $PROFILE" >&2
    PrintHelp >&2
    exit 1
fi

if [ "$AS_JSON" -eq 1 ]; then
    btt_emit_detect_json "$PROFILE"
    if [ "${#BTT_MISSING_CMDS[@]}" -gt 0 ]; then
        exit 2
    fi
    exit 0
fi

btt_print_banner 5 "Dependency & Environment Validator"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Host Dependency & Capability Audit ($PROFILE)"
echo "========================================================================="
echo "[*] Platform     : ${BTT_OS_KERNEL} ${BTT_HOST_ARCH} (${BTT_DISTRO_ID} ${BTT_DISTRO_VERSION}, pm=${BTT_PM}, priv=${BTT_PRIVILEGE})"
echo "[*] Capabilities : KVM=${BTT_KVM}, nested=${BTT_NESTED_VIRT}, FUSE=${BTT_FUSE}, TMPDIR=${BTT_TMPDIR}"
echo "[*] Firmware     : OVMF_CODE=${BTT_OVMF_CODE:-missing}"
echo "                   OVMF_VARS=${BTT_OVMF_VARS:-missing}"
echo "                   AAVMF_CODE=${BTT_AAVMF_CODE:-missing}"
echo "                   Shell.efi=${BTT_SHELL_EFI_FOUND:-missing}"
echo "[*] Toolchains   : EDK2=${BTT_EDK2_FOUND:-missing} (BaseTools=${BTT_EDK2_BASETOOLS}), gnu-efi=${BTT_EFI_INC_FOUND:-missing}, uuid.h=${BTT_UUID_HEADER}"
echo "-------------------------------------------------------------------------"

for cmd in "${BTT_PROFILE_CMDS[@]}"; do
    if command -v "$cmd" >/dev/null 2>&1; then
        printf "  [ok]   %-24s %s\n" "$cmd" "$(command -v "$cmd")"
    else
        printf "  [miss] %-24s\n" "$cmd"
    fi
done

if [ "$BTT_NASM_EDK2_OK" = "too-old" ]; then
    echo "[!] Advisory: nasm ${BTT_NASM_VER} is < 2.15 (too old for edk2-stable202508 CET instructions)."
fi
if [ "$BTT_EFITOOLS_AUTH_QUIRK" = "yes" ]; then
    echo "[!] Advisory: efitools ${BTT_EFITOOLS_VER} (< 1.9.2) wraps PKCS#7 in ContentInfo; suite OpenSSL Auth2 path is unaffected."
fi

echo "-------------------------------------------------------------------------"
echo "[*] Summary: ${#BTT_PRESENT_CMDS[@]} present, ${#BTT_MISSING_CMDS[@]} missing"
if [ "${#BTT_MISSING_CMDS[@]}" -gt 0 ]; then
    btt_require_cmds "${BTT_MISSING_CMDS[@]}"
    exit $?
fi
echo "[+] All tools for profile '$PROFILE' are present."
