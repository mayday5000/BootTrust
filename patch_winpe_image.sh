#!/usr/bin/env bash
# BootTrust Toolkit — patch_winpe_image.sh
# Mounts sources/boot.wim index 2, injects Win32 diagnostics from
# $BTT_WORKSPACE/win32/ and winpeshl.ini, and stages UEFI apps from
# $BTT_WORKSPACE/esp/ onto the ISO root. Restores pristine boot.wim before
# each redo so injections never stack. Guards mount cleanup with mountpoint
# checks so a busy mount is NEVER targeted by rm -rf.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
PATCHED_ISO_DIR="${BTT_ISO_DIR:-$ROOT/tmp_iso_extract}"
STATE_DIR_OVERRIDE="${BTT_STATE_DIR:-}"
MOUNT_DIR="${BTT_WIM_MOUNT:-$ROOT/tmp_wim_mount}"

PrintHelp() {
    cat <<EOF
Usage: $0 [unpacked_iso_directory] [-h|--help]

Mounts sources/boot.wim index 2 (Windows Setup WinPE), injects the compiled
Win32 diagnostic executables and winpeshl.ini into Windows/System32, and copies
SecureManagerApp.efi / SignatureParserApp.efi onto the ISO root.

Workflow:
  1. ./extract_and_patch_iso.sh --extract --patch
  2. $0
  3. ./extract_and_patch_iso.sh --rebuild

Arguments:
  unpacked_iso_directory  Optional path (default: \$BTT_ISO_DIR or ./tmp_iso_extract)

Environment:
  BTT_WORKSPACE    Workspace root (default: ./workspace)
  BTT_ISO_DIR      Unpacked ISO tree (default: ./tmp_iso_extract)
  BTT_STATE_DIR    Pristine boot.wim backup directory (default: ./tmp_iso_state)
  BTT_WIM_MOUNT    Temporary WIM mountpoint (default: ./tmp_wim_mount)

Reads:
  <unpacked_iso_dir>/sources/boot.wim & <state_dir>/boot.wim.orig
  \$BTT_WORKSPACE/win32/VerifyRuntimeBoundaries.exe
  \$BTT_WORKSPACE/win32/AuditMeasuredBootLog.exe (if present)
  \$BTT_WORKSPACE/esp/{SecureManagerApp.efi,SignatureParserApp.efi} (if present)
  winpeshl.ini

Writes:
  <unpacked_iso_dir>/sources/boot.wim (index 2 committed)
  <unpacked_iso_dir>/.stamp_winpe

Exit codes:
  0  WinPE patched cleanly or skipped via matching stamp (or --help)
  1  Unknown flag, missing inputs/pristine backup, or WIM mount/commit error
  2  Required host tool missing (wimmountrw / wimlib-imagex)
EOF
}

POSITIONAL=()
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) PrintHelp; exit 0 ;;
        -*)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
        *) POSITIONAL+=("$1"); shift ;;
    esac
done

if [ "${#POSITIONAL[@]}" -gt 1 ]; then
    echo "[-] Error: expected at most one directory argument." >&2
    PrintHelp >&2
    exit 1
fi
if [ "${#POSITIONAL[@]}" -eq 1 ]; then
    PATCHED_ISO_DIR="${POSITIONAL[0]%/}"
fi

WIN32_DIR="${BTT_WORKSPACE}/win32"
# Fall back to pre-compiled release binaries if workspace/win32 has not been built yet.
if [ ! -f "${WIN32_DIR}/VerifyRuntimeBoundaries.exe" ]; then
    if [ -f "${ROOT}/release/win32/VerifyRuntimeBoundaries.exe" ]; then
        WIN32_DIR="${ROOT}/release/win32"
    elif [ -f "${ROOT}/win32/VerifyRuntimeBoundaries.exe" ]; then
        WIN32_DIR="${ROOT}/win32"
    fi
fi
ESP_DIR="${BTT_WORKSPACE}/esp"
UEFI_DIR="${ESP_DIR}"
# Fall back to pre-compiled UEFI apps if workspace/esp has not been staged yet.
if [ ! -f "${UEFI_DIR}/SecureManagerApp.efi" ] && [ ! -f "${UEFI_DIR}/SignatureParserApp.efi" ]; then
    if [ -f "${ROOT}/uefi/build/SecureManagerApp.efi" ] || [ -f "${ROOT}/uefi/build/SignatureParserApp.efi" ]; then
        UEFI_DIR="${ROOT}/uefi/build"
    elif [ -f "${ROOT}/release/uefi/SecureManagerApp.efi" ] || [ -f "${ROOT}/release/uefi/SignatureParserApp.efi" ]; then
        UEFI_DIR="${ROOT}/release/uefi"
    elif [ -f "${ROOT}/uefi/SecureManagerApp.efi" ] || [ -f "${ROOT}/uefi/SignatureParserApp.efi" ]; then
        UEFI_DIR="${ROOT}/uefi"
    fi
fi
BOOT_WIM_PATH="${PATCHED_ISO_DIR}/sources/boot.wim"
STAMP_WINPE="${PATCHED_ISO_DIR}/.stamp_winpe"

if [ -n "$STATE_DIR_OVERRIDE" ]; then
    STATE_DIR="$STATE_DIR_OVERRIDE"
elif [ "$(dirname "$PATCHED_ISO_DIR")" = "." ]; then
    STATE_DIR="tmp_iso_state"
else
    STATE_DIR="$(dirname "$PATCHED_ISO_DIR")/tmp_iso_state"
fi
BOOT_WIM_ORIG="${STATE_DIR}/boot.wim.orig"
MOUNTED=0

file_sha256() {
    sha256sum "$1" | awk '{print $1}'
}

input_hash_line() {
    local label="$1" path="$2"
    if [ -f "$path" ]; then
        printf '%s=%s\n' "$label" "$(file_sha256 "$path")"
    else
        printf '%s=missing\n' "$label"
    fi
}

ComputeWinpeHash() {
    {
        input_hash_line VerifyRuntimeBoundaries.exe "${WIN32_DIR}/VerifyRuntimeBoundaries.exe"
        input_hash_line AuditMeasuredBootLog.exe    "${WIN32_DIR}/AuditMeasuredBootLog.exe"
        input_hash_line winpeshl.ini                "$ROOT/winpeshl.ini"
        input_hash_line SignatureParserApp.efi      "${UEFI_DIR}/SignatureParserApp.efi"
        input_hash_line SecureManagerApp.efi        "${UEFI_DIR}/SecureManagerApp.efi"
        input_hash_line LabShimApp.efi              "${UEFI_DIR}/LabShimApp.efi"
    } | sha256sum | awk '{print $1}'
}

WinpeStampBody() {
    local composite="$1"
    echo "sha256=${composite}"
    input_hash_line VerifyRuntimeBoundaries.exe "${WIN32_DIR}/VerifyRuntimeBoundaries.exe"
    input_hash_line AuditMeasuredBootLog.exe    "${WIN32_DIR}/AuditMeasuredBootLog.exe"
    input_hash_line winpeshl.ini                "$ROOT/winpeshl.ini"
    input_hash_line SignatureParserApp.efi      "${UEFI_DIR}/SignatureParserApp.efi"
    input_hash_line SecureManagerApp.efi        "${UEFI_DIR}/SecureManagerApp.efi"
    input_hash_line LabShimApp.efi              "${UEFI_DIR}/LabShimApp.efi"
}

is_mounted() {
    local dir="$1"
    [ -d "$dir" ] || return 1
    if command -v mountpoint >/dev/null 2>&1; then
        mountpoint -q "$dir"
        return $?
    fi
    local abs
    abs="$(readlink -f "$dir" 2>/dev/null || echo "$dir")"
    grep -Fq " ${abs} " /proc/mounts 2>/dev/null
}

safe_remove_mount_dir() {
    local dir="$1"
    if [ ! -d "$dir" ]; then
        return 0
    fi
    if is_mounted "$dir"; then
        echo "[-] WARNING: $dir is still mounted! Refusing to run rm -rf on an active mount." >&2
        return 1
    fi
    rmdir "$dir" 2>/dev/null || true
}

WimMount() {
    local wim="$1" dest="$2"
    if command -v wimmountrw >/dev/null 2>&1; then
        wimmountrw "$wim" 2 "$dest"
    elif command -v wimlib-imagex >/dev/null 2>&1; then
        wimlib-imagex mountrw "$wim" 2 "$dest"
    else
        btt_require_cmds wimlib-imagex
        exit 2
    fi
}

WimUnmountCommit() {
    local dest="$1"
    if command -v wimunmount >/dev/null 2>&1; then
        wimunmount --commit "$dest"
    elif command -v wimlib-imagex >/dev/null 2>&1; then
        wimlib-imagex unmount "$dest" --commit
    else
        btt_require_cmds wimlib-imagex
        exit 2
    fi
}

WimUnmountDiscard() {
    local dest="$1"
    if command -v wimunmount >/dev/null 2>&1; then
        wimunmount "$dest" >/dev/null 2>&1 || true
    elif command -v wimlib-imagex >/dev/null 2>&1; then
        wimlib-imagex unmount "$dest" >/dev/null 2>&1 || true
    fi
}

cleanup() {
    if [ "$MOUNTED" -eq 1 ]; then
        echo "[*] Cleaning up: discarding WinPE mount at $MOUNT_DIR"
        WimUnmountDiscard "$MOUNT_DIR"
        MOUNTED=0
    fi
    safe_remove_mount_dir "$MOUNT_DIR" || true
}
trap cleanup EXIT

btt_print_banner 25 "WinPE Diagnostic Injector"
echo "========================================================================="
echo "[+] BootTrust Toolkit: WinPE Injection Engine"
echo "========================================================================="

if [ ! -d "$PATCHED_ISO_DIR" ]; then
    echo "[-] Error: unpacked ISO directory missing ($PATCHED_ISO_DIR)." >&2
    echo "    Run ./extract_and_patch_iso.sh --extract --patch first." >&2
    exit 1
fi
if [ ! -f "$BOOT_WIM_PATH" ]; then
    echo "[-] Error: $BOOT_WIM_PATH not found." >&2
    exit 1
fi
if [ ! -f "${WIN32_DIR}/VerifyRuntimeBoundaries.exe" ]; then
    echo "[-] Error: ${WIN32_DIR}/VerifyRuntimeBoundaries.exe missing." >&2
    printf '%s\n' '    Run ./compile_win32_diagnostics.sh (Linux) or .\build_win32.ps1 (Windows) first.' >&2
    exit 1
fi
if [ ! -f "$ROOT/winpeshl.ini" ]; then
    echo "[-] Error: winpeshl.ini missing in repository root." >&2
    exit 1
fi

if ! command -v wimmountrw >/dev/null 2>&1 && ! command -v wimlib-imagex >/dev/null 2>&1; then
    btt_require_cmds wimlib-imagex
    exit 2
fi

WINPE_HASH="$(ComputeWinpeHash)"
if [ -f "$STAMP_WINPE" ] && grep -q "^sha256=${WINPE_HASH}$" "$STAMP_WINPE"; then
    echo "[*] WinPE injection skipped: $STAMP_WINPE matches current inputs."
    echo "[*] Rebuild the ISO with: ./extract_and_patch_iso.sh --rebuild"
    trap - EXIT
    exit 0
fi

if [ ! -f "$BOOT_WIM_ORIG" ]; then
    echo "[-] Error: pristine boot.wim original missing ($BOOT_WIM_ORIG)." >&2
    echo "    Re-run ./extract_and_patch_iso.sh --extract --force to recapture it." >&2
    exit 1
fi

echo "[*] Restoring sources/boot.wim from $BOOT_WIM_ORIG so injections do not stack..."
cp -f "$BOOT_WIM_ORIG" "$BOOT_WIM_PATH"

mkdir -p "$MOUNT_DIR"
echo "[*] Mounting boot.wim index 2 (Windows Setup WinPE)..."
WimMount "$BOOT_WIM_PATH" "$MOUNT_DIR"
MOUNTED=1

echo "[*] Injecting Win32 diagnostics and winpeshl.ini into Windows/System32..."
mkdir -p "${MOUNT_DIR}/Windows/System32"
cp -f "${WIN32_DIR}/VerifyRuntimeBoundaries.exe" "${MOUNT_DIR}/Windows/System32/"
if [ -f "${WIN32_DIR}/AuditMeasuredBootLog.exe" ]; then
    cp -f "${WIN32_DIR}/AuditMeasuredBootLog.exe" "${MOUNT_DIR}/Windows/System32/"
fi
cp -f "$ROOT/winpeshl.ini" "${MOUNT_DIR}/Windows/System32/"

echo "[*] Staging UEFI applications onto the ISO root (from ${UEFI_DIR})..."
if [ -f "${UEFI_DIR}/SignatureParserApp.efi" ]; then
    cp -f "${UEFI_DIR}/SignatureParserApp.efi" "${PATCHED_ISO_DIR}/"
else
    echo "[*] Note: ${UEFI_DIR}/SignatureParserApp.efi not staged yet."
fi
if [ -f "${UEFI_DIR}/SecureManagerApp.efi" ]; then
    cp -f "${UEFI_DIR}/SecureManagerApp.efi" "${PATCHED_ISO_DIR}/"
else
    echo "[*] Note: ${UEFI_DIR}/SecureManagerApp.efi not staged yet."
fi
if [ -f "${UEFI_DIR}/LabShimApp.efi" ]; then
    cp -f "${UEFI_DIR}/LabShimApp.efi" "${PATCHED_ISO_DIR}/"
fi

echo "[*] Unmounting and committing modified boot.wim..."
WimUnmountCommit "$MOUNT_DIR"
MOUNTED=0
safe_remove_mount_dir "$MOUNT_DIR"

WinpeStampBody "$WINPE_HASH" > "$STAMP_WINPE"

echo ""
echo "[+] WinPE injection complete. Stamp: $STAMP_WINPE"
echo "[*] Next: ./extract_and_patch_iso.sh --rebuild"
