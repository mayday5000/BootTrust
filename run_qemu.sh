#!/usr/bin/env bash
# BootTrust Toolkit — run_qemu.sh
# Boots an OVMF UEFI Shell with a mutable NVRAM store and ONLY the isolated
# public guest staging directory ($BTT_WORKSPACE/esp/) mounted as FS0:.
# Private keys ($BTT_WORKSPACE/certs/) and multi-GB images ($BTT_WORKSPACE/images/)
# are NEVER mounted into the guest.
set -euo pipefail

BTT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/qemu_common.sh
source "$BTT_ROOT/scripts/qemu_common.sh"
# shellcheck source=scripts/lib/banner.sh
source "$BTT_ROOT/scripts/lib/banner.sh"

BTT_MEM=2048
BTT_SMP=1
BTT_VM_NAME="shell"
BTT_VBS=auto
BTT_EMPTY_KEYS=1
NESTED=0
MEM_SET=0
SMP_SET=0

PrintHelp() {
    cat <<EOF
Usage: $0 [--nested] [--memory MB] [--smp N] [common QEMU lab flags]

Boots QEMU + OVMF with a mutable NVRAM store and mounts ONLY the public guest
staging directory (\$BTT_WORKSPACE/esp/) as FS0:. Private keys under
\$BTT_WORKSPACE/certs/ and large ISOs/disks under \$BTT_WORKSPACE/images/ are
never exposed to the guest VM.

Defaults to Setup Mode (--empty-keys) so SecureManagerApp.efi and
SignatureParserApp.efi can run directly from the UEFI Shell. Pass --ms-keys
for Microsoft-enrolled User Mode.

Runner options:
  --nested     Force VBS/HV enlightenments (--vbs on) and default shape
               4096 MiB / 4 vCPUs (does not override explicit --memory / --smp).
  --memory MB  Guest RAM (default 2048; 4096 with --nested).
  --smp N      Guest vCPUs (default 1; 4 with --nested).

Environment:
  BTT_WORKSPACE  Workspace root (default: ./workspace)

Reads/Writes:
  Mounts \$BTT_WORKSPACE/esp/ read-write as FS0: (refuses to boot if *.key or *.p12 found)
  Stages OVMF CODE/VARS in \$BTT_WORKSPACE/ovmf/ (read-only under --dry-run)
  TPM state in \$BTT_WORKSPACE/tpm/shell/

Exit codes:
  0  QEMU exited cleanly (or --help / --dry-run)
  1  Invalid arguments, leaked private key in esp/, OVMF mismatch, or runtime failure
  2  QEMU binary missing

EOF
    qemu_common_usage
}

while [ $# -gt 0 ]; do
    case "$1" in
        --nested)
            NESTED=1
            BTT_VBS=on
            if [ "$MEM_SET" -eq 0 ]; then BTT_MEM=4096; fi
            if [ "$SMP_SET" -eq 0 ]; then BTT_SMP=4; fi
            shift
            ;;
        --memory)
            if [ $# -lt 2 ] || ! [[ "${2:-}" =~ ^[1-9][0-9]*$ ]]; then
                echo "[-] --memory requires a positive integer value in MiB." >&2
                exit 1
            fi
            BTT_MEM="$2"
            MEM_SET=1
            shift 2
            ;;
        --smp)
            if [ $# -lt 2 ] || ! [[ "${2:-}" =~ ^[1-9][0-9]*$ ]]; then
                echo "[-] --smp requires a positive integer vCPU count." >&2
                exit 1
            fi
            BTT_SMP="$2"
            SMP_SET=1
            shift 2
            ;;
        -h|--help)
            PrintHelp
            exit 0
            ;;
        *)
            rc=0
            qemu_common_parse "$@" || rc=$?
            if [ "$rc" -eq 0 ]; then
                shift "$BTT_PARSE_SHIFT"
            else
                echo "[-] Unknown or invalid argument: $1" >&2
                PrintHelp >&2
                exit 1
            fi
            ;;
    esac
done

btt_print_banner 21 "UEFI Shell Runner (QEMU + OVMF / AAVMF)"
echo "========================================================================="
echo "[+] BootTrust Toolkit: UEFI Shell Runner (QEMU + OVMF)"
echo "========================================================================="
if [ "$NESTED" -eq 1 ]; then
    echo "[*] --nested: forcing VBS/HV enlightenments (${BTT_MEM} MiB / ${BTT_SMP} vCPUs)."
fi

qemu_common_init

# Security & vvfat safety guard: private keys must NEVER be inside the guest FAT dir.
if [ -d "$BTT_ESP_DIR" ]; then
    leaked_keys="$(find "$BTT_ESP_DIR" -maxdepth 3 \( -name '*.key' -o -name '*.p12' -o -name '*.pfx' \) 2>/dev/null || true)"
    if [ -n "$leaked_keys" ]; then
        echo "[-] SECURITY ABORT: private key material detected inside guest-visible $BTT_ESP_DIR:" >&2
        echo "$leaked_keys" >&2
        echo "    Move private keys to $BTT_WORKSPACE/certs/ before launching QEMU." >&2
        exit 1
    fi
    esp_kb="$(du -sk "$BTT_ESP_DIR" 2>/dev/null | awk '{print $1}')"
    if [ -n "$esp_kb" ] && [ "$esp_kb" -gt 409600 ]; then
        echo "[-] ABORT: $BTT_ESP_DIR is $((esp_kb / 1024)) MiB (exceeds QEMU vvfat ~400 MiB safe limit)." >&2
        echo "    Keep ISOs and disk images under $BTT_IMAGES_DIR, not $BTT_ESP_DIR." >&2
        exit 1
    fi
fi

if [ "$BTT_ARCH" = "aarch64" ]; then
    BTT_EXTRA_ARGS=(
        -drive "file=fat:rw:$BTT_ESP_DIR,format=raw,if=none,id=bttesp"
        -device "virtio-blk-device,drive=bttesp"
    )
    if [ -z "$BTT_OPTION_ROM" ]; then
        BTT_EXTRA_ARGS+=(-net none)
    fi
    if [ "$BTT_NOGRAPHIC" -ne 1 ]; then
        BTT_EXTRA_ARGS+=(-device virtio-gpu-pci)
    fi
else
    BTT_EXTRA_ARGS=(
        -drive "file=fat:rw:$BTT_ESP_DIR,format=raw"
    )
    if [ -z "$BTT_OPTION_ROM" ]; then
        BTT_EXTRA_ARGS+=(-net none)
    fi
    if [ "$BTT_NOGRAPHIC" -ne 1 ]; then
        BTT_EXTRA_ARGS+=(-vga std)
    fi
fi

qemu_prepare
qemu_exec
