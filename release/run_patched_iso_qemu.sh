#!/usr/bin/env bash
# BootTrust Toolkit — run_patched_iso_qemu.sh
# Boots the patched Windows ISO on a persistent qcow2 disk attached via AHCI
# (ide-hd) by default so vanilla Windows 10/11 Setup detects the disk without
# requiring VirtIO drivers. Optional --virtio-disk / --virtio-iso supported.
set -euo pipefail

BTT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/qemu_common.sh
source "$BTT_ROOT/scripts/qemu_common.sh"
# shellcheck source=scripts/lib/banner.sh
source "$BTT_ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$BTT_ROOT/workspace}"
PATCHED_ISO="${BTT_WORKSPACE}/images/windows_patched.iso"
VIRT_HDD="${BTT_WORKSPACE}/images/windows_virtual_disk.qcow2"
VIRTIO_DISK=0
VIRTIO_ISO=""
ISO_SET=0

BTT_MEM=4096
BTT_SMP=4
BTT_VM_NAME="windows"
BTT_VBS=auto
BTT_EMPTY_KEYS=1
BTT_BOOT_ORDER="${BTT_BOOT_ORDER:-order=d}"

PrintHelp() {
    cat <<EOF
Usage: $0 [patched.iso] [runner options] [common QEMU lab flags]

Boots the patched Windows ISO on a persistent 64G qcow2 virtual disk with the
staged OVMF pair and swtpm TPM 2.0. Attaches the target disk via AHCI (ide-hd)
by default so stock Windows 10/11 Setup sees the disk without VirtIO drivers.

Runner options:
  [patched.iso]     Optional positional ISO path
                    (default: \$BTT_WORKSPACE/images/windows_patched.iso)
  --no-nested       Disable VBS/HV enlightenments (firmware-only experiments).
  --memory MB       Guest RAM (default 4096).
  --smp N           Guest vCPUs (default 4).
  --disk PATH       Persistent qcow2 disk path
                    (default: \$BTT_WORKSPACE/images/windows_virtual_disk.qcow2).
  --virtio-disk     Attach target disk via virtio-blk instead of AHCI ide-hd
                    (requires VirtIO storage drivers in Windows Setup).
  --virtio-iso PATH Attach a secondary CD-ROM (e.g. virtio-win.iso) for drivers.

Environment:
  BTT_WORKSPACE     Workspace root (default: ./workspace)

Reads/Writes:
  Reads patched ISO; creates/uses persistent qcow2 disk under \$BTT_WORKSPACE/images/
  Stages/reuses OVMF CODE/VARS under \$BTT_WORKSPACE/ovmf/ and TPM under \$BTT_WORKSPACE/tpm/windows/

Exit codes:
  0  QEMU exited cleanly (or --help / --dry-run)
  1  Unknown/invalid arguments, missing ISO, or runtime failure
  2  QEMU or qemu-img missing

EOF
    qemu_common_usage
}

while [ $# -gt 0 ]; do
    case "$1" in
        --no-nested)
            BTT_VBS=off
            shift
            ;;
        --memory)
            if [ $# -lt 2 ] || ! [[ "${2:-}" =~ ^[1-9][0-9]*$ ]]; then
                echo "[-] --memory requires a positive integer value in MiB." >&2
                exit 1
            fi
            BTT_MEM="$2"
            shift 2
            ;;
        --smp)
            if [ $# -lt 2 ] || ! [[ "${2:-}" =~ ^[1-9][0-9]*$ ]]; then
                echo "[-] --smp requires a positive integer vCPU count." >&2
                exit 1
            fi
            BTT_SMP="$2"
            shift 2
            ;;
        --disk)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --disk requires a path." >&2
                exit 1
            fi
            VIRT_HDD="$2"
            shift 2
            ;;
        --virtio-disk)
            VIRTIO_DISK=1
            shift
            ;;
        --virtio-iso)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --virtio-iso requires a path." >&2
                exit 1
            fi
            VIRTIO_ISO="$2"
            shift 2
            ;;
        -h|--help)
            PrintHelp
            exit 0
            ;;
        -*)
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
        *)
            if [ "$ISO_SET" -eq 1 ]; then
                echo "[-] Unexpected extra positional argument: $1" >&2
                PrintHelp >&2
                exit 1
            fi
            PATCHED_ISO="$1"
            ISO_SET=1
            shift
            ;;
    esac
done

btt_print_banner 20 "Patched ISO QEMU Virtualization Runner"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Patched ISO Runner"
echo "========================================================================="

if [ "$BTT_DRY_RUN" -ne 1 ] && [ ! -f "$PATCHED_ISO" ]; then
    echo "[-] Error: patched installation media missing: $PATCHED_ISO" >&2
    echo "    Run ./extract_and_patch_iso.sh first." >&2
    exit 1
fi
if [ "$BTT_DRY_RUN" -eq 1 ] && [ ! -f "$PATCHED_ISO" ]; then
    echo "[*] --dry-run: $PATCHED_ISO is not present; printing planned command anyway."
fi

if [ -n "$VIRTIO_ISO" ] && [ "$BTT_DRY_RUN" -ne 1 ] && [ ! -f "$VIRTIO_ISO" ]; then
    echo "[-] Error: --virtio-iso file not found: $VIRTIO_ISO" >&2
    exit 1
fi

if [ ! -f "$VIRT_HDD" ]; then
    if [ "$BTT_DRY_RUN" -eq 1 ]; then
        echo "[*] --dry-run: would create 64G qcow2 at $VIRT_HDD"
    else
        if ! command -v qemu-img >/dev/null 2>&1; then
            echo "[-] qemu-img is required to create $VIRT_HDD." >&2
            exit 2
        fi
        mkdir -p "$(dirname "$VIRT_HDD")"
        echo "[*] Creating 64G qcow2 virtual disk at $VIRT_HDD..."
        qemu-img create -f qcow2 "$VIRT_HDD" 64G
    fi
fi

qemu_common_init

BTT_EXTRA_ARGS=()
if [ "$BTT_ARCH" = "aarch64" ]; then
    BTT_EXTRA_ARGS+=(
        -drive "file=$VIRT_HDD,if=none,id=bttdisk,format=qcow2"
        -device "virtio-blk-device,drive=bttdisk"
        -device "virtio-scsi-device,id=bttscsi"
        -drive "file=$PATCHED_ISO,if=none,id=bttcd0,media=cdrom,format=raw"
        -device "scsi-cd,drive=bttcd0,bus=bttscsi.0"
    )
    if [ -n "$VIRTIO_ISO" ]; then
        BTT_EXTRA_ARGS+=(
            -drive "file=$VIRTIO_ISO,if=none,id=bttcd1,media=cdrom,format=raw"
            -device "scsi-cd,drive=bttcd1,bus=bttscsi.0"
        )
    fi
else
    if [ "$VIRTIO_DISK" -eq 1 ]; then
        BTT_EXTRA_ARGS+=(-drive "file=$VIRT_HDD,if=virtio,format=qcow2")
    else
        # AHCI/SATA ide-hd works out-of-the-box with stock Windows 10/11 Setup.
        BTT_EXTRA_ARGS+=(
            -drive "file=$VIRT_HDD,if=none,id=bttdisk,format=qcow2"
            -device "ide-hd,drive=bttdisk"
        )
    fi
    BTT_EXTRA_ARGS+=(-drive "file=$PATCHED_ISO,media=cdrom,format=raw")
    if [ -n "$VIRTIO_ISO" ]; then
        BTT_EXTRA_ARGS+=(-drive "file=$VIRTIO_ISO,media=cdrom,format=raw")
    fi
fi

if [ "$BTT_NOGRAPHIC" -ne 1 ]; then
    if [ "$BTT_ARCH" = "aarch64" ]; then
        BTT_EXTRA_ARGS+=(-device virtio-gpu-pci)
    else
        BTT_EXTRA_ARGS+=(-vga std -device intel-hda -device hda-output)
    fi
fi

qemu_prepare
qemu_exec
