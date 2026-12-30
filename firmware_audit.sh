#!/usr/bin/env bash
# BootTrust Toolkit — firmware_audit.sh
# Offline static auditor for UEFI firmware images (OVMF_CODE.fd, AAVMF_CODE.fd,
# or authorized SPI flash dumps): parses _FVH volumes, FFS DXE drivers, embedded
# NVRAM defaults, and diffs two firmware builds.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

FW_AUDIT_PY="$ROOT/scripts/lib/firmware_audit.py"

PrintHelp() {
    cat <<EOF
Usage:
  $0 inspect <firmware.fd|spi_dump.bin> [--json]
  $0 diff <before.fd> <after.fd> [--json]
  $0 -h | --help

Static offline auditor for UEFI Firmware Volumes (_FVH) and FFS modules.
Hashes DXE/MM drivers, detects embedded NVRAM variable stores / default keys,
and compares two firmware images for unauthorized module additions or changes.

Exit codes:
  0  Inspection or diff succeeded (or --help)
  1  Missing/invalid arguments or file read error
  2  Required host tool missing (python3)
EOF
}

if [ $# -ge 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    PrintHelp
    exit 0
fi
if [ $# -lt 2 ]; then
    echo "[-] Error: subcommand and input firmware path are required." >&2
    PrintHelp >&2
    exit 1
fi

btt_require_cmds python3
if ! btt_has_machine_output_flag "$@"; then
    btt_print_banner 51 "Offline UEFI Firmware Volume (_FVH/FFS) Auditor"
fi
python3 "$FW_AUDIT_PY" "$@"
