#!/usr/bin/env bash
# BootTrust Toolkit — capsule_lab.sh
# Builds, inspects, verifies, and rollback-tests authenticated UEFI FMP Capsules
# (EFI_CAPSULE_HEADER + EFI_FIRMWARE_IMAGE_AUTHENTICATION PKCS#7).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

CAPSULE_PY="$ROOT/scripts/lib/capsule_builder.py"

PrintHelp() {
    cat <<EOF
Usage:
  $0 build --payload FILE --cert CRT --key KEY --out CAP.bin [--version N]
  $0 inspect <CAP.bin> [--json]
  $0 verify <CAP.bin> --cert CRT [--min-version N] [--json]
  $0 -h | --help

UEFI Firmware Management Protocol (FMP) signed capsule laboratory tool.
Validates both cryptographic CMS signature integrity and MonotonicCount
anti-rollback enforcement (rejecting version < --min-version with exit code 1).

Exit codes:
  0  Build, inspect, or verification passed (or --help)
  1  Invalid arguments, bad signature, or anti-rollback rejection
  2  Required host tool missing (openssl, python3)
EOF
}

if [ $# -ge 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    PrintHelp
    exit 0
fi
if [ $# -lt 2 ]; then
    echo "[-] Error: subcommand and arguments are required." >&2
    PrintHelp >&2
    exit 1
fi

btt_require_cmds openssl python3
if ! btt_has_machine_output_flag "$@"; then
    btt_print_banner 47 "UEFI FMP Signed Capsule & Anti-Rollback Lab"
fi
python3 "$CAPSULE_PY" "$@"
