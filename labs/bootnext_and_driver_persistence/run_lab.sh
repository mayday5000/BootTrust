#!/usr/bin/env bash
# Lab 04: Stage BootNext + Driver####/DriverOrder persistence in OVMF VARS and verify detection.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

PrintHelp() {
    cat <<EOF
Usage: $0 [-h|--help]

Lab 04: Stages BootNext (0x0001) and Driver0001/DriverOrder (EFI_LOAD_OPTION)
into an isolated OVMF_VARS.fd store via enroll_ovmf_vars.sh and verifies
detection via verify_signatures.sh vars-timestamps --all --json.
EOF
}

if [ $# -ge 1 ]; then
    case "$1" in
        -h|--help) PrintHelp; exit 0 ;;
        *) echo "[-] Unknown argument: $1" >&2; PrintHelp >&2; exit 1 ;;
    esac
fi

btt_require_cmds openssl python3 cert-to-efi-sig-list

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export BTT_WORKSPACE="$WORK/ws"

btt_print_banner 37 "Lab: BootNext & Driver#### Persistence"
echo "=== Lab 04: BootNext & Driver#### UEFI Persistence Emulation ==="
"$ROOT/setup_certs.sh" >/dev/null
"$ROOT/enroll_ovmf_vars.sh" \
    --from-dir "$BTT_WORKSPACE/esp" \
    --boot-next 0x0001 \
    --driver-entry 'BttLabDriver::\EFI\BootTrust\LabDrv.efi' \
    --reset-vars >/dev/null

JSON_OUT="$("$ROOT/verify_signatures.sh" vars-timestamps "$BTT_WORKSPACE/ovmf/VARS.fd" --all --json)"
echo "$JSON_OUT" | python3 -c '
import json, sys
vars_list = {v["name"]: v for v in json.load(sys.stdin)}
for req in ("PK", "KEK", "db", "BootNext", "Driver0001", "DriverOrder"):
    assert req in vars_list, f"Missing expected variable: {req}"
summary = ", ".join(k + "(" + str(vars_list[k]["data_size"]) + "B)" for k in ("BootNext", "Driver0001", "DriverOrder"))
print("[+] Detected persistence variables in OVMF NVRAM:", summary)
'
echo "[+] Lab 04 PASSED."
