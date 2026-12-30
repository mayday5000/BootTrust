#!/usr/bin/env bash
# Lab 05: 3rd-Party CA / LabShimApp MokList + SbatLevel revocation lab.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

LIVE=0
PrintHelp() {
    cat <<EOF
Usage: $0 [--live] [-h|--help]

Lab 05: Signs the self-contained LabShimApp.efi with the lab db key, enrolls
PK/KEK/db + MokList + SbatLevel ("sbat,1,2024010900\\nbtt.stage2,2") into an
isolated OVMF_VARS.fd store, and verifies NVRAM staging (and live OVMF SBAT
revocation + allow execution when --live is passed).
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --live) LIVE=1; shift ;;
        -h|--help) PrintHelp; exit 0 ;;
        *) echo "[-] Unknown argument: $1" >&2; PrintHelp >&2; exit 1 ;;
    esac
done

btt_require_cmds openssl python3 sbsign sbverify pesign certutil pk12util

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export BTT_WORKSPACE="$WORK/ws"

btt_print_banner 35 "Lab: 3rd-Party CA / Shim + MOK + SBAT"
echo "=== Lab 05: 3rd-Party CA / Shim + MOK + SBAT Chain ==="
"$ROOT/setup_certs.sh" >/dev/null

SHIM_SRC="$ROOT/uefi/build/LabShimApp.efi"
[ -f "$SHIM_SRC" ] || SHIM_SRC="$ROOT/release/uefi/LabShimApp.efi"
if [ ! -f "$SHIM_SRC" ]; then
    echo "[-] LabShimApp.efi not found (run ./deploy_suite.sh --uefi-only)." >&2
    exit 1
fi

"$ROOT/sign_custom_winboot.sh" "$SHIM_SRC" >/dev/null
cp -f "$BTT_WORKSPACE/esp/winboot_signed.efi" "$BTT_WORKSPACE/esp/LabShimApp.efi"
sbverify --cert "$BTT_WORKSPACE/certs/db.crt" "$BTT_WORKSPACE/esp/LabShimApp.efi" >/dev/null

"$ROOT/enroll_ovmf_vars.sh" \
    --from-dir "$BTT_WORKSPACE/esp" \
    --mok-list "$BTT_WORKSPACE/esp/db.esl" \
    --sbat-level 'sbat,1,2024010900\nbtt.stage2,2\n' \
    --reset-vars >/dev/null

"$ROOT/verify_signatures.sh" vars-timestamps "$BTT_WORKSPACE/ovmf/VARS.fd" --all --json | python3 -c '
import json, sys
names = {v["name"] for v in json.load(sys.stdin)}
assert {"PK", "KEK", "db", "MokList", "SbatLevel"}.issubset(names), names
print("[+] Verified MokList + SbatLevel + Secure Boot keys enrolled in OVMF VARS.")
'

if [ "$LIVE" -eq 1 ]; then
    echo "[*] Running live OVMF LabShimApp SBAT revocation + allow test..."
    (cd "$ROOT" && TMPDIR="${TMPDIR:-/tmp}" python3 -m pytest -v tests/test_labs_ovmf.py::test_lab05_shim_sbat_revocation_and_allow_in_ovmf)
fi
echo "[+] Lab 05 PASSED."
