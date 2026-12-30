#!/usr/bin/env bash
# Lab 08: UEFI 2.7+ AuditMode/DeployedMode, _FVH firmware audit (18), and FMP capsules (19).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

PrintHelp() {
    cat <<EOF
Usage: $0 [-h|--help]

Lab 08: Exercises UEFI 2.7+ AuditMode/DeployedMode authoring (17), static
OVMF_CODE _FVH/FFS firmware auditing (18), and UEFI FMP capsule signing,
verification, tamper rejection, and anti-rollback enforcement (19).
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

btt_print_banner 47 "Lab: UEFI 2.7+ Modes, Firmware Audit & Capsules"
echo "=== Lab 08: UEFI 2.7+ Modes, Firmware Audit & FMP Capsules ==="
"$ROOT/setup_certs.sh" >/dev/null

# 1. Stage AuditMode=1 and verify nvram_audit flags relaxed mode (BTT-SB-008).
"$ROOT/enroll_ovmf_vars.sh" --from-dir "$BTT_WORKSPACE/esp" --audit-mode 1 --deployed-mode 0 --reset-vars >/dev/null
"$ROOT/verify_signatures.sh" audit-nvram "$BTT_WORKSPACE/ovmf/VARS.fd" --json | python3 -c '
import json, sys
r = json.load(sys.stdin)
ids = {f["id"] for f in r["findings"]}
assert "BTT-SB-008" in ids, ids
print("[+] Verified AuditMode=1 flagged by audit-nvram (BTT-SB-008).")
'

# 2. Static Firmware Volume (_FVH / FFS) audit on staged OVMF CODE.fd.
"$ROOT/firmware_audit.sh" inspect "$BTT_WORKSPACE/ovmf/CODE.fd"
"$ROOT/firmware_audit.sh" diff "$BTT_WORKSPACE/ovmf/CODE.fd" "$BTT_WORKSPACE/ovmf/CODE.fd" --json | grep -q '"identical": true'

# 3. FMP Signed Capsule build, verify, anti-rollback rejection, and tamper rejection.
printf 'BTT_LAB_FIRMWARE_PAYLOAD_V2\n' > "$WORK/fw_v2.bin"
"$ROOT/capsule_lab.sh" build \
    --payload "$WORK/fw_v2.bin" \
    --cert "$BTT_WORKSPACE/certs/PK.crt" \
    --key "$BTT_WORKSPACE/certs/PK.key" \
    --version 2 \
    --out "$WORK/cap_v2.bin"

"$ROOT/capsule_lab.sh" inspect "$WORK/cap_v2.bin"
"$ROOT/capsule_lab.sh" verify "$WORK/cap_v2.bin" --cert "$BTT_WORKSPACE/certs/PK.crt" --min-version 2

if "$ROOT/capsule_lab.sh" verify "$WORK/cap_v2.bin" --cert "$BTT_WORKSPACE/certs/PK.crt" --min-version 3 >/dev/null 2>&1; then
    echo "[-] Expected anti-rollback rejection for version 2 < min 3" >&2
    exit 1
fi
echo "[+] Anti-rollback enforcement verified (v2 rejected when min_version=3)."

# Flip a payload byte and verify CMS signature fails.
cp "$WORK/cap_v2.bin" "$WORK/cap_tampered.bin"
python3 - "$WORK/cap_tampered.bin" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[-2] ^= 0xFF
p.write_bytes(bytes(b))
PYEOF
if "$ROOT/capsule_lab.sh" verify "$WORK/cap_tampered.bin" --cert "$BTT_WORKSPACE/certs/PK.crt" --min-version 1 >/dev/null 2>&1; then
    echo "[-] Expected signature rejection on tampered capsule" >&2
    exit 1
fi
echo "[+] Capsule signature tamper rejection verified."
echo "[+] Lab 08 PASSED."
