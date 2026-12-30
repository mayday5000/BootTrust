#!/usr/bin/env bash
# Lab 03: PKfail, weak RSA, CA 2011 exposure, and missing dbx audit + remediation diff.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

PrintHelp() {
    cat <<EOF
Usage: $0 [-h|--help]

Lab 03: Constructs a simulated weak/PKfail NVRAM dump (test PK "DO NOT TRUST",
RSA-1024 KEK, exposed Microsoft Corporation UEFI CA 2011, empty dbx), runs
verify_signatures.sh audit-nvram (--json and --sarif), builds a hardened
baseline, and verifies posture score recovery with diff-audit.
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

btt_print_banner 39 "Lab: NVRAM Posture & PKfail Audit"
echo "=== Lab 03: NVRAM Posture, PKfail & dbx Coverage Audit ==="
mkdir -p "$WORK/weak_nvram" "$WORK/hardened_nvram"

# 1. Weak NVRAM: PKfail CN, RSA-1024 KEK, exposed 3rd-party UEFI CA 2011, no dbx.
openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
    -keyout "$WORK/pkfail.key" -out "$WORK/pkfail.crt" \
    -subj "/CN=DO NOT TRUST - AMI Test PK/" 2>/dev/null
openssl req -new -x509 -newkey rsa:1024 -nodes -sha1 -days 365 \
    -keyout "$WORK/weak_kek.key" -out "$WORK/weak_kek.crt" \
    -subj "/CN=Legacy Weak KEK/" 2>/dev/null
openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
    -keyout "$WORK/ca2011.key" -out "$WORK/ca2011.crt" \
    -subj "/CN=Microsoft Corporation UEFI CA 2011/" 2>/dev/null

cert-to-efi-sig-list "$WORK/pkfail.crt"   "$WORK/weak_nvram/PK.esl"
cert-to-efi-sig-list "$WORK/weak_kek.crt" "$WORK/weak_nvram/KEK.esl"
cert-to-efi-sig-list "$WORK/ca2011.crt"   "$WORK/weak_nvram/db.esl"
printf '\x01' > "$WORK/weak_nvram/SecureBoot.bin"
printf '\x00' > "$WORK/weak_nvram/SetupMode.bin"

"$ROOT/verify_signatures.sh" audit-nvram "$WORK/weak_nvram"
"$ROOT/verify_signatures.sh" audit-nvram "$WORK/weak_nvram" --json  > "$WORK/weak.json"
"$ROOT/verify_signatures.sh" audit-nvram "$WORK/weak_nvram" --sarif > "$WORK/weak.sarif"

# 2. Hardened NVRAM: clean RSA-2048 PK/KEK/db + populated dbx.
export BTT_WORKSPACE="$WORK/hard_ws"
"$ROOT/setup_certs.sh" >/dev/null
cp "$BTT_WORKSPACE/esp/"{PK,KEK,db}.esl "$WORK/hardened_nvram/"
python3 - "$ROOT/scripts/lib/uefi_crypto.py" "$WORK/hardened_nvram/dbx.esl" <<'PYEOF'
import hashlib, importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("uefi_crypto", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
pathlib.Path(sys.argv[2]).write_bytes(mod.build_esl_sha256(hashlib.sha256(b"revoked-vuln-bootmgr").digest()))
PYEOF
printf '\x01' > "$WORK/hardened_nvram/SecureBoot.bin"
printf '\x00' > "$WORK/hardened_nvram/SetupMode.bin"

"$ROOT/verify_signatures.sh" audit-nvram "$WORK/hardened_nvram" --ref-dbx "$WORK/hardened_nvram/dbx.esl" --json > "$WORK/hardened.json"

echo ""
echo "[*] Comparing weak -> hardened posture:"
"$ROOT/verify_signatures.sh" diff-audit "$WORK/weak.json" "$WORK/hardened.json" --fail-on-regression
echo "[+] SARIF v2.1.0 findings written ($(wc -c < "$WORK/weak.sarif") bytes)."
echo "[+] Lab 03 PASSED."
