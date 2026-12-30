#!/usr/bin/env bash
# BootTrust Toolkit — Lab 09: Auth2 Anti-Replay, Key Rotation & Tamper Forensics
# Isolated runner (uses temporary workspace; never modifies ./workspace).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
LIVE=0

PrintHelp() {
    cat <<EOF
Usage: $0 [--live] [-h|--help]

Demonstrates EFI_VARIABLE_AUTHENTICATION_2 anti-replay timestamps, KEK-signed
db rotation (Append 0x67), tamper detection (PKCS#7 & payload regions), strict
-nointern wrong-signer rejection, and optional live QEMU/OVMF replay rejection.

Options:
  --live      Boot QEMU + OVMF with BttAuthSet.efi to prove live firmware
              accepts a newer Append (T2) and rejects stale replay (T0 < T1)
              and tampered packets with EFI_SECURITY_VIOLATION.
  -h, --help  Show this help and exit 0
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --live) LIVE=1; shift ;;
        -h|--help) PrintHelp; exit 0 ;;
        *) echo "[-] Unknown argument: $1" >&2; PrintHelp >&2; exit 1 ;;
    esac
done

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMPDIR%/}/btt_lab09.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

export BTT_WORKSPACE="$WORK/workspace"
mkdir -p "$BTT_WORKSPACE"

btt_print_banner 34 "Lab: Auth2 Anti-Replay, Key Rotation & Tamper Forensics"
echo "========================================================================="
echo "[+] Lab 09: Auth2 Anti-Replay, Key Rotation & Tamper Forensics"
echo "========================================================================="

# 1. Initialize isolated PK/KEK/db PKI + a secondary rotation signing cert.
"$ROOT/setup_certs.sh" >/dev/null
openssl req -new -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
    -subj "/CN=Lab Rotated Signing CA (BootTrust Toolkit)/" \
    -keyout "$WORK/rotated_db.key" -out "$WORK/rotated_db.crt" 2>/dev/null
python3 "$ROOT/scripts/lib/uefi_crypto.py" build-esl-x509 "$WORK/rotated_db.crt" "$WORK/rotated_db.esl"

# 2. Craft Replace (T1 = now+600), Rotation Append (T2 = now+900), and Stale Replay (T0 = now).
"$ROOT/generate_auth_update.sh" "$BTT_WORKSPACE/esp/db.esl" db --dynamic 600 >/dev/null
cp "$BTT_WORKSPACE/esp/update_target_db.auth" "$WORK/db_t1_replace.auth"

"$ROOT/sign_db_with_kek.sh" "$WORK/rotated_db.esl" db --append --dynamic 900 --out "$WORK/db_t2_append.auth" >/dev/null

"$ROOT/generate_auth_update.sh" "$BTT_WORKSPACE/esp/db.esl" db --dynamic 0 >/dev/null
cp "$BTT_WORKSPACE/esp/update_target_db.auth" "$WORK/db_t0_stale_replay.auth"

# 3. Generate PKCS#7 and ESL payload tampering specimens from T2.
"$ROOT/simulate_integrity_violation.sh" "$WORK/db_t2_append.auth" "$WORK/db_tampered_pkcs7.auth" --region pkcs7 >/dev/null
"$ROOT/simulate_integrity_violation.sh" "$WORK/db_t2_append.auth" "$WORK/db_tampered_payload.auth" --region payload >/dev/null

# 4. Verify legitimate packets pass against KEK.crt, while wrong-signer (PK.crt) & tampered fail!
"$ROOT/verify_signatures.sh" auth "$WORK/db_t1_replace.auth" db "$BTT_WORKSPACE/certs/KEK.crt" >/dev/null
"$ROOT/verify_signatures.sh" auth "$WORK/db_t2_append.auth" db "$BTT_WORKSPACE/certs/KEK.crt" --append >/dev/null
"$ROOT/verify_signatures.sh" auth "$WORK/db_t0_stale_replay.auth" db "$BTT_WORKSPACE/certs/KEK.crt" >/dev/null

if "$ROOT/verify_signatures.sh" auth "$WORK/db_t1_replace.auth" db "$BTT_WORKSPACE/certs/PK.crt" >/dev/null 2>&1; then
    echo "[-] ERROR: wrong signer cert PK.crt was unexpectedly accepted!" >&2
    exit 1
fi
if "$ROOT/verify_signatures.sh" auth "$WORK/db_tampered_pkcs7.auth" db "$BTT_WORKSPACE/certs/KEK.crt" --append >/dev/null 2>&1; then
    echo "[-] ERROR: PKCS#7 tampered packet unexpectedly verified!" >&2
    exit 1
fi
if "$ROOT/verify_signatures.sh" auth "$WORK/db_tampered_payload.auth" db "$BTT_WORKSPACE/certs/KEK.crt" --append >/dev/null 2>&1; then
    echo "[-] ERROR: payload tampered packet unexpectedly verified!" >&2
    exit 1
fi
echo "[+] Cryptographic checks passed: KEK valid, wrong-signer (-nointern) rejected, PKCS#7 & payload tamper rejected."

# 5. Offline-enroll PK/KEK/db with dynamic timestamp and inspect hidden NVRAM timestamps.
"$ROOT/enroll_ovmf_vars.sh" --from-dir "$BTT_WORKSPACE/esp" --dynamic --reset-vars >/dev/null
"$ROOT/verify_signatures.sh" vars-timestamps "$BTT_WORKSPACE/ovmf/VARS.fd" --json > "$WORK/vars_ts.json"
python3 - "$WORK/vars_ts.json" <<'PY'
import json, sys
rows = json.loads(open(sys.argv[1]).read())
names = {r["name"]: r for r in rows}
for k in ("PK", "KEK", "db"):
    assert k in names, f"missing {k}"
    assert not names[k]["timestamp"].startswith("0000-00-00"), f"zero timestamp on {k}"
print(f"[+] Internal NVRAM anti-replay timestamps verified: db={names['db']['timestamp']}")
PY

if [ "$LIVE" -eq 1 ]; then
    echo "[*] --live requested: testing live OVMF Auth2 rotation (T2), stale replay (T0 < T1), and tamper rejection..."
    AUTHSET="$WORK/BttAuthSet.efi"
    "$ROOT/tests/efi/build_btt_authset.sh" "$AUTHSET" >/dev/null
    "$ROOT/sign_custom_winboot.sh" "$AUTHSET" >/dev/null
    mkdir -p "$BTT_WORKSPACE/esp/EFI/BOOT"
    cp "$BTT_WORKSPACE/esp/winboot_signed.efi" "$BTT_WORKSPACE/esp/EFI/BOOT/BOOTX64.EFI"
    cp "$WORK/db_t1_replace.auth" "$BTT_WORKSPACE/esp/db_t1.auth"
    cp "$WORK/db_t2_append.auth" "$BTT_WORKSPACE/esp/db_t2.auth"
    cp "$WORK/db_t0_stale_replay.auth" "$BTT_WORKSPACE/esp/db_t0.auth"
    cp "$WORK/db_tampered_pkcs7.auth" "$BTT_WORKSPACE/esp/db_bad.auth"

    # Re-enroll PK/KEK/db using static past timestamp (2026-10-04) so T1 (now+600) > enrolled,
    # T2 (now+900) > T1 (rotation append), and T0 (now) < T1 (stale replay -> EFI_SECURITY_VIOLATION).
    "$ROOT/enroll_ovmf_vars.sh" --from-dir "$BTT_WORKSPACE/esp" --static --reset-vars >/dev/null

    cat > "$BTT_WORKSPACE/esp/cmds.txt" <<'EOF'
DUMP SecureBoot
SET db db_t1.auth
APPEND db db_t2.auth
SET db db_t0.auth
APPEND db db_bad.auth
EOF
    SERIAL_LOG="$WORK/lab09_live.log"
    "$ROOT/run_qemu.sh" --no-tpm --nographic --serial-log "$SERIAL_LOG" >/dev/null 2>&1 &
    QPID=$!
    for _ in $(seq 1 60); do
        if [ -f "$SERIAL_LOG" ] && grep -q "BTT_AUTHSET_DONE" "$SERIAL_LOG" 2>/dev/null; then
            break
        fi
        if ! kill -0 "$QPID" 2>/dev/null; then
            break
        fi
        sleep 1
    done
    kill "$QPID" 2>/dev/null || true
    wait "$QPID" 2>/dev/null || true
    python3 - "$SERIAL_LOG" <<'PY'
import re, sys
txt = open(sys.argv[1], errors="replace").read()
for line in txt.splitlines():
    if any(tok in line for tok in ("BdsDxe:", "BTT_")):
        print("  " + line.strip())
assert "BTT_AUTHSET_DONE" in txt, "BttAuthSet did not complete"
assert "BTT_DUMP SecureBoot size=1 0x00000000 data=01" in txt, "Expected SecureBoot=1 in User Mode"
assert re.search(r"BTT_STATUS SET db db_t1\.auth 0x0+\b", txt), "T1 replace should succeed"
assert re.search(r"BTT_STATUS APPEND db db_t2\.auth 0x0+\b", txt), "T2 append rotation should succeed"
assert re.search(r"BTT_STATUS SET db db_t0\.auth 0x800000000000001a\b", txt, re.I), "T0 stale replay MUST return EFI_SECURITY_VIOLATION"
assert re.search(r"BTT_STATUS APPEND db db_bad\.auth 0x800000000000001a\b", txt, re.I), "tampered PKCS#7 MUST return EFI_SECURITY_VIOLATION"
print("[+] LIVE OVMF PROOF: T1 Replace=OK, T2 Append Rotation=OK, T0 Stale Replay=EFI_SECURITY_VIOLATION, Tampered PKCS#7=EFI_SECURITY_VIOLATION!")
PY
fi

echo "[+] Lab 09 PASSED."
