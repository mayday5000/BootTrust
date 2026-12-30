#!/usr/bin/env bash
# Lab 07: Authenticode parser differentials (CVE-2013-3900, dual-sign revocation, dbt boundary).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

PrintHelp() {
    cat <<EOF
Usage: $0 [-h|--help]

Lab 07: Generates and verifies CVE-2013-3900 WIN_CERTIFICATE padding probes,
dual-signed + single-signer dbx revocation packets, and EFI_CERT_X509_SHA256
TimeOfRevocation boundary ESLs via simulate_integrity_violation.sh --mode.
EOF
}

if [ $# -ge 1 ]; then
    case "$1" in
        -h|--help) PrintHelp; exit 0 ;;
        *) echo "[-] Unknown argument: $1" >&2; PrintHelp >&2; exit 1 ;;
    esac
fi

btt_require_cmds openssl python3 pesign certutil pk12util sbverify

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export BTT_WORKSPACE="$WORK/ws"

btt_print_banner 49 "Lab: Authenticode Parser Differentials"
echo "=== Lab 07: Authenticode & PE Parser Differentials ==="
"$ROOT/setup_certs.sh" >/dev/null
SAMPLE_EFI="$ROOT/release/uefi/SecureManagerApp.efi"

# 1. CVE-2013-3900 WIN_CERTIFICATE overlay padding probe.
"$ROOT/sign_custom_winboot.sh" "$SAMPLE_EFI" >/dev/null
cp -f "$BTT_WORKSPACE/esp/winboot_signed.efi" "$WORK/signed.efi"
"$ROOT/simulate_integrity_violation.sh" --mode pe-overlay-pad \
    --pe "$WORK/signed.efi" --out "$WORK/padded.efi" --pad-bytes 64
sbverify --cert "$BTT_WORKSPACE/certs/db.crt" "$WORK/padded.efi" >/dev/null
echo "[+] Confirmed: sbverify still accepts padded PE unless strict cert-padding enforcement is active."

# 2. Dual-signed PE + secondary signer dbx revocation.
"$ROOT/simulate_integrity_violation.sh" --mode dual-sign-revoked \
    --pe "$SAMPLE_EFI" --out "$WORK/dual"
"$ROOT/verify_signatures.sh" auth "$WORK/dual/revoke_secondary_dbx.auth" dbx "$BTT_WORKSPACE/certs/KEK.crt" --append >/dev/null

# 3. dbt / EFI_CERT_X509_SHA256 TimeOfRevocation boundary ESL.
"$ROOT/simulate_integrity_violation.sh" --mode dbt-revocation-boundary \
    --cert "$BTT_WORKSPACE/certs/db.crt" --out "$WORK/dbt_rev.esl" --revocation-time 2026-06-15
"$ROOT/verify_signatures.sh" esl "$WORK/dbt_rev.esl" | grep -q "EFI_CERT_X509_SHA256"

echo "[+] Lab 07 PASSED."
