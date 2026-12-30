#!/usr/bin/env bash
# BootTrust Toolkit — extract_certs_to_esl.sh
# Unwraps a detached PKCS#7 (.p7b) container, splits EVERY certificate in the
# chain (not just the first), and compiles all certificates into a combined
# EFI Signature List (.esl).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
CRYPTO_PY="$ROOT/scripts/lib/uefi_crypto.py"
P7B_FILE="${BTT_WORKSPACE}/certs/extracted/ms_winboot_signature.p7b"

PrintHelp() {
    cat <<EOF
Usage: $0 [path_to_signature.p7b] [-h|--help]

Extracts every X.509 certificate from a detached PKCS#7 (.p7b) signature file
and compiles all extracted certificates into a concatenated EFI Signature List
(.esl) so no certificate in a multi-cert chain is dropped.

Arguments:
  path_to_signature.p7b  Input PKCS#7 DER blob
                         (default: \$BTT_WORKSPACE/certs/extracted/ms_winboot_signature.p7b)

Environment:
  BTT_WORKSPACE          Workspace root (default: ./workspace)

Writes:
  \$BTT_WORKSPACE/certs/extracted/extracted_ms_db.crt  (PEM bundle of all certs)
  \$BTT_WORKSPACE/certs/extracted/extracted_ms_db.esl  (host copy)
  \$BTT_WORKSPACE/esp/extracted_ms_db.esl              (guest-visible FS0: copy)

Exit codes:
  0  Certificates extracted and ESL compiled (or --help)
  1  Unknown flag, missing input, or OpenSSL/ESL failure
  2  Required host tool missing (openssl, python3)
EOF
}

POSITIONAL=()
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) PrintHelp; exit 0 ;;
        -*)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
        *) POSITIONAL+=("$1"); shift ;;
    esac
done

if [ "${#POSITIONAL[@]}" -gt 1 ]; then
    echo "[-] Error: expected at most one input path." >&2
    PrintHelp >&2
    exit 1
fi
if [ "${#POSITIONAL[@]}" -eq 1 ]; then
    P7B_FILE="${POSITIONAL[0]}"
fi

btt_require_cmds openssl python3

if [ ! -f "$P7B_FILE" ]; then
    echo "[-] Error: PKCS#7 signature file not found: $P7B_FILE" >&2
    echo "    Run ./extract_ms_certs.sh first to detach the .p7b blob." >&2
    exit 1
fi

OUT_DIR="${BTT_WORKSPACE}/certs/extracted"
ESP_DIR="${BTT_WORKSPACE}/esp"
mkdir -p "$OUT_DIR" "$ESP_DIR"

OUT_CRT="${OUT_DIR}/extracted_ms_db.crt"
OUT_ESL="${OUT_DIR}/extracted_ms_db.esl"
ESP_ESL="${ESP_DIR}/extracted_ms_db.esl"

TMP_SPLIT="$(mktemp -d "${OUT_DIR}/.p7b_split.XXXXXX")"
cleanup() {
    rm -rf "$TMP_SPLIT"
}
trap cleanup EXIT

btt_print_banner 42 "PKCS#7 Certificate Chain to ESL Converter"
echo "========================================================================="
echo "[+] BootTrust Toolkit: PKCS#7 Chain -> Multi-Cert ESL Compiler"
echo "========================================================================="

openssl pkcs7 -inform DER -in "$P7B_FILE" -print_certs -out "$OUT_CRT"

mapfile -t CERT_FILES < <(python3 "$CRYPTO_PY" split-pem "$OUT_CRT" "$TMP_SPLIT")
echo "[*] Extracted ${#CERT_FILES[@]} X.509 certificate(s) from $(basename "$P7B_FILE")."

: > "$OUT_ESL"
if command -v cert-to-efi-sig-list >/dev/null 2>&1 && command -v uuidgen >/dev/null 2>&1; then
    OWNER_UUID="$(uuidgen)"
    idx=0
    for pem in "${CERT_FILES[@]}"; do
        idx=$((idx + 1))
        part_esl="${TMP_SPLIT}/part_${idx}.esl"
        cert-to-efi-sig-list -g "$OWNER_UUID" "$pem" "$part_esl"
        cat "$part_esl" >> "$OUT_ESL"
    done
else
    python3 "$CRYPTO_PY" build-esl-x509 "$OUT_CRT" "$OUT_ESL"
fi

cp -f "$OUT_ESL" "$ESP_ESL"

echo "[+] PEM bundle  : $OUT_CRT"
echo "[+] Host ESL    : $OUT_ESL"
echo "[+] Guest ESL   : $ESP_ESL"
echo "[*] Enroll $ESP_ESL via SecureManagerApp.efi Option [1] (Setup Mode) or Option [2] (after sign_db_with_kek.sh)."
