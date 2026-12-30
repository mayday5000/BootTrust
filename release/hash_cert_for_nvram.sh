#!/usr/bin/env bash
# BootTrust Toolkit — hash_cert_for_nvram.sh
# Computes specification-accurate 32-byte UEFI SHA-256 digests:
#   - PE/COFF binaries (.efi/.exe/.dll): Authenticode SHA-256 (for EFI_CERT_SHA256_GUID)
#   - X.509 certs (.cer/.crt, PEM or DER): SHA-256(TBSCertificate) (for dbx EFI_CERT_X509_SHA256_GUID)
#   - EFI Signature Lists (.esl): parses headers properly (respecting SignatureHeaderSize)
#   - Other files: raw SHA-256 with a clear warning
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
CRYPTO_PY="$ROOT/scripts/lib/uefi_crypto.py"

PrintHelp() {
    cat <<EOF
Usage: $0 <path_to_file> [--type auto|pe|cert-tbs|esl|raw] [--out-bin PATH] [-h|--help]

Produces a 32-byte raw binary SHA-256 digest and hex file for UEFI Secure Boot
database workflows.

Input handling (auto-detected by default):
  PE/COFF (.efi/.exe)  Computes PE/COFF Authenticode SHA-256 (excludes CheckSum,
                       SECURITY DataDirectory, and certificate table). Suitable
                       for EFI_CERT_SHA256_GUID in db or dbx.
  .cer / .crt          Accepts both PEM and DER X.509 certificates. Computes
                       SHA-256(TBSCertificate) and also writes a spec-compliant
                       EFI_CERT_X509_SHA256_GUID ESL for dbx revocation.
                       (Note: UEFI db allowlisting requires full DER X.509 via
                       EFI_CERT_X509_GUID, not a certificate hash.)
  .esl                 Parses EFI_SIGNATURE_LIST headers (respecting
                       SignatureHeaderSize) and extracts/hashes the first entry.
  other                Hashes raw file bytes directly.

Environment:
  BTT_WORKSPACE        Workspace root (default: ./workspace)

Writes:
  \$BTT_WORKSPACE/certs/cert_fingerprint.bin  (32 raw bytes)
  \$BTT_WORKSPACE/certs/cert_fingerprint.hex  (64 ASCII hex chars)
  \$BTT_WORKSPACE/esp/cert_fingerprint.bin    (guest-visible copy for SecureManagerApp.efi)
  \$BTT_WORKSPACE/esp/cert_x509_sha256_dbx.esl (when input is a cert/X.509 ESL)

Exit codes:
  0  Fingerprint generated (or --help)
  1  Missing/invalid arguments or parse error
  2  Required host tool missing (python3)
EOF
}

if [ $# -ge 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    PrintHelp
    exit 0
fi

TARGET_FILE=""
FORCE_TYPE="auto"
OUT_BIN=""

while [ $# -gt 0 ]; do
    case "$1" in
        --type)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] Error: --type requires auto, pe, cert-tbs, esl, or raw." >&2
                exit 1
            fi
            FORCE_TYPE="$2"
            shift 2
            ;;
        --out-bin)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] Error: --out-bin requires a file path." >&2
                exit 1
            fi
            OUT_BIN="$2"
            shift 2
            ;;
        -h|--help) PrintHelp; exit 0 ;;
        -*)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
        *)
            if [ -n "$TARGET_FILE" ]; then
                echo "[-] Error: unexpected extra argument: $1" >&2
                PrintHelp >&2
                exit 1
            fi
            TARGET_FILE="$1"
            shift
            ;;
    esac
done

if [ -z "$TARGET_FILE" ]; then
    echo "[-] Error: input file path is required." >&2
    PrintHelp >&2
    exit 1
fi
if [ ! -f "$TARGET_FILE" ]; then
    echo "[-] Error: file not found: $TARGET_FILE" >&2
    exit 1
fi

btt_require_cmds python3
btt_print_banner 54 "UEFI Authenticode & X.509 TBS Hasher"

CERTS_DIR="${BTT_WORKSPACE}/certs"
ESP_DIR="${BTT_WORKSPACE}/esp"
mkdir -p "$CERTS_DIR" "$ESP_DIR"

EXT_LOWER="$(printf '%s' "${TARGET_FILE##*.}" | tr '[:upper:]' '[:lower:]')"
KIND="$FORCE_TYPE"
if [ "$KIND" = "auto" ]; then
    if [ "$EXT_LOWER" = "cer" ] || [ "$EXT_LOWER" = "crt" ]; then
        KIND="cert-tbs"
    elif [ "$EXT_LOWER" = "esl" ]; then
        KIND="esl"
    elif python3 "$CRYPTO_PY" is-pe "$TARGET_FILE"; then
        KIND="pe"
    else
        KIND="raw"
    fi
fi

HEX_HASH=""
IS_CERT_TBS=0

case "$KIND" in
    pe)
        HEX_HASH="$(python3 "$CRYPTO_PY" pe-hash "$TARGET_FILE")"
        echo "[+] PE/COFF Authenticode SHA-256 : $HEX_HASH"
        echo "[*] Suitable for EFI_CERT_SHA256_GUID (db or dbx)."
        ;;
    cert-tbs)
        HEX_HASH="$(python3 "$CRYPTO_PY" cert-tbs-hash "$TARGET_FILE")"
        IS_CERT_TBS=1
        echo "[+] X.509 TBSCertificate SHA-256 : $HEX_HASH"
        echo "[*] Suitable for dbx revocation via EFI_CERT_X509_SHA256_GUID."
        echo "    (For db allowlisting, enroll the full DER cert via EFI_CERT_X509_GUID.)"
        ;;
    esl)
        read -r esl_kind HEX_HASH < <(python3 "$CRYPTO_PY" esl-hash "$TARGET_FILE")
        echo "[+] Extracted ESL entry (${esl_kind}) SHA-256 : $HEX_HASH"
        if [ "$esl_kind" = "x509-tbs" ]; then
            IS_CERT_TBS=1
        fi
        ;;
    raw)
        HEX_HASH="$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$TARGET_FILE")"
        echo "[+] Raw file SHA-256 : $HEX_HASH"
        echo "[*] Note: non-PE raw hash; UEFI image hashing uses PE/COFF Authenticode digests."
        ;;
    *)
        echo "[-] Error: invalid --type '$KIND' (expected auto, pe, cert-tbs, esl, or raw)." >&2
        exit 1
        ;;
esac

BIN_HOST="${OUT_BIN:-${CERTS_DIR}/cert_fingerprint.bin}"
HEX_HOST="${BIN_HOST%.bin}.hex"
mkdir -p "$(dirname "$BIN_HOST")"

python3 -c 'import pathlib, sys; pathlib.Path(sys.argv[2]).write_bytes(bytes.fromhex(sys.argv[1]))' "$HEX_HASH" "$BIN_HOST"
printf '%s' "$HEX_HASH" > "$HEX_HOST"
cp -f "$BIN_HOST" "${ESP_DIR}/cert_fingerprint.bin"

echo "[+] 32-byte digest written:"
echo "    Host binary  : $BIN_HOST"
echo "    Host hex     : $HEX_HOST"
echo "    Guest binary : ${ESP_DIR}/cert_fingerprint.bin"

if [ "$IS_CERT_TBS" -eq 1 ]; then
    DBX_ESL="${ESP_DIR}/cert_x509_sha256_dbx.esl"
    python3 "$CRYPTO_PY" build-esl-x509-sha256 "$HEX_HASH" "$DBX_ESL"
    echo "    dbx X509_SHA256 ESL : $DBX_ESL"
fi
