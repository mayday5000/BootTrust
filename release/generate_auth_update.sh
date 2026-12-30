#!/usr/bin/env bash
# BootTrust Toolkit — generate_auth_update.sh
# Unified EFI_VARIABLE_AUTHENTICATION_2 (.auth) update builder.
# Correctly handles:
#   - Pre-built EFI Signature Lists (.esl) wrapped unchanged
#   - PE/COFF binaries (.efi/.exe/.dll) hashed via Authenticode SHA-256 -> EFI_CERT_SHA256_GUID
#   - X.509 certs (.cer/.crt, PEM or DER) -> EFI_CERT_X509_GUID (or EFI_CERT_X509_SHA256_GUID
#     over TBSCertificate when --cert-hash is passed for dbx)
#   - 32-byte raw digests -> EFI_CERT_SHA256_GUID (or EFI_CERT_X509_SHA256_GUID with --x509-sha256)
# Supports both Replace (0x27) and Append (0x67, --append) attribute modes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
# shellcheck source=scripts/lib/auth2.sh
source "$ROOT/scripts/lib/auth2.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
CRYPTO_PY="$ROOT/scripts/lib/uefi_crypto.py"

PrintHelp() {
    cat <<EOF
Usage: $0 <payload> <PK|KEK|db|dbx> [options]

Builds a signed UEFI EFI_VARIABLE_AUTHENTICATION_2 (.auth) update packet.

Payload types:
  .esl                  EFI Signature List, wrapped unchanged.
  .efi / PE binary      PE/COFF Authenticode SHA-256 computed (excluding CheckSum,
                        SECURITY DataDirectory, and certificate table) and wrapped
                        in EFI_CERT_SHA256_GUID.
  .cer / .crt           PEM or DER X.509 certificate. Wrapped as full DER
                        EFI_CERT_X509_GUID by default (required for PK/KEK/db).
                        With --cert-hash (dbx only), hashes TBSCertificate into
                        EFI_CERT_X509_SHA256_GUID (hash + TimeOfRevocation).
  32-byte hash file     Raw 32-byte SHA-256 digest wrapped in EFI_CERT_SHA256_GUID
                        (or EFI_CERT_X509_SHA256_GUID for dbx when --x509-sha256 is set).

Options:
  --static              Fixed baseline EFI_TIME: 2026-10-04 23:30:00 UTC (default).
  --dynamic [OFFSET]    Current host UTC clock plus optional signed second offset
                        (for example -7200 to test anti-replay rejection).
  --append              Sign with EFI_VARIABLE_APPEND_WRITE (attr 0x67 instead of 0x27).
                        Allowed for KEK, db, and dbx (forbidden by UEFI for PK).
  --cert-hash           For .cer/.crt targeting dbx: emit EFI_CERT_X509_SHA256_GUID
                        over TBSCertificate instead of embedding the full DER cert.
  --x509-sha256         For a 32-byte TBSCertificate hash file targeting dbx: emit
                        EFI_CERT_X509_SHA256_GUID instead of EFI_CERT_SHA256_GUID.
  --out PATH            Override output .auth path.
  -h, --help            Show this help and exit 0.

Environment:
  BTT_WORKSPACE         Workspace root (default: ./workspace)

Reads:
  <payload>, \$BTT_WORKSPACE/certs/{PK|KEK}.{crt,key}

Writes:
  \$BTT_WORKSPACE/esp/update_target_<var>.auth (or --out PATH)

Exit codes:
  0  Authenticated .auth packet created (or --help)
  1  Missing/invalid arguments, missing keys, or crypto error
  2  Required host tool missing (openssl, python3)
EOF
}

if [ $# -ge 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    PrintHelp
    exit 0
fi

if [ $# -lt 2 ]; then
    echo "[-] Error: <payload> and <PK|KEK|db|dbx> are required." >&2
    PrintHelp >&2
    exit 1
fi

PAYLOAD="$1"
TARGET_VAR="$2"
shift 2

OP_MODE="--static"
TIME_MODIFIER=0
APPEND_MODE=0
CERT_HASH_MODE=0
X509_SHA256_MODE=0
OUT_OVERRIDE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --static) OP_MODE="--static"; shift ;;
        --dynamic) OP_MODE="--dynamic"; shift ;;
        --append) APPEND_MODE=1; shift ;;
        --cert-hash) CERT_HASH_MODE=1; shift ;;
        --x509-sha256) X509_SHA256_MODE=1; shift ;;
        --out)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] Error: --out requires a file path." >&2
                exit 1
            fi
            OUT_OVERRIDE="$2"
            shift 2
            ;;
        -h|--help) PrintHelp; exit 0 ;;
        *)
            if [[ "$1" =~ ^[+-]?[0-9]+$ ]]; then
                TIME_MODIFIER="$1"
                OP_MODE="--dynamic"
                shift
            else
                echo "[-] Unknown argument: $1" >&2
                PrintHelp >&2
                exit 1
            fi
            ;;
    esac
done

if [ ! -f "$PAYLOAD" ]; then
    echo "[-] Error: payload not found: $PAYLOAD" >&2
    exit 1
fi
PAYLOAD="$(readlink -f "$PAYLOAD")"

case "$TARGET_VAR" in
    db|dbx|PK|KEK) ;;
    *)
        echo "[-] Error: target variable must be db, dbx, PK, or KEK (got '$TARGET_VAR')." >&2
        exit 1
        ;;
esac

if [ "$APPEND_MODE" -eq 1 ] && [ "$TARGET_VAR" = "PK" ]; then
    echo "[-] Error: UEFI forbids EFI_VARIABLE_APPEND_WRITE on PK." >&2
    exit 1
fi

if { [ "$CERT_HASH_MODE" -eq 1 ] || [ "$X509_SHA256_MODE" -eq 1 ]; } && [ "$TARGET_VAR" != "dbx" ]; then
    echo "[-] Error: EFI_CERT_X509_SHA256_GUID certificate-hash entries are valid only in dbx." >&2
    echo "    For db/KEK/PK allowlisting, enroll the full DER certificate (EFI_CERT_X509_GUID)." >&2
    exit 1
fi

btt_require_cmds openssl python3
btt_print_banner 16 "Auth2 Signed Variable Update Generator"

CERTS_DIR="${BTT_WORKSPACE}/certs"
ESP_DIR="${BTT_WORKSPACE}/esp"
if [ ! -d "$CERTS_DIR" ]; then
    echo "[-] Error: $CERTS_DIR not found. Run ./setup_certs.sh first." >&2
    exit 1
fi

SIGN_CRT="${CERTS_DIR}/KEK.crt"
SIGN_KEY="${CERTS_DIR}/KEK.key"
VAR_GUID="$AUTH2_IMAGE_SECURITY_GUID_HEX"

case "$TARGET_VAR" in
    PK|KEK)
        SIGN_CRT="${CERTS_DIR}/PK.crt"
        SIGN_KEY="${CERTS_DIR}/PK.key"
        VAR_GUID="$AUTH2_GLOBAL_VARIABLE_GUID_HEX"
        ;;
esac

if [ ! -f "$SIGN_KEY" ] || [ ! -f "$SIGN_CRT" ]; then
    echo "[-] Error: signing keypair missing ($SIGN_KEY). Run ./setup_certs.sh first." >&2
    exit 1
fi

ATTRS_HEX="$AUTH2_ATTRS_REPLACE_HEX"
ATTRS_LABEL="REPLACE (0x27)"
if [ "$APPEND_MODE" -eq 1 ]; then
    ATTRS_HEX="$AUTH2_ATTRS_APPEND_HEX"
    ATTRS_LABEL="APPEND (0x67, EFI_VARIABLE_APPEND_WRITE)"
fi

mkdir -p "$ESP_DIR"
TMP_WORK="$(mktemp -d "${CERTS_DIR}/.auth2_work.XXXXXX")"
cleanup() {
    rm -rf "$TMP_WORK"
}
trap cleanup EXIT

case "$TARGET_VAR" in
    db)  printf 'd\0b\0'     > "${TMP_WORK}/varname.bin" ;;
    dbx) printf 'd\0b\0x\0'  > "${TMP_WORK}/varname.bin" ;;
    PK)  printf 'P\0K\0'     > "${TMP_WORK}/varname.bin" ;;
    KEK) printf 'K\0E\0K\0'  > "${TMP_WORK}/varname.bin" ;;
esac

echo "[+] BootTrust Toolkit: EFI_VARIABLE_AUTHENTICATION_2 (.auth) Generator"
echo "[*] Input payload  : $PAYLOAD"
echo "[*] Target variable: $TARGET_VAR (${ATTRS_LABEL})"
echo "[*] Signer cert    : $(basename "$SIGN_CRT")"

PAYLOAD_SIZE=$(wc -c < "$PAYLOAD" | tr -d ' [:space:]')
EXT_LOWER="$(printf '%s' "${PAYLOAD##*.}" | tr '[:upper:]' '[:lower:]')"
ESL_TMP="${TMP_WORK}/payload.esl"

if [ "$EXT_LOWER" = "esl" ] || python3 "$CRYPTO_PY" is-esl "$PAYLOAD"; then
    cp "$PAYLOAD" "$ESL_TMP"
    echo "[*] Payload is an EFI Signature List (${PAYLOAD_SIZE} bytes); wrapping it unchanged."
elif [ "$EXT_LOWER" = "cer" ] || [ "$EXT_LOWER" = "crt" ]; then
    if [ "$CERT_HASH_MODE" -eq 1 ]; then
        TBS_HEX="$(python3 "$CRYPTO_PY" cert-tbs-hash "$PAYLOAD")"
        echo "[*] X.509 TBSCertificate SHA-256: $TBS_HEX"
        python3 "$CRYPTO_PY" build-esl-x509-sha256 "$TBS_HEX" "$ESL_TMP"
        echo "[*] Built EFI_CERT_X509_SHA256_GUID ESL for dbx certificate revocation."
    else
        python3 "$CRYPTO_PY" build-esl-x509 "$PAYLOAD" "$ESL_TMP"
        echo "[*] Built EFI_CERT_X509_GUID ESL from X.509 certificate."
    fi
elif [ "$PAYLOAD_SIZE" -eq 32 ]; then
    HEX32="$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).read_bytes().hex())' "$PAYLOAD")"
    if [ "$X509_SHA256_MODE" -eq 1 ]; then
        python3 "$CRYPTO_PY" build-esl-x509-sha256 "$HEX32" "$ESL_TMP"
        echo "[*] Wrapped 32-byte TBSCertificate hash as EFI_CERT_X509_SHA256_GUID ESL."
    else
        python3 "$CRYPTO_PY" build-esl-sha256 "$HEX32" "$ESL_TMP"
        echo "[*] Wrapped 32-byte digest as EFI_CERT_SHA256_GUID ESL."
    fi
elif python3 "$CRYPTO_PY" is-pe "$PAYLOAD"; then
    AUTH_HASH="$(python3 "$CRYPTO_PY" pe-hash "$PAYLOAD")"
    echo "[*] Computed PE/COFF Authenticode SHA-256: $AUTH_HASH"
    python3 "$CRYPTO_PY" build-esl-sha256 "$AUTH_HASH" "$ESL_TMP"
    echo "[*] Built EFI_CERT_SHA256_GUID ESL from PE/COFF Authenticode digest."
else
    RAW_HASH="$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$PAYLOAD")"
    echo "[*] Note: input is not a PE/COFF binary; hashing raw bytes: $RAW_HASH"
    python3 "$CRYPTO_PY" build-esl-sha256 "$RAW_HASH" "$ESL_TMP"
fi

if [ "$OP_MODE" = "--static" ]; then
    echo "[*] EFI_TIME: 2026-10-04 23:30:00 UTC (static baseline)"
    auth2_write_static_timestamp "${TMP_WORK}/timestamp.bin"
else
    TARGET_EPOCH=$(( $(date +%s) + TIME_MODIFIER ))
    DISPLAY_UTC="$(python3 -c 'import datetime, sys; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))' "$TARGET_EPOCH")"
    echo "[*] EFI_TIME: ${DISPLAY_UTC} (dynamic, offset ${TIME_MODIFIER}s)"
    auth2_write_epoch_timestamp "$TARGET_EPOCH" "${TMP_WORK}/timestamp.bin"
fi

OUTPUT_AUTH="${OUT_OVERRIDE:-${ESP_DIR}/update_target_${TARGET_VAR}.auth}"
auth2_wrap_auth "$TMP_WORK" "${TMP_WORK}/varname.bin" "$VAR_GUID" \
    "${TMP_WORK}/timestamp.bin" "$ESL_TMP" \
    "$SIGN_CRT" "$SIGN_KEY" "$OUTPUT_AUTH" "$ATTRS_HEX"

echo ""
echo "[+] Authenticated packet written: $OUTPUT_AUTH"
if [ "$APPEND_MODE" -eq 1 ]; then
    echo "[*] Apply in SecureManagerApp.efi Option [2] using Append mode (0x67)."
else
    echo "[*] Apply in SecureManagerApp.efi Option [2] using Replace mode (0x27)."
    echo "    Note: Replace mode requires a strictly newer timestamp than any previously enrolled update."
fi
