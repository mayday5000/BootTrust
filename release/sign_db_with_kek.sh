#!/usr/bin/env bash
# BootTrust Toolkit — sign_db_with_kek.sh
# Wraps an existing .esl (default $BTT_WORKSPACE/esp/db.esl) in a KEK-signed
# EFI_VARIABLE_AUTHENTICATION_2 (.auth) envelope for User Mode db or dbx updates.
# Supports both Replace (0x27, default) and Append (0x67, --append), plus static
# or dynamic UTC timestamps.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
# shellcheck source=scripts/lib/auth2.sh
source "$ROOT/scripts/lib/auth2.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
ESL_FILE="${BTT_WORKSPACE}/esp/db.esl"
TARGET_VAR="db"
APPEND_MODE=0
OP_MODE="--static"
TIME_MODIFIER=0
OUT_OVERRIDE=""

PrintHelp() {
    cat <<EOF
Usage: $0 [path_to.esl] [db|dbx] [--append] [--static|--dynamic [OFFSET]] [--out PATH] [-h|--help]

Wraps an existing EFI Signature List (.esl) in a KEK-signed
EFI_VARIABLE_AUTHENTICATION_2 (.auth) envelope for User Mode updates.

Arguments:
  path_to.esl          Default: \$BTT_WORKSPACE/esp/db.esl
  db|dbx               Target variable (default: db)

Options:
  --append             Sign with EFI_VARIABLE_APPEND_WRITE (0x67 instead of 0x27)
                       so firmware appends entries instead of replacing the entire DB.
  --static             Static laboratory EFI_TIME: 2026-10-04 23:30:00 UTC (default).
  --dynamic [OFFSET]   Host UTC clock plus optional signed second offset.
  --out PATH           Override output .auth path.
  -h, --help           Show this help and exit 0.

Environment:
  BTT_WORKSPACE        Workspace root (default: ./workspace)

Reads:
  [path_to.esl], \$BTT_WORKSPACE/certs/KEK.{crt,key}

Writes:
  \$BTT_WORKSPACE/esp/update_<var>_secured.auth (or --out PATH)

Exit codes:
  0  Signed .auth file created (or --help)
  1  Invalid arguments or missing ESL/KEK files
  2  Required host tool missing (openssl, python3)
EOF
}

POSITIONAL=()
while [ $# -gt 0 ]; do
    case "$1" in
        --append)  APPEND_MODE=1; shift ;;
        --static)  OP_MODE="--static"; shift ;;
        --dynamic)
            OP_MODE="--dynamic"
            if [ $# -ge 2 ] && [[ "${2:-}" =~ ^[+-]?[0-9]+$ ]]; then
                TIME_MODIFIER="$2"
                shift 2
            else
                shift
            fi
            ;;
        --out)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] Error: --out requires a path." >&2
                exit 1
            fi
            OUT_OVERRIDE="$2"
            shift 2
            ;;
        -h|--help) PrintHelp; exit 0 ;;
        -*)
            if [[ "$1" =~ ^-[0-9]+$ ]]; then
                TIME_MODIFIER="$1"
                OP_MODE="--dynamic"
                shift
            else
                echo "[-] Unknown argument: $1" >&2
                PrintHelp >&2
                exit 1
            fi
            ;;
        *)
            if [[ "$1" =~ ^\+[0-9]+$ ]]; then
                TIME_MODIFIER="$1"
                OP_MODE="--dynamic"
            else
                POSITIONAL+=("$1")
            fi
            shift
            ;;
    esac
done

if [ "${#POSITIONAL[@]}" -gt 2 ]; then
    echo "[-] Error: expected at most two positional arguments ([path_to.esl] [db|dbx])." >&2
    PrintHelp >&2
    exit 1
fi
if [ "${#POSITIONAL[@]}" -ge 1 ]; then ESL_FILE="${POSITIONAL[0]}"; fi
if [ "${#POSITIONAL[@]}" -ge 2 ]; then TARGET_VAR="${POSITIONAL[1]}"; fi

if [ "$TARGET_VAR" != "db" ] && [ "$TARGET_VAR" != "dbx" ]; then
    echo "[-] Error: target variable must be db or dbx (got '$TARGET_VAR')." >&2
    exit 1
fi

btt_require_cmds openssl python3
btt_print_banner 17 "KEK-Signed db/dbx Auth2 Envelope Builder"

CERTS_DIR="${BTT_WORKSPACE}/certs"
ESP_DIR="${BTT_WORKSPACE}/esp"
SIGN_CRT="${CERTS_DIR}/KEK.crt"
SIGN_KEY="${CERTS_DIR}/KEK.key"

if [ ! -f "$SIGN_KEY" ] || [ ! -f "$SIGN_CRT" ]; then
    echo "[-] Error: KEK keypair missing in ${CERTS_DIR}. Run ./setup_certs.sh first." >&2
    exit 1
fi
if [ ! -f "$ESL_FILE" ]; then
    echo "[-] Error: ESL file not found: $ESL_FILE" >&2
    exit 1
fi

ESL_ABS="$(readlink -f "$ESL_FILE")"
ATTRS_HEX="$AUTH2_ATTRS_REPLACE_HEX"
ATTRS_LABEL="REPLACE (0x27)"
if [ "$APPEND_MODE" -eq 1 ]; then
    ATTRS_HEX="$AUTH2_ATTRS_APPEND_HEX"
    ATTRS_LABEL="APPEND (0x67, EFI_VARIABLE_APPEND_WRITE)"
fi

mkdir -p "$ESP_DIR"
TMP_WORK="$(mktemp -d "${CERTS_DIR}/.kek_auth.XXXXXX")"
cleanup() {
    rm -rf "$TMP_WORK"
}
trap cleanup EXIT

echo "========================================================================="
echo "[+] BootTrust Toolkit: KEK-Signed Auth2 Builder (${TARGET_VAR}, ${ATTRS_LABEL})"
echo "========================================================================="

if [ "$TARGET_VAR" = "db" ]; then
    printf 'd\0b\0' > "${TMP_WORK}/varname.bin"
else
    printf 'd\0b\0x\0' > "${TMP_WORK}/varname.bin"
fi

if [ "$OP_MODE" = "--static" ]; then
    auth2_write_static_timestamp "${TMP_WORK}/timestamp.bin"
else
    TARGET_EPOCH=$(( $(date +%s) + TIME_MODIFIER ))
    auth2_write_epoch_timestamp "$TARGET_EPOCH" "${TMP_WORK}/timestamp.bin"
fi

OUT_PATH="${OUT_OVERRIDE:-${ESP_DIR}/update_${TARGET_VAR}_secured.auth}"
auth2_wrap_auth "$TMP_WORK" "${TMP_WORK}/varname.bin" "$AUTH2_IMAGE_SECURITY_GUID_HEX" \
    "${TMP_WORK}/timestamp.bin" "$ESL_ABS" \
    "$SIGN_CRT" "$SIGN_KEY" "$OUT_PATH" "$ATTRS_HEX"

echo "[+] Signed .auth written: $OUT_PATH"
echo "[*] Apply via SecureManagerApp.efi Option [2] (${ATTRS_LABEL})."
