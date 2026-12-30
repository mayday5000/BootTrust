#!/usr/bin/env bash
# BootTrust Toolkit — cosign_application.sh
# Appends a second independent Authenticode signature to an already-signed EFI
# binary via pesign -s without stripping the existing signature trailer.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
INPUT_EXE="${BTT_WORKSPACE}/esp/winboot_signed.efi"
OUTPUT_EXE="${BTT_WORKSPACE}/esp/winboot_cosigned.efi"

PrintHelp() {
    cat <<EOF
Usage: $0 [input_signed.efi] [output_cosigned.efi] [-h|--help]

Appends a second independent Authenticode signer onto an already-signed UEFI
binary using pesign -s without removing the first signature.

Arguments:
  input_signed.efi     Default: \$BTT_WORKSPACE/esp/winboot_signed.efi
  output_cosigned.efi  Default: \$BTT_WORKSPACE/esp/winboot_cosigned.efi

Environment:
  BTT_WORKSPACE        Workspace root (default: ./workspace)

Writes:
  \$BTT_WORKSPACE/certs/secondary/vendor2.{key,crt}  (created once if absent, key 0600)
  <output_cosigned.efi>

Exit codes:
  0  Co-signed binary created (or --help)
  1  Unknown flag, missing input, or signing error
  2  Required host tool missing (openssl, certutil, pk12util, pesign, sbverify)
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

if [ "${#POSITIONAL[@]}" -gt 2 ]; then
    echo "[-] Error: expected at most two positional arguments." >&2
    PrintHelp >&2
    exit 1
fi
if [ "${#POSITIONAL[@]}" -ge 1 ]; then INPUT_EXE="${POSITIONAL[0]}"; fi
if [ "${#POSITIONAL[@]}" -ge 2 ]; then OUTPUT_EXE="${POSITIONAL[1]}"; fi

btt_require_cmds openssl certutil pk12util pesign sbverify

if [ ! -f "$INPUT_EXE" ]; then
    echo "[-] Error: base signed executable missing: $INPUT_EXE" >&2
    echo "    Run ./sign_custom_winboot.sh first." >&2
    exit 1
fi

SEC_DIR="${BTT_WORKSPACE}/certs/secondary"
mkdir -p "$SEC_DIR" "$(dirname "$OUTPUT_EXE")"
chmod 700 "$SEC_DIR"

if [ ! -f "${SEC_DIR}/vendor2.key" ] || [ ! -f "${SEC_DIR}/vendor2.crt" ]; then
    echo "[*] Generating secondary independent co-signer keypair..."
    (
        umask 077
        openssl genrsa -out "${SEC_DIR}/vendor2.key" 2048 2>/dev/null
    )
    chmod 600 "${SEC_DIR}/vendor2.key"
    openssl req -new -x509 -sha256 \
        -key "${SEC_DIR}/vendor2.key" \
        -out "${SEC_DIR}/vendor2.crt" \
        -days 365 \
        -subj "/CN=Secondary Independent Co-Signer Authority/"
fi

NSS_DIR="$(mktemp -d "${SEC_DIR}/.nss_cosign.XXXXXX")"
chmod 700 "$NSS_DIR"
cleanup() {
    rm -rf "$NSS_DIR"
}
trap cleanup EXIT

btt_print_banner 22 "PE/COFF Secondary Vendor Co-Signer"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Multi-Signature Co-Signing (pesign -s)"
echo "========================================================================="

certutil -N -d "sql:${NSS_DIR}" --empty-password
(
    umask 077
    openssl pkcs12 -export \
        -out "${NSS_DIR}/vendor2.p12" \
        -inkey "${SEC_DIR}/vendor2.key" \
        -in "${SEC_DIR}/vendor2.crt" \
        -name "CoSignerKey" \
        -passout pass:
)
pk12util -i "${NSS_DIR}/vendor2.p12" -d "sql:${NSS_DIR}" -W ""

rm -f "$OUTPUT_EXE"
pesign -n "sql:${NSS_DIR}" \
       -c "CoSignerKey" \
       -s \
       -i "$INPUT_EXE" \
       -o "$OUTPUT_EXE"

echo "[+] Co-signed binary written: $OUTPUT_EXE"
sbverify --list "$OUTPUT_EXE" || true
