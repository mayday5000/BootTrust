#!/usr/bin/env bash
# BootTrust Toolkit — sign_custom_winboot.sh
# Strips all existing Authenticode trailers from a copy of a UEFI loader
# (handling unsigned and dual-signed binaries cleanly) and signs it with the
# laboratory db key via pesign + NSS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
IN_EFI="${BTT_WORKSPACE}/esp/winboot.efi"

PrintHelp() {
    cat <<EOF
Usage: $0 [path_to_unsigned_or_vendor_efi] [-h|--help]

Copies a UEFI bootloader, strips all existing Authenticode signatures (safe
for unsigned, single-signed, and dual-signed binaries), and signs the copy
with the laboratory db keypair.

Arguments:
  path_to_efi      Input binary (default: \$BTT_WORKSPACE/esp/winboot.efi)

Environment:
  BTT_WORKSPACE    Workspace root (default: ./workspace)

Reads:
  [path_to_efi]
  \$BTT_WORKSPACE/certs/db.key
  \$BTT_WORKSPACE/certs/db.crt

Writes:
  \$BTT_WORKSPACE/esp/winboot_custom.efi   (stripped copy)
  \$BTT_WORKSPACE/esp/winboot_signed.efi   (signed with laboratory db key)

Exit codes:
  0  Custom-signed binary produced (or --help)
  1  Unknown flag, missing input/keys, or signing error
  2  Required host tool missing (sbattach, pesign, openssl, certutil, pk12util)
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
    IN_EFI="${POSITIONAL[0]}"
fi

btt_require_cmds sbattach pesign openssl certutil pk12util

CERTS_DIR="${BTT_WORKSPACE}/certs"
ESP_DIR="${BTT_WORKSPACE}/esp"

if [ ! -f "${CERTS_DIR}/db.key" ] || [ ! -f "${CERTS_DIR}/db.crt" ]; then
    echo "[-] Error: db keypair missing in ${CERTS_DIR}. Run ./setup_certs.sh first." >&2
    exit 1
fi
if [ ! -f "$IN_EFI" ]; then
    echo "[-] Error: target bootloader not found: $IN_EFI" >&2
    exit 1
fi

mkdir -p "$ESP_DIR"
CUSTOM_EFI="${ESP_DIR}/winboot_custom.efi"
SIGNED_EFI="${ESP_DIR}/winboot_signed.efi"

NSS_DIR="$(mktemp -d "${CERTS_DIR}/.nss_db.XXXXXX")"
chmod 700 "$NSS_DIR"
cleanup() {
    rm -rf "$NSS_DIR"
}
trap cleanup EXIT

btt_print_banner 48 "Custom PE/COFF Bootloader Signer"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Signing Custom UEFI Bootloader"
echo "========================================================================="

cp -f "$IN_EFI" "$CUSTOM_EFI"

# Strip every existing Authenticode signature cleanly without aborting if the
# binary is already unsigned or carries multiple co-signatures.
echo "[*] Removing existing Authenticode signature(s) from $(basename "$CUSTOM_EFI")..."
stripped=0
for _ in 1 2 3 4 5 6 7 8; do
    set +e
    rm_out="$(sbattach --remove "$CUSTOM_EFI" 2>&1)"
    rm_rc=$?
    set -e
    if [ "$rm_rc" -eq 0 ]; then
        stripped=$((stripped + 1))
        continue
    fi
    case "$rm_out" in
        *"No signature table"*|*"no signature"*)
            break
            ;;
        *)
            echo "[-] sbattach --remove failed: $rm_out" >&2
            exit "$rm_rc"
            ;;
    esac
done
echo "[*] Signatures stripped: $stripped"

echo "[*] Importing laboratory db keypair into temporary NSS database..."
certutil -N -d "sql:${NSS_DIR}" --empty-password
(
    umask 077
    openssl pkcs12 -export \
        -out "${NSS_DIR}/db.p12" \
        -inkey "${CERTS_DIR}/db.key" \
        -in "${CERTS_DIR}/db.crt" \
        -name "BootTrust Toolkit Lab DB Signer" \
        -passout pass:
)
pk12util -i "${NSS_DIR}/db.p12" -d "sql:${NSS_DIR}" -W ""

echo "[*] Signing $(basename "$CUSTOM_EFI") -> $(basename "$SIGNED_EFI")..."
rm -f "$SIGNED_EFI"
pesign -n "sql:${NSS_DIR}" \
       -c "BootTrust Toolkit Lab DB Signer" \
       -s \
       -i "$CUSTOM_EFI" \
       -o "$SIGNED_EFI"

echo "[+] Custom-signed UEFI loader ready: $SIGNED_EFI"
