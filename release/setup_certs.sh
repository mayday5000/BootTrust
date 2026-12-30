#!/usr/bin/env bash
# BootTrust Toolkit — setup_certs.sh
# Generates the laboratory PK, KEK, and db RSA-2048 keypairs (host-only, 0600)
# under $BTT_WORKSPACE/certs/ and exports public EFI Signature Lists (.esl) into
# $BTT_WORKSPACE/esp/ (the guest-visible FS0: staging directory).
# Refuses to overwrite existing private keys unless --force is passed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
FORCE=0

PrintHelp() {
    cat <<EOF
Usage: $0 [--force] [-h|--help]

Generates the laboratory Platform Key (PK), Key Exchange Key (KEK), and
Authorized Database signer (db) RSA-2048 keypairs and packages each public
certificate into an EFI Signature List (.esl).

Safety:
  Refuses to overwrite existing PK.key, KEK.key, or db.key unless --force is
  passed. Regenerating keys breaks signing for any OVMF VARS store enrolled
  with the previous keys.

Options:
  --force         Overwrite existing keys and regenerate PK, KEK, and db.
  -h, --help      Show this help and exit 0 (never modifies files).

Environment:
  BTT_WORKSPACE   Workspace root (default: ./workspace)

Writes (host-only, never mounted into guest):
  \$BTT_WORKSPACE/certs/{PK,KEK,db}.key   (mode 0600)
  \$BTT_WORKSPACE/certs/{PK,KEK,db}.crt   (public X.509 PEM)

Writes (guest-visible FS0: staging):
  \$BTT_WORKSPACE/esp/{PK,KEK,db}.esl

Exit codes:
  0  Keys and ESLs created (or --help)
  1  Unknown argument, existing keys without --force, or OpenSSL/ESL error
  2  Required host tool missing (openssl, python3)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --force) FORCE=1; shift ;;
        -h|--help) PrintHelp; exit 0 ;;
        *)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
    esac
done

btt_require_cmds openssl python3

CERTS_DIR="${BTT_WORKSPACE}/certs"
ESP_DIR="${BTT_WORKSPACE}/esp"

if [ "$FORCE" -eq 0 ]; then
    for k in PK.key KEK.key db.key; do
        if [ -f "${CERTS_DIR}/${k}" ]; then
            echo "[-] Refusing to overwrite existing private key: ${CERTS_DIR}/${k}" >&2
            echo "    Regenerating keys invalidates enrollments in existing OVMF VARS stores." >&2
            echo "    Re-run with --force to replace the lab PKI." >&2
            exit 1
        fi
    done
fi

btt_print_banner 44 "Laboratory PKI & ESL Setup"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Laboratory PKI & ESL Setup"
echo "========================================================================="

mkdir -p "$CERTS_DIR" "$ESP_DIR"
chmod 700 "$CERTS_DIR"

generate_keypair() {
    local name="$1" subject="$2"
    echo "[*] Generating ${name} RSA-2048 keypair..."
    (
        umask 077
        openssl genrsa -out "${CERTS_DIR}/${name}.key" 2048 2>/dev/null
    )
    chmod 600 "${CERTS_DIR}/${name}.key"
    openssl req -new -x509 -sha256 \
        -key "${CERTS_DIR}/${name}.key" \
        -out "${CERTS_DIR}/${name}.crt" \
        -days 365 \
        -subj "$subject"
}

generate_keypair PK  "/CN=BootTrust Toolkit Lab Platform Key (PK)/"
generate_keypair KEK "/CN=BootTrust Toolkit Lab Key Exchange Key (KEK)/"
generate_keypair db  "/CN=BootTrust Toolkit Lab Authorized Signer (db)/"

build_esl() {
    local name="$1"
    local crt="${CERTS_DIR}/${name}.crt"
    local out="${ESP_DIR}/${name}.esl"
    if command -v cert-to-efi-sig-list >/dev/null 2>&1 && command -v uuidgen >/dev/null 2>&1; then
        local owner_uuid
        owner_uuid="$(uuidgen)"
        echo "[*] Packaging ${name}.crt -> ${out} (cert-to-efi-sig-list, owner ${owner_uuid})"
        cert-to-efi-sig-list -g "$owner_uuid" "$crt" "$out"
    else
        echo "[*] Packaging ${name}.crt -> ${out} (scripts/lib/uefi_crypto.py)"
        python3 "$ROOT/scripts/lib/uefi_crypto.py" build-esl-x509 "$crt" "$out"
    fi
}

build_esl PK
build_esl KEK
build_esl db

echo ""
echo "[+] Lab PKI initialized cleanly."
echo "    Host-only private keys : ${CERTS_DIR}/{PK,KEK,db}.key (0600, never mounted in QEMU)"
echo "    Guest-visible ESLs     : ${ESP_DIR}/{PK,KEK,db}.esl"
