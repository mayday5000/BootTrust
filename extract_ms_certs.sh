#!/usr/bin/env bash
# BootTrust Toolkit — extract_ms_certs.sh
# Detaches the embedded Authenticode PKCS#7 certificate table from a captured
# vendor UEFI bootloader without modifying the input binary.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
SRC="${BTT_WORKSPACE}/esp/winboot.efi"

PrintHelp() {
    cat <<EOF
Usage: $0 [path_to_winboot.efi] [-h|--help]

Non-destructively detaches the embedded Authenticode PKCS#7 signature table
from a vendor UEFI bootloader (for example efi/boot/bootx64.efi).

Arguments:
  path_to_winboot.efi  Optional path (default: \$BTT_WORKSPACE/esp/winboot.efi)

Environment:
  BTT_WORKSPACE        Workspace root (default: ./workspace)

Reads:
  [path_to_winboot.efi]

Writes:
  \$BTT_WORKSPACE/certs/extracted/ms_winboot_signature.p7b
  \$BTT_WORKSPACE/esp/ms_winboot_signature.p7b  (guest-visible copy for SignatureParserApp.efi)

Exit codes:
  0  Signature detached cleanly (or --help)
  1  Unknown flag, missing input file, or sbattach error
  2  Required host tool missing (sbattach / sbsigntool)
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
    SRC="${POSITIONAL[0]}"
fi

btt_require_cmds sbattach

if [ ! -f "$SRC" ]; then
    echo "[-] Error: bootloader not found at '$SRC'." >&2
    echo "    Extract efi/boot/bootx64.efi from the vanilla Windows ISO to '$SRC'." >&2
    exit 1
fi

OUT_HOST="${BTT_WORKSPACE}/certs/extracted/ms_winboot_signature.p7b"
OUT_ESP="${BTT_WORKSPACE}/esp/ms_winboot_signature.p7b"
mkdir -p "$(dirname "$OUT_HOST")" "$(dirname "$OUT_ESP")"

btt_print_banner 27 "PE Authenticode PKCS#7 Extractor"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Extracting PKCS#7 Signature from $(basename "$SRC")"
echo "========================================================================="

sbattach --detach "$OUT_HOST" "$SRC"
cp -f "$OUT_HOST" "$OUT_ESP"

echo "[+] Detached signature saved:"
echo "    Host copy  : $OUT_HOST"
echo "    Guest copy : $OUT_ESP"
echo "[*] Inspect on host with ./verify_signatures.sh p7b \"$OUT_HOST\""
echo "    or convert to ESL with ./extract_certs_to_esl.sh"
