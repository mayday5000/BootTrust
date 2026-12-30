#!/usr/bin/env bash
# BootTrust Toolkit — download_windows_iso.sh
# Downloads a vanilla Windows 10 or Windows 11 evaluation ISO from a user-supplied
# direct HTTPS URL into the repository root (or --output PATH).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

PrintHelp() {
    cat <<EOF
Usage: $0 --win10|--win11 --url <https://...> [--output PATH] [-h|--help]

Downloads a vanilla Windows evaluation ISO from an explicit direct URL.
This script does NOT call Microsoft REST endpoints and refuses placeholder URLs.

Required options:
  --win10              Default output filename: ./windows10_vanilla.iso
  --win11              Default output filename: ./windows11_vanilla.iso
  --url <https://...>  Direct HTTPS download URL for the evaluation ISO.

Optional:
  --output PATH        Override output ISO path.
  -h, --help           Show this help and exit 0.

Reads:   Remote ISO URL via curl -fSL
Writes:  ./windows10_vanilla.iso or ./windows11_vanilla.iso (or --output PATH)

Exit codes:
  0  ISO downloaded and sanity-checked (or --help)
  1  Missing/invalid arguments, placeholder URL, HTTP error, or HTML response
  2  Required host tool missing (curl)
EOF
}

URL_OVERRIDE=""
TARGET=""
OUT_OVERRIDE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --win10) TARGET="win10"; shift ;;
        --win11) TARGET="win11"; shift ;;
        --url)
            if [ $# -lt 2 ] || [ -z "${2:-}" ] || [[ "${2:-}" == -* ]]; then
                echo "[-] Error: --url requires an HTTPS URL argument." >&2
                exit 1
            fi
            URL_OVERRIDE="$2"
            shift 2
            ;;
        --output)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] Error: --output requires a file path." >&2
                exit 1
            fi
            OUT_OVERRIDE="$2"
            shift 2
            ;;
        -h|--help)
            PrintHelp
            exit 0
            ;;
        *)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
    esac
done

if [ -z "$TARGET" ] && [ -z "$OUT_OVERRIDE" ]; then
    echo "[-] Error: specify --win10 or --win11 (or --output PATH)." >&2
    PrintHelp >&2
    exit 1
fi

if [ -z "$URL_OVERRIDE" ]; then
    echo "[-] Error: --url <https://...> is required." >&2
    echo "    Obtain a direct evaluation ISO link from Microsoft Evaluation Center" >&2
    echo "    or your internal mirror, then re-run with --url <URL>." >&2
    exit 1
fi

case "$URL_OVERRIDE" in
    https://microsoft.com|https://microsoft.com/|http://microsoft.com|http://microsoft.com/*|*example.invalid*)
        echo "[-] Error: refusing placeholder URL '$URL_OVERRIDE'." >&2
        echo "    Supply a real direct ISO download URL via --url." >&2
        exit 1
        ;;
    http://*|https://*) ;;
    *)
        echo "[-] Error: --url must begin with https:// or http:// (got '$URL_OVERRIDE')." >&2
        exit 1
        ;;
esac

btt_require_cmds curl
btt_print_banner 40 "Windows ISO Downloader"

if [ -n "$OUT_OVERRIDE" ]; then
    OUT_NAME="$OUT_OVERRIDE"
elif [ "$TARGET" = "win10" ]; then
    OUT_NAME="$ROOT/windows10_vanilla.iso"
else
    OUT_NAME="$ROOT/windows11_vanilla.iso"
fi

mkdir -p "$(dirname "$OUT_NAME")"
PART_FILE="${OUT_NAME}.part"
cleanup() {
    rm -f "$PART_FILE"
}
trap cleanup EXIT

echo "[*] Downloading evaluation ISO..."
echo "[*] URL    : $URL_OVERRIDE"
echo "[*] Output : $OUT_NAME"

curl -fSL --progress-bar -o "$PART_FILE" "$URL_OVERRIDE"

if [ ! -s "$PART_FILE" ]; then
    echo "[-] Error: downloaded file is empty." >&2
    exit 1
fi

# Reject obvious HTML landing pages accidentally saved as .iso files.
HEAD_SAMPLE="$(head -c 512 "$PART_FILE" | tr '[:upper:]' '[:lower:]' | tr -cd '[:print:]')"
case "$HEAD_SAMPLE" in
    *'<!doctype html'*|*'<html'*)
        echo "[-] Error: server returned an HTML document instead of an ISO image." >&2
        echo "    Verify that --url points to a direct ISO download link." >&2
        exit 1
        ;;
esac

mv -f "$PART_FILE" "$OUT_NAME"
trap - EXIT
echo "[+] Download complete: $OUT_NAME"
