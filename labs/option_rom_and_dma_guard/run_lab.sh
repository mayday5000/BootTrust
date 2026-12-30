#!/usr/bin/env bash
# Lab 06: PCI Option ROM + Intel VT-d IOMMU lab configuration and PCR 2 diff check.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

PrintHelp() {
    cat <<EOF
Usage: $0 [-h|--help]

Lab 06: Generates a minimal 512-byte PCI Option ROM header specimen (0x55 0xAA),
validates run_qemu.sh --option-rom --iommu --dry-run, and demonstrates multi-PCR
(PCR 2 + PCR 7) TCG event log diffing for Option ROM measurement changes.
EOF
}

if [ $# -ge 1 ]; then
    case "$1" in
        -h|--help) PrintHelp; exit 0 ;;
        *) echo "[-] Unknown argument: $1" >&2; PrintHelp >&2; exit 1 ;;
    esac
fi

btt_require_cmds python3 qemu-system-x86_64

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export BTT_WORKSPACE="$WORK/ws"
mkdir -p "$BTT_WORKSPACE/esp"

btt_print_banner 26 "Lab: PCI Option ROM & DMA Guard"
echo "=== Lab 06: PCI Option ROM & DMA Guard (PCR 2 + VT-d) ==="
# Create a minimal 512-byte PCI Option ROM header specimen (0x55 0xAA).
python3 - "$WORK/lab_optrom.rom" <<'PYEOF'
import pathlib, sys
buf = bytearray(512)
buf[0] = 0x55
buf[1] = 0xAA
buf[2] = 0x01  # 1 x 512B block
buf[24] = 0x1C # PCI data structure offset
buf[28:32] = b"PCIR"
pathlib.Path(sys.argv[1]).write_bytes(bytes(buf))
PYEOF

OUT="$("$ROOT/run_qemu.sh" --option-rom "$WORK/lab_optrom.rom" --iommu --nographic --dry-run)"
echo "$OUT" | grep -q "romfile=$WORK/lab_optrom.rom"
echo "$OUT" | grep -q "option-rom"
echo "[+] Verified QEMU --option-rom attachment and feature table:"
echo "$OUT" | grep -E "option-rom|iommu|tpm"

# Demonstrate PCR 2 delta detection via verify_signatures.sh pcr7-diff --pcrs 2,7.
python3 - "$WORK/before.pcr" "$WORK/after.pcr" <<'PYEOF'
import pathlib, sys
pathlib.Path(sys.argv[1]).write_text("sha256:\n  2 : 0x" + "11"*32 + "\n  7 : 0x" + "77"*32 + "\n")
pathlib.Path(sys.argv[2]).write_text("sha256:\n  2 : 0x" + "22"*32 + "\n  7 : 0x" + "77"*32 + "\n")
PYEOF

"$ROOT/verify_signatures.sh" pcr7-diff "$WORK/before.pcr" "$WORK/after.pcr" --pcrs 2,7
echo "[+] Lab 06 PASSED."
