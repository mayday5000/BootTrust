#!/usr/bin/env bash
# Lab 01: Foreign-signed ISO vs. Custom-Key Re-signed ISO under User Mode Secure Boot.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

LIVE=0
PrintHelp() {
    cat <<EOF
Usage: $0 [--live] [-h|--help]

Lab 01: Builds a foreign-signed El Torito UEFI ISO, strips and re-signs its
bootloader with the lab db key (05), rebuilds the ISO (11), and enrolls custom
lab PK/KEK/db into an isolated OVMF VARS store (17).

Options:
  --live    Also execute the live negative + positive QEMU/OVMF verification via pytest.
  -h,--help Show this help and exit 0.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --live) LIVE=1; shift ;;
        -h|--help) PrintHelp; exit 0 ;;
        *) echo "[-] Unknown argument: $1" >&2; PrintHelp >&2; exit 1 ;;
    esac
done

btt_require_cmds openssl python3 xorriso sbsign sbverify pesign certutil pk12util mkfs.vfat mcopy mmd

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export BTT_WORKSPACE="$WORK/ws"
export BTT_ISO_DIR="$WORK/iso_extract"
export BTT_STATE_DIR="$WORK/iso_state"

btt_print_banner 4 "Lab: Custom-Key ISO Enforcement"
echo "=== Lab 01: Custom-Key ISO Secure Boot Enforcement ==="
"$ROOT/setup_certs.sh" >/dev/null

# Generate foreign vendor CA and sign SecureManagerApp.efi as a dummy bootx64.efi.
SAMPLE_EFI="$ROOT/release/uefi/SecureManagerApp.efi"
openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
    -keyout "$WORK/foreign.key" -out "$WORK/foreign.crt" \
    -subj "/CN=Untrusted Foreign Vendor CA/" 2>/dev/null

mkdir -p "$WORK/tree/efi/boot" "$WORK/tree/efi/microsoft/boot" "$WORK/tree/boot" "$WORK/tree/sources"
sbsign --key "$WORK/foreign.key" --cert "$WORK/foreign.crt" \
    --output "$WORK/tree/efi/boot/bootx64.efi" "$SAMPLE_EFI" >/dev/null
cp "$WORK/tree/efi/boot/bootx64.efi" "$WORK/tree/efi/microsoft/boot/cdboot.efi"
printf 'WIM\0lab' > "$WORK/tree/sources/boot.wim"
dd if=/dev/zero of="$WORK/tree/boot/etfsboot.com" bs=512 count=8 2>/dev/null

dd if=/dev/zero of="$WORK/tree/efi/microsoft/boot/efisys_noprompt.bin" bs=1M count=2 2>/dev/null
mkfs.vfat -F 12 "$WORK/tree/efi/microsoft/boot/efisys_noprompt.bin" >/dev/null
mmd -i "$WORK/tree/efi/microsoft/boot/efisys_noprompt.bin" ::EFI ::EFI/BOOT
mcopy -i "$WORK/tree/efi/microsoft/boot/efisys_noprompt.bin" "$WORK/tree/efi/boot/bootx64.efi" ::EFI/BOOT/BOOTX64.EFI

xorriso -as mkisofs -iso-level 3 -J -R -V LAB01_VANILLA \
    -e efi/microsoft/boot/efisys_noprompt.bin -no-emul-boot \
    -o "$WORK/vanilla.iso" "$WORK/tree" 2>/dev/null

"$ROOT/sign_custom_winboot.sh" "$WORK/tree/efi/boot/bootx64.efi" >/dev/null
sbverify --cert "$BTT_WORKSPACE/certs/db.crt" "$BTT_WORKSPACE/esp/winboot_signed.efi" >/dev/null

"$ROOT/extract_and_patch_iso.sh" \
    --iso "$WORK/vanilla.iso" \
    --signed-efi "$BTT_WORKSPACE/esp/winboot_signed.efi" \
    --output "$WORK/patched.iso" \
    --efi-eltorito noprompt --all --force >/dev/null

"$ROOT/enroll_ovmf_vars.sh" --from-dir "$BTT_WORKSPACE/esp" --reset-vars >/dev/null
echo "[+] Stage 1-3 complete: vanilla.iso (foreign CA) vs patched.iso (lab db CA) + User Mode VARS ready."

if [ "$LIVE" -eq 1 ]; then
    echo "[*] Running live QEMU/OVMF negative + positive boot test..."
    (cd "$ROOT" && TMPDIR="${TMPDIR:-/tmp}" python3 -m pytest -v tests/test_uefi_apps_ovmf.py::test_custom_key_iso_secure_boot_enforcement_in_ovmf)
fi
echo "[+] Lab 01 PASSED."
