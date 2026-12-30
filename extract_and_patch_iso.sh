#!/usr/bin/env bash
# BootTrust Toolkit — extract_and_patch_iso.sh
# Extracts a vanilla Windows ISO, injects the lab-signed bootloader and
# autounattend.xml, and rebuilds a Windows-style UEFI (plus optional BIOS)
# El Torito ISO under $BTT_WORKSPACE/images/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
VANILLA_ISO="$ROOT/windows11_vanilla.iso"
PATCHED_ISO="${BTT_WORKSPACE}/images/windows_patched.iso"
SIGNED_EFI="${BTT_WORKSPACE}/esp/winboot_signed.efi"
STAGE_AUTH_FILES=()
STAGE_AUTH_AUTO=0
ISO_DIR="${BTT_ISO_DIR:-$ROOT/tmp_iso_extract}"
STATE_DIR="${BTT_STATE_DIR:-$ROOT/tmp_iso_state}"
STAMP_EXTRACT="${ISO_DIR}/.stamp_extract"
STAMP_PATCH="${ISO_DIR}/.stamp_patch_iso"
STAMP_WINPE="${ISO_DIR}/.stamp_winpe"
BOOT_WIM_ORIG="${STATE_DIR}/boot.wim.orig"

DO_EXTRACT=0
DO_PATCH=0
DO_REBUILD=0
DO_CLEAN=0
FORCE=0
MODE_SET=0
EFI_ELTORITO="auto"
SPLIT_WIM=0
if [ -n "${BTT_ISO9660_MAX_FILE:-}" ]; then
    ISO9660_MAX_FILE="$BTT_ISO9660_MAX_FILE"
else
    ISO9660_MAX_FILE=$((4 * 1024 * 1024 * 1024 - 32 * 1024))
fi
UDF_ENCODER=""

PrintHelp() {
    cat <<EOF
Usage: $0 [modes] [options]

Unpacks a vanilla Windows ISO, replaces the UEFI bootloaders with the lab-signed
loader, injects autounattend.xml, and rebuilds a bootable El Torito ISO.

Modes (combinable; default when omitted is --all):
  --extract      Unpack the vanilla ISO into \$BTT_ISO_DIR (default tmp_iso_extract/),
                 apply u+w permissions, and save pristine boot.wim to \$BTT_STATE_DIR.
  --patch        Inject signed bootloader and autounattend.xml (idempotent via stamp).
  --rebuild      Build the output ISO from the existing unpacked tree only.
  --all          Run --extract, --patch, and --rebuild (refuses to overwrite .stamp_winpe
                 unless --force is passed).
  --clean        Delete \$BTT_ISO_DIR and \$BTT_STATE_DIR and exit 0.
  --force        Ignore stamps and allow re-extracting over a WinPE stamp.
  --keep-tree    Deprecated and ignored (the unpacked tree is kept by default).

Options:
  --iso PATH               Vanilla ISO (default: ./windows11_vanilla.iso)
  --signed-efi PATH        Signed loader (default: \$BTT_WORKSPACE/esp/winboot_signed.efi)
  --stage-auth PATH|auto   Stage signed .auth file(s) (e.g. custom_winboot.auth or
                           update_target_db.auth) onto the ISO under efi/boottrust/
                           for UEFI Shell enrollment (repeatable; 'auto' stages any
                           present custom_winboot.auth / update_target_db.auth in esp/).
  --output PATH            Output ISO (default: \$BTT_WORKSPACE/images/windows_patched.iso)
  --efi-eltorito MODE      auto | noprompt | prompt | PATH (default: auto)
  --split-wim              Force wimlib-imagex split of sources/install.wim to .swm
  --iso9660-max-file BYTES Override 4 GiB - 32 KiB UDF/split threshold
  -h, --help               Show this help and exit 0

Environment:
  BTT_WORKSPACE       Workspace root (default: ./workspace)
  BTT_ISO_DIR         Unpacked ISO tree (default: ./tmp_iso_extract)
  BTT_STATE_DIR       Pristine WIM backup dir (default: ./tmp_iso_state)
  BTT_ISO9660_MAX_FILE Override file-size threshold for UDF / WIM split

WinPE workflow:
  $0 --extract --patch && ./patch_winpe_image.sh && $0 --rebuild

Exit codes:
  0  Requested stages completed (or --help / --clean)
  1  Invalid arguments, missing inputs, WinPE stamp protection, or xorriso/encoder error
  2  Required host tool missing (xorriso, mkfs.vfat, mtools, or wimlib-imagex)
EOF
}

file_sha256() {
    sha256sum "$1" | awk '{print $1}'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --iso)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --iso requires a path." >&2; exit 1; fi
            VANILLA_ISO="$2"; shift 2 ;;
        --signed-efi)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --signed-efi requires a path." >&2; exit 1; fi
            SIGNED_EFI="$2"; shift 2 ;;
        --stage-auth)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --stage-auth requires a file path or 'auto'." >&2; exit 1; fi
            if [ "$2" = "auto" ]; then
                STAGE_AUTH_AUTO=1
            else
                STAGE_AUTH_FILES+=("$2")
            fi
            shift 2 ;;
        --output)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --output requires a path." >&2; exit 1; fi
            PATCHED_ISO="$2"; shift 2 ;;
        --efi-eltorito)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --efi-eltorito requires a value." >&2; exit 1; fi
            EFI_ELTORITO="$2"; shift 2 ;;
        --split-wim) SPLIT_WIM=1; shift ;;
        --iso9660-max-file)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --iso9660-max-file requires bytes." >&2; exit 1; fi
            ISO9660_MAX_FILE="$2"; shift 2 ;;
        --extract) DO_EXTRACT=1; MODE_SET=1; shift ;;
        --patch)   DO_PATCH=1;   MODE_SET=1; shift ;;
        --rebuild) DO_REBUILD=1; MODE_SET=1; shift ;;
        --all)     DO_EXTRACT=1; DO_PATCH=1; DO_REBUILD=1; MODE_SET=1; shift ;;
        --clean)   DO_CLEAN=1;   MODE_SET=1; shift ;;
        --force)   FORCE=1; shift ;;
        --keep-tree)
            echo "[*] Note: --keep-tree is deprecated; unpacked tree is kept by default."
            shift
            ;;
        -h|--help) PrintHelp; exit 0 ;;
        *)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
    esac
done

case "$ISO9660_MAX_FILE" in
    ''|*[!0-9]*)
        echo "[-] --iso9660-max-file must be a positive byte count, got: $ISO9660_MAX_FILE" >&2
        exit 1
        ;;
esac
if [ "$ISO9660_MAX_FILE" -lt 1 ]; then
    echo "[-] --iso9660-max-file must be a positive byte count, got: $ISO9660_MAX_FILE" >&2
    exit 1
fi

if [ "$MODE_SET" -eq 0 ]; then
    DO_EXTRACT=1
    DO_PATCH=1
    DO_REBUILD=1
fi

btt_print_banner 11 "Windows ISO Extractor & Bootloader Patcher"
echo "========================================================================="
echo "[+] BootTrust Toolkit: ISO Extract, Patch & Rebuild Engine"
echo "========================================================================="

if [ "$DO_CLEAN" -eq 1 ]; then
    if [ "$DO_EXTRACT" -eq 1 ] || [ "$DO_PATCH" -eq 1 ] || [ "$DO_REBUILD" -eq 1 ]; then
        echo "[-] --clean cannot be combined with --extract, --patch, --rebuild, or --all." >&2
        exit 1
    fi
    if [ -d "$ISO_DIR" ]; then chmod -R u+w "$ISO_DIR" 2>/dev/null || true; fi
    rm -rf "$ISO_DIR" "$STATE_DIR"
    echo "[+] Removed $ISO_DIR and $STATE_DIR."
    exit 0
fi

DoExtract() {
    btt_require_cmds xorriso
    if [ ! -f "$VANILLA_ISO" ]; then
        echo "[-] Error: vanilla ISO missing ($VANILLA_ISO). Run ./download_windows_iso.sh first." >&2
        exit 1
    fi
    if [ -f "$STAMP_WINPE" ] && [ "$FORCE" -eq 0 ]; then
        echo "[-] Refusing to extract: $STAMP_WINPE is present (WinPE injection would be lost)." >&2
        echo "    Rebuild the existing tree with: $0 --rebuild" >&2
        echo "    Or pass --force to re-extract, or --clean first." >&2
        exit 1
    fi
    echo "[*] Hashing source ISO $VANILLA_ISO ..."
    local iso_hash
    iso_hash="$(file_sha256 "$VANILLA_ISO")"
    if [ "$FORCE" -eq 0 ] && [ -f "$STAMP_EXTRACT" ] && [ -d "$ISO_DIR" ]; then
        if grep -q "^sha256=${iso_hash}$" "$STAMP_EXTRACT"; then
            echo "[*] Extract skipped: $STAMP_EXTRACT matches $VANILLA_ISO."
            return 0
        fi
    fi
    echo "[*] Extracting media directory tree via xorriso..."
    if [ -d "$ISO_DIR" ]; then chmod -R u+w "$ISO_DIR" 2>/dev/null || true; fi
    rm -rf "$ISO_DIR"
    mkdir -p "$ISO_DIR" "$STATE_DIR"
    xorriso -osirrox on -indev "$VANILLA_ISO" -extract / "$ISO_DIR"
    # Official Windows ISOs store files read-only (0444/0555); restore owner write bits.
    chmod -R u+w "$ISO_DIR"

    if [ -f "${ISO_DIR}/sources/boot.wim" ]; then
        cp -f "${ISO_DIR}/sources/boot.wim" "$BOOT_WIM_ORIG"
        echo "[*] Saved pristine sources/boot.wim to $BOOT_WIM_ORIG."
    else
        echo "[*] Note: ${ISO_DIR}/sources/boot.wim not found; skipping pristine backup."
        rm -f "$BOOT_WIM_ORIG"
    fi
    {
        echo "sha256=${iso_hash}"
        echo "iso=${VANILLA_ISO}"
    } > "$STAMP_EXTRACT"
    rm -f "$STAMP_PATCH" "$STAMP_WINPE"
    echo "[+] Extract complete. Stamp: $STAMP_EXTRACT"
}

DoPatch() {
    if [ ! -d "$ISO_DIR" ]; then
        echo "[-] Error: $ISO_DIR is missing. Run $0 --extract first." >&2
        exit 1
    fi
    if [ ! -f "$SIGNED_EFI" ]; then
        echo "[-] Error: custom-signed bootloader missing ($SIGNED_EFI). Run ./sign_custom_winboot.sh first." >&2
        exit 1
    fi
    if [ ! -f "$ROOT/autounattend.xml" ]; then
        echo "[-] Error: autounattend.xml not found in repository root." >&2
        exit 1
    fi
    local au_hash efi_hash patch_hash auth_manifest="" auth_file
    local resolved_auths=()
    for auth_file in "${STAGE_AUTH_FILES[@]+"${STAGE_AUTH_FILES[@]}"}"; do
        if [ ! -f "$auth_file" ]; then
            echo "[-] Error: --stage-auth file not found: $auth_file" >&2
            exit 1
        fi
        resolved_auths+=("$auth_file")
    done
    if [ "$STAGE_AUTH_AUTO" -eq 1 ]; then
        for auth_file in \
            "${BTT_WORKSPACE}/esp/custom_winboot.auth" \
            "${BTT_WORKSPACE}/esp/update_target_db.auth" \
            "${BTT_WORKSPACE}/esp/update_db_secured.auth"
        do
            if [ -f "$auth_file" ]; then
                resolved_auths+=("$auth_file")
            fi
        done
    elif [ "${#resolved_auths[@]}" -eq 0 ] && [ -f "${BTT_WORKSPACE}/esp/custom_winboot.auth" ]; then
        resolved_auths+=("${BTT_WORKSPACE}/esp/custom_winboot.auth")
    fi

    for auth_file in "${resolved_auths[@]+"${resolved_auths[@]}"}"; do
        auth_manifest+="auth:$(basename "$auth_file")=$(file_sha256 "$auth_file")"$'\n'
    done

    au_hash="$(file_sha256 "$ROOT/autounattend.xml")"
    efi_hash="$(file_sha256 "$SIGNED_EFI")"
    patch_hash="$(printf '%s\n%s\n%s\n%s' "$au_hash" "$efi_hash" "signed_efi=${SIGNED_EFI}" "$auth_manifest" | sha256sum | awk '{print $1}')"
    if [ "$FORCE" -eq 0 ] && [ -f "$STAMP_PATCH" ] && grep -q "^sha256=${patch_hash}$" "$STAMP_PATCH"; then
        echo "[*] Patch skipped: $STAMP_PATCH matches autounattend.xml, $SIGNED_EFI, and staged auth files."
        return 0
    fi
    echo "[*] Injecting signed UEFI bootloaders and autounattend.xml..."
    chmod -R u+w "$ISO_DIR" 2>/dev/null || true
    mkdir -p "${ISO_DIR}/efi/boot" "${ISO_DIR}/efi/microsoft/boot"
    cp -f "$SIGNED_EFI" "${ISO_DIR}/efi/boot/bootx64.efi"
    cp -f "$SIGNED_EFI" "${ISO_DIR}/efi/microsoft/boot/cdboot.efi"
    cp -f "$ROOT/autounattend.xml" "${ISO_DIR}/autounattend.xml"
    if [ "${#resolved_auths[@]}" -gt 0 ]; then
        mkdir -p "${ISO_DIR}/efi/boottrust"
        for auth_file in "${resolved_auths[@]}"; do
            cp -f "$auth_file" "${ISO_DIR}/efi/boottrust/$(basename "$auth_file")"
            echo "[*] Staged signed Auth2 update on ISO: efi/boottrust/$(basename "$auth_file")"
        done
    fi
    {
        echo "sha256=${patch_hash}"
        echo "autounattend=${au_hash}"
        echo "signed_efi=${SIGNED_EFI}"
        echo "signed_efi_sha256=${efi_hash}"
        printf '%s' "$auth_manifest"
    } > "$STAMP_PATCH"
    echo "[+] Patch complete. Stamp: $STAMP_PATCH"
}

xorriso_has_udf() {
    command -v xorriso >/dev/null 2>&1 || return 1
    local help
    help="$(xorriso -as mkisofs -help 2>&1 || true)"
    case "$help" in
        *'-udf'*) return 0 ;;
    esac
    return 1
}

# Select a UDF encoder only if it supports BOTH -udf AND -e (EFI El Torito).
detect_udf_encoder() {
    UDF_ENCODER=""
    if xorriso_has_udf; then
        UDF_ENCODER="xorriso"
        return 0
    fi
    local cmd help
    for cmd in genisoimage mkisofs; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        help="$("$cmd" -help 2>&1 || true)"
        case "$help" in
            *'-udf'*)
                case "$help" in
                    *'-e '*|*'-eltorito-platform'*|*'EFI'*)
                        UDF_ENCODER="$cmd"
                        return 0
                        ;;
                esac
                ;;
        esac
    done
    return 1
}

rebuild_with_udf_mkisofs() {
    local args=(
        -iso-level 3
        -J
        -joliet-long
        -R
        -V "VAULT_LAB"
        -udf
        -allow-limited-size
        -m '.stamp_*'
    )
    if [ -f "${ISO_DIR}/boot/etfsboot.com" ]; then
        args+=(-b boot/etfsboot.com -no-emul-boot -boot-load-size 8 -eltorito-alt-boot)
        echo "[*] BIOS El Torito image: boot/etfsboot.com"
    fi
    args+=(-e "$REBUILD_EFI_REL" -no-emul-boot)
    args+=(-o "$PATCHED_ISO" "${ISO_DIR}/")
    echo "[*] Compiling $PATCHED_ISO with $UDF_ENCODER -udf ..."
    if ! "$UDF_ENCODER" "${args[@]}"; then
        rm -f "$PATCHED_ISO"
        echo "[-] Error: $UDF_ENCODER failed building $PATCHED_ISO." >&2
        exit 1
    fi
    if [ ! -s "$PATCHED_ISO" ]; then
        rm -f "$PATCHED_ISO"
        echo "[-] Error: $UDF_ENCODER produced an empty output file." >&2
        exit 1
    fi
    echo "[+] Rebuild complete: $PATCHED_ISO (UDF via $UDF_ENCODER)"
}

# Create a FAT ESP image sized dynamically from bootx64.efi (minimum 4 MiB so
# modern Windows 11 loaders >2 MiB always fit cleanly).
make_esp_image() {
    local dest="$1"
    local bootx64="$2"
    mkdir -p "$(dirname "$dest")"
    if [ ! -f "$bootx64" ]; then
        echo "[-] Error: cannot generate an ESP El Torito image; $bootx64 is missing." >&2
        exit 1
    fi
    btt_require_cmds mkfs.vfat mmd mcopy

    local boot_bytes size_mb
    boot_bytes=$(stat -c%s "$bootx64")
    size_mb=$(( (boot_bytes + 1048575) / 1048576 + 2 ))
    if [ "$size_mb" -lt 4 ]; then
        size_mb=4
    fi

    echo "[*] Generating ${size_mb} MiB FAT ESP El Torito image at $dest from $bootx64"
    dd if=/dev/zero of="$dest" bs=1M count="$size_mb" status=none
    mkfs.vfat -n EFIBOOT "$dest" >/dev/null
    mmd -i "$dest" ::EFI
    mmd -i "$dest" ::EFI/BOOT
    mcopy -i "$dest" -D o "$bootx64" ::EFI/BOOT/BOOTX64.EFI
    if [ -f "${ISO_DIR}/startup.nsh" ]; then
        mcopy -i "$dest" -D o "${ISO_DIR}/startup.nsh" ::startup.nsh || true
    fi
}

refresh_eltorito_esp() {
    local img="${ISO_DIR}/${REBUILD_EFI_REL}"
    local bootx64="${ISO_DIR}/efi/boot/bootx64.efi"
    local nsh="${ISO_DIR}/startup.nsh"
    if [ ! -f "$img" ] || [ ! -f "$bootx64" ]; then
        return 0
    fi
    if ! command -v mdir >/dev/null 2>&1 || ! command -v mcopy >/dev/null 2>&1; then
        echo "[*] mtools not found; leaving $REBUILD_EFI_REL unchanged."
        return 0
    fi
    if ! mdir -i "$img" :: >/dev/null 2>&1; then
        echo "[*] $REBUILD_EFI_REL is not a FAT image; not injecting bootx64.efi."
        return 0
    fi
    mdir -i "$img" ::EFI >/dev/null 2>&1 || mmd -i "$img" -D s ::EFI >/dev/null 2>&1 || true
    mdir -i "$img" ::EFI/BOOT >/dev/null 2>&1 || mmd -i "$img" -D s ::EFI/BOOT >/dev/null 2>&1 || true
    if mcopy -i "$img" -D o "$bootx64" ::EFI/BOOT/BOOTX64.EFI; then
        echo "[*] Injected $bootx64 into $REBUILD_EFI_REL as EFI/BOOT/BOOTX64.EFI"
        if [ -f "$nsh" ]; then
            mcopy -i "$img" -D o "$nsh" ::startup.nsh || true
        fi
    else
        echo "[*] Existing $REBUILD_EFI_REL too small for $(basename "$bootx64"); rebuilding sized FAT ESP image."
        make_esp_image "$img" "$bootx64"
    fi
}

resolve_efi_eltorito() {
    local mode="$EFI_ELTORITO"
    local noprompt="${ISO_DIR}/efi/microsoft/boot/efisys_noprompt.bin"
    local prompt="${ISO_DIR}/efi/microsoft/boot/efisys.bin"
    local bootx64="${ISO_DIR}/efi/boot/bootx64.efi"
    local generated="${ISO_DIR}/efi/microsoft/boot/efisys_lab.bin"
    REBUILD_EFI_REL=""

    if [ "$mode" = "auto" ]; then
        if [ -f "$noprompt" ]; then
            REBUILD_EFI_REL="efi/microsoft/boot/efisys_noprompt.bin"
        elif [ -f "$prompt" ]; then
            REBUILD_EFI_REL="efi/microsoft/boot/efisys.bin"
        else
            mkdir -p "${ISO_DIR}/efi/microsoft/boot"
            make_esp_image "$generated" "$bootx64"
            REBUILD_EFI_REL="efi/microsoft/boot/efisys_lab.bin"
        fi
    elif [ "$mode" = "noprompt" ]; then
        if [ ! -f "$noprompt" ]; then
            echo "[-] Error: --efi-eltorito noprompt requested but $noprompt is missing." >&2
            exit 1
        fi
        REBUILD_EFI_REL="efi/microsoft/boot/efisys_noprompt.bin"
    elif [ "$mode" = "prompt" ]; then
        if [ ! -f "$prompt" ]; then
            echo "[-] Error: --efi-eltorito prompt requested but $prompt is missing." >&2
            exit 1
        fi
        REBUILD_EFI_REL="efi/microsoft/boot/efisys.bin"
    else
        local rel="${mode#/}"
        rel="${rel#./}"
        rel="${rel#"$ISO_DIR"/}"
        if [ -f "${ISO_DIR}/${rel}" ]; then
            REBUILD_EFI_REL="$rel"
        elif [ -f "$mode" ]; then
            mkdir -p "${ISO_DIR}/efi/microsoft/boot"
            cp -f "$mode" "${ISO_DIR}/efi/microsoft/boot/efisys_custom.bin"
            REBUILD_EFI_REL="efi/microsoft/boot/efisys_custom.bin"
        else
            echo "[-] Error: --efi-eltorito path not found: $mode" >&2
            exit 1
        fi
    fi
    echo "[*] EFI El Torito image: $REBUILD_EFI_REL"
}

maybe_split_install_wim() {
    local wim="${ISO_DIR}/sources/install.wim"
    [ -f "$wim" ] || return 0
    local size
    size=$(stat -c%s "$wim")
    if [ "$size" -le "$ISO9660_MAX_FILE" ] && [ "$SPLIT_WIM" -eq 0 ]; then
        return 0
    fi
    if [ "$SPLIT_WIM" -eq 0 ] && detect_udf_encoder; then
        echo "[*] sources/install.wim is $size bytes; using $UDF_ENCODER -udf (no split)."
        REBUILD_USE_UDF=1
        return 0
    fi
    if [ "$SPLIT_WIM" -eq 1 ]; then
        echo "[*] --split-wim: splitting sources/install.wim ($size bytes) into .swm parts."
    else
        echo "[*] sources/install.wim is $size bytes (over ISO 9660 threshold); splitting with wimlib."
    fi
    btt_require_cmds wimlib-imagex
    rm -f "${ISO_DIR}/sources/install.swm" "${ISO_DIR}/sources/"install*.swm
    local part
    if [ "$ISO9660_MAX_FILE" -ge $((3800 * 1024 * 1024)) ]; then
        part=3800
    else
        part="$(awk -v b="$ISO9660_MAX_FILE" 'BEGIN {
            mib = (b - 32768) / (1024 * 1024)
            if (mib < 0.05) mib = 0.05
            printf "%.3f", mib
        }')"
    fi
    echo "[*] wimlib-imagex split part size: ${part} MiB (threshold $ISO9660_MAX_FILE bytes)"
    wimlib-imagex split "$wim" "${ISO_DIR}/sources/install.swm" "$part"
    rm -f "$wim"
    echo "[+] install.wim split into install*.swm."
}

DoRebuild() {
    btt_require_cmds xorriso
    if [ ! -d "$ISO_DIR" ]; then
        echo "[-] Error: $ISO_DIR is missing. Run $0 --extract --patch first." >&2
        exit 1
    fi
    mkdir -p "$(dirname "$PATCHED_ISO")"
    echo "[*] Compiling patched ISO $PATCHED_ISO from $ISO_DIR ..."

    REBUILD_USE_UDF=0
    maybe_split_install_wim
    resolve_efi_eltorito
    refresh_eltorito_esp

    if [ "$REBUILD_USE_UDF" -eq 1 ] && [ -n "$UDF_ENCODER" ] && [ "$UDF_ENCODER" != "xorriso" ]; then
        rebuild_with_udf_mkisofs
        return
    fi

    local xor_args=(
        -as mkisofs
        -iso-level 3
        -J
        -joliet-long
        -R
        -volid "VAULT_LAB"
        -m '.stamp_*'
    )
    if [ "$REBUILD_USE_UDF" -eq 1 ]; then
        xor_args+=(-udf)
    fi

    local have_bios=0
    if [ -f "${ISO_DIR}/boot/etfsboot.com" ]; then
        have_bios=1
        xor_args+=(-b boot/etfsboot.com -no-emul-boot -boot-load-size 8)
        echo "[*] BIOS El Torito image: boot/etfsboot.com"
    fi
    if [ "$have_bios" -eq 1 ]; then
        xor_args+=(-eltorito-alt-boot)
    fi
    xor_args+=(-e "$REBUILD_EFI_REL" -no-emul-boot -isohybrid-gpt-basdat)
    xor_args+=(-o "$PATCHED_ISO" "${ISO_DIR}/")

    if ! xorriso "${xor_args[@]}"; then
        rm -f "$PATCHED_ISO"
        echo "[-] Error: xorriso failed to build $PATCHED_ISO." >&2
        exit 1
    fi
    if [ ! -s "$PATCHED_ISO" ]; then
        rm -f "$PATCHED_ISO"
        echo "[-] Error: xorriso produced an empty output file." >&2
        exit 1
    fi
    echo "[+] Rebuild complete: $PATCHED_ISO"
}

if [ "$DO_EXTRACT" -eq 1 ]; then DoExtract; fi
if [ "$DO_PATCH" -eq 1 ];   then DoPatch;   fi
if [ "$DO_REBUILD" -eq 1 ]; then DoRebuild; fi

echo ""
echo "[+] Requested ISO stages complete."
if [ -d "$ISO_DIR" ]; then
    echo "[*] Unpacked tree: $ISO_DIR"
fi
if [ "$DO_REBUILD" -eq 1 ]; then
    echo "[*] Output ISO   : $PATCHED_ISO"
fi
