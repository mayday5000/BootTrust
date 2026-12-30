#!/usr/bin/env bash
# BootTrust Toolkit — enroll_ovmf_vars.sh
# Offline-enrolls raw EFI Signature Lists (.esl) — including an OEM PK.esl
# extracted from a physical Windows motherboard WITHOUT requiring the OEM's
# private PK.key — directly into the mutable QEMU NVRAM store ($BTT_WORKSPACE/ovmf/VARS.fd).
#
# Uses pure-Python EDK2 variable store authoring (scripts/lib/ovmf_vars.py) with
# zero external dependencies, and initializes OVMF CODE/VARS/stamp cleanly from
# the host OVMF template if not yet staged.
set -euo pipefail

BTT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$BTT_ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$BTT_ROOT/scripts/lib/banner.sh"
# shellcheck source=scripts/qemu_common.sh
source "$BTT_ROOT/scripts/qemu_common.sh"

OVMF_VARS_PY="$BTT_ROOT/scripts/lib/ovmf_vars.py"
BTT_WORKSPACE="${BTT_WORKSPACE:-$BTT_ROOT/workspace}"

PK_ESL=""
KEK_ESL=""
DB_ESL=""
DBX_ESL=""
DBT_ESL=""
VARS_OVERRIDE=""
OUT_OVERRIDE=""
RESET_VARS=0
DISABLE_SB=0
DYNAMIC_TS=0
EXTRA_OVMF_ARGS=()

PrintHelp() {
    cat <<EOF
Usage: $0 [options]

Offline-enrolls raw EFI Signature Lists (.esl) directly into an OVMF_VARS.fd
flash store. Unlike runtime UEFI SetVariable() (where EDK2 ProcessVarWithPk2
requires a self-signed PK.auth even in Setup Mode), offline NVRAM enrollment
allows replaying a physical motherboard's COMPLETE keyset — including OEM PK.esl
without the OEM's private PK.key — into QEMU.

Options:
  --pk FILE               Raw PK.esl to enroll (locks User Mode & enables Secure Boot)
  --kek FILE              Raw KEK.esl to enroll
  --db FILE               Raw db.esl to enroll
  --dbx FILE              Raw dbx.esl to enroll
  --dbt FILE              Raw dbt.esl (RFC 3161 TSA certs) to enroll
  --from-dir DIR          Auto-detect PK.esl, KEK.esl, db.esl, dbx.esl, dbt.esl in DIR
  --vars FILE             Target OVMF_VARS.fd (default: \$BTT_WORKSPACE/ovmf/VARS.fd)
  --output FILE           Write enrolled VARS to FILE instead of updating --vars in place
  --reset-vars            Re-initialize \$BTT_WORKSPACE/ovmf/VARS.fd from empty OVMF template first
  --disable-secure-boot   Set SecureBootEnable=0 even when enrolling PK
  --dynamic               Stamp variables with current host UTC time (default: static 2026-10-04)
  --static                Stamp variables with static laboratory time (2026-10-04 23:30:00 UTC)
  --audit-mode 0|1        Set UEFI 2.7+ AuditMode variable offline
  --deployed-mode 0|1     Set UEFI 2.7+ DeployedMode variable offline
  --boot-next HEX         Stage BootNext (e.g. 0x0001) for persistence/boot-order labs
  --driver-entry D::PATH  Stage Driver#### + DriverOrder (e.g. "LabDrv::\\EFI\\lab\\drv.efi")
  --mok-list FILE.esl     Stage Shim MokList variable under SHIM_LOCK_GUID
  --sbat-level STR|FILE   Stage Shim SbatLevel policy string/file under SHIM_LOCK_GUID
  -h, --help              Show this help and exit 0

Examples:
  # Replay full physical motherboard keys extracted with LowLevelBootTools.exe:
  $0 --from-dir workspace/esp/oem_nvram --reset-vars

  # Enroll lab ESLs offline into workspace/ovmf/VARS.fd:
  $0 --pk workspace/esp/PK.esl --kek workspace/esp/KEK.esl --db workspace/esp/db.esl --reset-vars

Environment:
  BTT_WORKSPACE           Workspace root (default: ./workspace)

Reads:   Specified .esl files and host OVMF template (or --vars)
Writes:  \$BTT_WORKSPACE/ovmf/{CODE.fd,VARS.fd,stamp} (or --output)

Exit codes:
  0  Enrollment succeeded (or --help)
  1  Missing/invalid arguments, malformed ESL, or VARS capacity overflow
  2  Required host tool missing (python3)
EOF
}

if [ $# -ge 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    PrintHelp
    exit 0
fi

FROM_DIR=""
while [ $# -gt 0 ]; do
    case "$1" in
        --pk)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --pk requires a path." >&2; exit 1; fi
            PK_ESL="$2"; shift 2 ;;
        --kek)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --kek requires a path." >&2; exit 1; fi
            KEK_ESL="$2"; shift 2 ;;
        --db)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --db requires a path." >&2; exit 1; fi
            DB_ESL="$2"; shift 2 ;;
        --dbx)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --dbx requires a path." >&2; exit 1; fi
            DBX_ESL="$2"; shift 2 ;;
        --dbt)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --dbt requires a path." >&2; exit 1; fi
            DBT_ESL="$2"; shift 2 ;;
        --from-dir)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --from-dir requires a directory." >&2; exit 1; fi
            FROM_DIR="$2"; shift 2 ;;
        --vars)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --vars requires a path." >&2; exit 1; fi
            VARS_OVERRIDE="$2"; shift 2 ;;
        --output)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --output requires a path." >&2; exit 1; fi
            OUT_OVERRIDE="$2"; shift 2 ;;
        --reset-vars) RESET_VARS=1; shift ;;
        --disable-secure-boot) DISABLE_SB=1; shift ;;
        --dynamic) DYNAMIC_TS=1; shift ;;
        --static)  DYNAMIC_TS=0; shift ;;
        --audit-mode|--deployed-mode|--boot-next|--driver-entry|--mok-list|--sbat-level)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] $1 requires a value." >&2; exit 1; fi
            EXTRA_OVMF_ARGS+=("$1" "$2"); shift 2 ;;
        -h|--help) PrintHelp; exit 0 ;;
        *)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
    esac
done

if [ -n "$FROM_DIR" ]; then
    if [ ! -d "$FROM_DIR" ]; then
        echo "[-] Error: --from-dir directory not found: $FROM_DIR" >&2
        exit 1
    fi
    if [ -z "$PK_ESL" ]  && [ -f "$FROM_DIR/PK.esl" ];  then PK_ESL="$FROM_DIR/PK.esl";   fi
    if [ -z "$KEK_ESL" ] && [ -f "$FROM_DIR/KEK.esl" ]; then KEK_ESL="$FROM_DIR/KEK.esl"; fi
    if [ -z "$DB_ESL" ]  && [ -f "$FROM_DIR/db.esl" ];  then DB_ESL="$FROM_DIR/db.esl";   fi
    if [ -z "$DBX_ESL" ] && [ -f "$FROM_DIR/dbx.esl" ]; then DBX_ESL="$FROM_DIR/dbx.esl"; fi
    if [ -z "$DBT_ESL" ] && [ -f "$FROM_DIR/dbt.esl" ]; then DBT_ESL="$FROM_DIR/dbt.esl"; fi
fi

if [ -z "$PK_ESL" ] && [ -z "$KEK_ESL" ] && [ -z "$DB_ESL" ] && [ -z "$DBX_ESL" ] && [ -z "$DBT_ESL" ] && [ "${#EXTRA_OVMF_ARGS[@]}" -eq 0 ]; then
    echo "[-] Error: specify at least one ESL or variable option." >&2
    PrintHelp >&2
    exit 1
fi

btt_require_cmds python3

btt_print_banner 46 "Offline OVMF NVRAM Key Enrollment"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Offline OVMF NVRAM Key Enrollment"
echo "========================================================================="

TARGET_VARS=""
if [ -n "$VARS_OVERRIDE" ]; then
    if [ ! -f "$VARS_OVERRIDE" ]; then
        echo "[-] Error: --vars file not found: $VARS_OVERRIDE" >&2
        exit 1
    fi
    TARGET_VARS="$VARS_OVERRIDE"
else
    BTT_EMPTY_KEYS=1
    BTT_RESET_VARS="$RESET_VARS"
    BTT_DRY_RUN=0
    qemu_common_init
    qemu_stage_ovmf
    TARGET_VARS="$BTT_OVMF_VARS"
fi

ARGS=(enroll --vars "$TARGET_VARS")
if [ -n "$OUT_OVERRIDE" ]; then ARGS+=(--output "$OUT_OVERRIDE"); fi
if [ -n "$PK_ESL" ];       then ARGS+=(--pk  "$PK_ESL");  fi
if [ -n "$KEK_ESL" ];      then ARGS+=(--kek "$KEK_ESL"); fi
if [ -n "$DB_ESL" ];       then ARGS+=(--db  "$DB_ESL");  fi
if [ -n "$DBX_ESL" ];      then ARGS+=(--dbx "$DBX_ESL"); fi
if [ -n "$DBT_ESL" ];      then ARGS+=(--dbt "$DBT_ESL"); fi
if [ "$DISABLE_SB" -eq 1 ]; then ARGS+=(--disable-secure-boot); fi
if [ "$DYNAMIC_TS" -eq 1 ]; then ARGS+=(--dynamic); fi
if [ "${#EXTRA_OVMF_ARGS[@]}" -gt 0 ]; then ARGS+=("${EXTRA_OVMF_ARGS[@]}"); fi

python3 "$OVMF_VARS_PY" "${ARGS[@]}"

INSPECT_TARGET="${OUT_OVERRIDE:-$TARGET_VARS}"
if [ -z "$VARS_OVERRIDE" ] && [ -z "$OUT_OVERRIDE" ] && qemu_is_default_workspace; then
    cp -f "$TARGET_VARS" "$BTT_ROOT/OVMF_VARS.fd"
fi

echo ""
python3 "$OVMF_VARS_PY" "$INSPECT_TARGET"
echo ""
echo "[*] Boot QEMU with this pre-enrolled NVRAM using ./run_qemu.sh or ./run_patched_iso_qemu.sh"
echo "    (Do NOT pass --reset-vars when launching, or the offline enrollment will be overwritten.)"
