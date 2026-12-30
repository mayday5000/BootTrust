#!/usr/bin/env bash
# Shared QEMU/OVMF lab helpers for run_qemu.sh and run_patched_iso_qemu.sh.
# Sourced, not executed. Callers must set BTT_ROOT before qemu_common_init.
# shellcheck shell=bash
# shellcheck disable=SC2034  # BTT_* state is read by callers and later helpers

# Defaults (callers may override before qemu_common_init).
BTT_MEM="${BTT_MEM:-2048}"
BTT_SMP="${BTT_SMP:-1}"
BTT_TPM="${BTT_TPM:-1}"
BTT_TPM_MODEL="${BTT_TPM_MODEL:-crb}"
BTT_SMM="${BTT_SMM:-1}"
BTT_VBS="${BTT_VBS:-auto}"
BTT_IOMMU="${BTT_IOMMU:-0}"
BTT_FW_PROTECTIONS="${BTT_FW_PROTECTIONS:-0}"
BTT_FW_CFG_ITEMS=()
BTT_SMBIOS_PROFILE="${BTT_SMBIOS_PROFILE:-}"
BTT_ACPI_TABLES=()
BTT_DEBUGCON="${BTT_DEBUGCON:-0}"
BTT_DEBUGCON_PATH="${BTT_DEBUGCON_PATH:-}"
BTT_GDB="${BTT_GDB:-0}"
BTT_GDB_PORT="${BTT_GDB_PORT:-}"
BTT_SEV="${BTT_SEV:-0}"
BTT_TDX="${BTT_TDX:-0}"
BTT_DRY_RUN="${BTT_DRY_RUN:-0}"
BTT_NOGRAPHIC="${BTT_NOGRAPHIC:-0}"
BTT_SERIAL_LOG="${BTT_SERIAL_LOG:-}"
BTT_RESET_VARS="${BTT_RESET_VARS:-0}"
# Default to empty VARS (Setup Mode) so Quick-Start, Method 1, and lab-signed
# media work out of the box. Pass --ms-keys for Microsoft-enrolled User Mode.
BTT_EMPTY_KEYS="${BTT_EMPTY_KEYS:-1}"
BTT_QMP_PATH="${BTT_QMP_PATH:-}"
BTT_MONITOR_PATH="${BTT_MONITOR_PATH:-}"
BTT_VM_NAME="${BTT_VM_NAME:-lab}"
BTT_ARCH="${BTT_ARCH:-x86_64}"
BTT_OPTION_ROM="${BTT_OPTION_ROM:-}"
BTT_PARSE_SHIFT=1

BTT_QEMU_BIN="${BTT_QEMU_BIN:-qemu-system-x86_64}"
BTT_QEMU_ARGS=()
BTT_EXTRA_ARGS=()
BTT_BOOT_ORDER=""
BTT_EXTRA_DRIVES=()
BTT_FEATURE_LINES=()
BTT_CLEANUP_REGISTERED=0
BTT_SWTPM_PID=""

qemu_common_usage() {
    cat <<'EOF'
Common QEMU lab flags (run_qemu.sh and run_patched_iso_qemu.sh):
  --tpm / --no-tpm     TPM 2.0 via swtpm (default: on). --no-tpm disables it.
  --tpm-tis            Use tpm-tis instead of tpm-crb.
  --smm / --no-smm     System Management Mode (default: on).
  --vbs auto|on|off    VBS/HVCI-oriented CPU: KVM + nested HV enlightenments.
                       auto (default) enables them when /dev/kvm and nested
                       virtualization are available.
  --iommu              Intel IOMMU (intremap=on,caching-mode=on) with KVM only.
  --fw-protections     Documented OVMF fw_cfg: PcdSetNxForStack=yes and
                       EnableLegacyLoader=no (see EDK2 OvmfPkg/RUNTIME_CONFIG.md).
  --fw-cfg SPEC        Pass-through -fw_cfg SPEC (name=...,string=... or file=...).
  --smbios-profile F   File of type=N,key=value lines, passed as -smbios.
  --acpitable FILE     Pass-through -acpitable file=FILE.
  --debugcon [PATH]    OVMF debug console at I/O 0x402 (default:
                       $BTT_WORKSPACE/logs/ovmf_debug.log).
  --gdb                Wait for gdb on 127.0.0.1:1234 (-S).
  --gdb-port PORT      Wait for gdb on 127.0.0.1:PORT (-S).
  --sev / --tdx        Experimental. Reported only; refused with SMM and never
                       emits untested confidentiality machine flags.
  --reset-vars         Recopy OVMF VARS from the template (drops enrollments).
  --empty-keys         Use an empty VARS template (Setup Mode, default).
  --own-pk             Alias of --empty-keys.
  --ms-keys            Use Microsoft-enrolled VARS template (User Mode).
  --nographic          Headless: -display none (drops -vga std; serial on log/stdio).
  --serial-log PATH    Write the guest serial console to PATH.
  --qmp PATH           QMP unix socket (server, nowait).
  --monitor PATH       HMP monitor unix socket (server, nowait).
  --boot ORDER         Pass -boot ORDER (for example order=d or c).
  --extra-drive FILE   Add a raw AHCI ide-hd drive (repeatable).
  --option-rom FILE    Attach a PCI Option ROM file (e1000 romfile=FILE) for PCR 2 labs.
  --arch ARCH          Guest architecture: x86_64 (default) or aarch64 (ARM64 virt + AAVMF).
  --dry-run            Strictly read-only: print feature table and command; do not
                       modify files or launch QEMU/swtpm.
  -h, --help           Show script help.
EOF
}

qemu_common_parse() {
    BTT_PARSE_SHIFT=1
    case "$1" in
        --tpm) BTT_TPM=1 ;;
        --no-tpm) BTT_TPM=0 ;;
        --tpm-tis) BTT_TPM=1; BTT_TPM_MODEL="tis" ;;
        --smm) BTT_SMM=1 ;;
        --no-smm) BTT_SMM=0 ;;
        --vbs)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --vbs requires auto, on, or off" >&2
                return 2
            fi
            BTT_VBS="$2"
            case "$BTT_VBS" in
                auto|on|off) ;;
                *) echo "[-] --vbs must be auto, on, or off" >&2; return 2 ;;
            esac
            BTT_PARSE_SHIFT=2
            ;;
        --iommu) BTT_IOMMU=1 ;;
        --fw-protections) BTT_FW_PROTECTIONS=1 ;;
        --fw-cfg)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --fw-cfg requires name=...,string=... or file=..." >&2
                return 2
            fi
            BTT_FW_CFG_ITEMS+=("$2")
            BTT_PARSE_SHIFT=2
            ;;
        --smbios-profile)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --smbios-profile requires a file path" >&2
                return 2
            fi
            BTT_SMBIOS_PROFILE="$2"
            BTT_PARSE_SHIFT=2
            ;;
        --acpitable)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --acpitable requires a file path" >&2
                return 2
            fi
            BTT_ACPI_TABLES+=("$2")
            BTT_PARSE_SHIFT=2
            ;;
        --debugcon)
            BTT_DEBUGCON=1
            if [ "${2:-}" ] && [ "${2:0:1}" != "-" ]; then
                BTT_DEBUGCON_PATH="$2"
                BTT_PARSE_SHIFT=2
            fi
            ;;
        --gdb) BTT_GDB=1; BTT_GDB_PORT="${BTT_GDB_PORT:-1234}" ;;
        --gdb-port)
            if [ $# -lt 2 ] || ! [[ "${2:-}" =~ ^[1-9][0-9]*$ ]] || [ "$2" -gt 65535 ]; then
                echo "[-] --gdb-port requires a TCP port (1..65535)" >&2
                return 2
            fi
            BTT_GDB=1
            BTT_GDB_PORT="$2"
            BTT_PARSE_SHIFT=2
            ;;
        --sev) BTT_SEV=1 ;;
        --tdx) BTT_TDX=1 ;;
        --reset-vars) BTT_RESET_VARS=1 ;;
        --empty-keys|--own-pk) BTT_EMPTY_KEYS=1 ;;
        --ms-keys) BTT_EMPTY_KEYS=0 ;;
        --nographic) BTT_NOGRAPHIC=1 ;;
        --serial-log)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --serial-log requires a path" >&2
                return 2
            fi
            BTT_SERIAL_LOG="$2"
            BTT_PARSE_SHIFT=2
            ;;
        --qmp)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --qmp requires a socket path" >&2
                return 2
            fi
            BTT_QMP_PATH="$2"
            BTT_PARSE_SHIFT=2
            ;;
        --monitor)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --monitor requires a socket path" >&2
                return 2
            fi
            BTT_MONITOR_PATH="$2"
            BTT_PARSE_SHIFT=2
            ;;
        --boot)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --boot requires an order such as d or order=d" >&2
                return 2
            fi
            BTT_BOOT_ORDER="$2"
            BTT_PARSE_SHIFT=2
            ;;
        --extra-drive)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --extra-drive requires a file path" >&2
                return 2
            fi
            BTT_EXTRA_DRIVES+=("$2")
            BTT_PARSE_SHIFT=2
            ;;
        --option-rom)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --option-rom requires a PCI Option ROM file path" >&2
                return 2
            fi
            BTT_OPTION_ROM="$2"
            BTT_PARSE_SHIFT=2
            ;;
        --arch)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --arch requires x86_64 or aarch64" >&2
                return 2
            fi
            case "$2" in
                x86_64|aarch64) BTT_ARCH="$2" ;;
                *) echo "[-] --arch must be x86_64 or aarch64 (got '$2')" >&2; return 2 ;;
            esac
            BTT_PARSE_SHIFT=2
            ;;
        --dry-run) BTT_DRY_RUN=1 ;;
        *) return 1 ;;
    esac
    return 0
}

qemu_common_init() {
    if [ -z "${BTT_ROOT:-}" ]; then
        echo "[-] qemu_common_init: BTT_ROOT is not set" >&2
        return 1
    fi
    BTT_WORKSPACE="${BTT_WORKSPACE:-$BTT_ROOT/workspace}"
    BTT_ESP_DIR="$BTT_WORKSPACE/esp"
    BTT_IMAGES_DIR="$BTT_WORKSPACE/images"
    BTT_OVMF_DIR="$BTT_WORKSPACE/ovmf"
    BTT_OVMF_CODE="$BTT_OVMF_DIR/CODE.fd"
    BTT_OVMF_VARS="$BTT_OVMF_DIR/VARS.fd"
    BTT_OVMF_STAMP="$BTT_OVMF_DIR/stamp"
    BTT_LOG_DIR="$BTT_WORKSPACE/logs"
    BTT_TPM_BASE="$BTT_WORKSPACE/tpm"
    BTT_TPM_DIR="$BTT_TPM_BASE/$BTT_VM_NAME"
    if [ "$BTT_DRY_RUN" -ne 1 ]; then
        mkdir -p "$BTT_WORKSPACE" "$BTT_ESP_DIR" "$BTT_OVMF_DIR" "$BTT_LOG_DIR"
    fi
    if [ -z "$BTT_DEBUGCON_PATH" ]; then
        BTT_DEBUGCON_PATH="$BTT_LOG_DIR/ovmf_debug.log"
    fi
}

qemu_feature() {
    local name="$1" state="$2" reason="$3"
    BTT_FEATURE_LINES+=("$(printf '%-16s %-10s %s' "$name" "$state" "$reason")")
}

qemu_print_feature_table() {
    echo "========================================================================="
    echo "[+] QEMU lab feature table"
    echo "========================================================================="
    printf "%-16s %-10s %s\n" "feature" "state" "reason"
    local line
    for line in "${BTT_FEATURE_LINES[@]}"; do
        printf "%s\n" "$line"
    done
    echo "========================================================================="
}

qemu_sha256() {
    sha256sum "$1" | awk '{print $1}'
}

qemu_file_size() {
    stat -c%s "$1"
}

# Classify an OVMF CODE or VARS image as 4M or 2M.
qemu_ovmf_family() {
    local path="$1"
    local base size
    base="$(basename "$path")"
    size="$(qemu_file_size "$path")"
    if [[ "$base" == *_4M* ]]; then
        echo "4M"
        return 0
    fi
    if [ "$size" -ge 1048576 ]; then
        if [ "$size" -ge 3000000 ]; then echo "4M"; else echo "2M"; fi
    else
        if [ "$size" -ge 400000 ]; then echo "4M"; else echo "2M"; fi
    fi
}

qemu_first_existing() {
    local candidate
    for candidate in "$@"; do
        if [ -f "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

# Select a matching CODE+VARS pair of the SAME family (4M first, then 2M fallback)
# from one directory so a mixed 4M+2M directory never aborts when a 2M pair exists.
qemu_pair_from_dir() {
    local dir="$1"
    local code="" vars=""
    if [ ! -d "$dir" ]; then
        return 1
    fi

    # 1. Try 4M family pair.
    code="$(qemu_first_existing \
        "$dir/OVMF_CODE_4M.secboot.fd" \
        "$dir/OVMF_CODE_4M.ms.fd" \
        "$dir/OVMF_CODE_4M.fd" || true)"
    if [ "$BTT_EMPTY_KEYS" -eq 1 ]; then
        vars="$(qemu_first_existing "$dir/OVMF_VARS_4M.fd" || true)"
    else
        vars="$(qemu_first_existing "$dir/OVMF_VARS_4M.ms.fd" "$dir/OVMF_VARS_4M.fd" || true)"
    fi
    if [ -n "$code" ] && [ -n "$vars" ] && [ "$(qemu_ovmf_family "$code")" = "4M" ] && [ "$(qemu_ovmf_family "$vars")" = "4M" ]; then
        BTT_OVMF_SRC_CODE="$code"
        BTT_OVMF_SRC_VARS="$vars"
        BTT_OVMF_FAMILY="4M"
        return 0
    fi

    # 2. Fall back to 2M family pair.
    code="$(qemu_first_existing \
        "$dir/OVMF_CODE.secboot.fd" \
        "$dir/OVMF_CODE.ms.fd" \
        "$dir/OVMF_CODE.fd" || true)"
    if [ "$BTT_EMPTY_KEYS" -eq 1 ]; then
        vars="$(qemu_first_existing "$dir/OVMF_VARS.fd" || true)"
    else
        vars="$(qemu_first_existing "$dir/OVMF_VARS.ms.fd" "$dir/OVMF_VARS.fd" || true)"
    fi
    if [ -n "$code" ] && [ -n "$vars" ] && [ "$(qemu_ovmf_family "$code")" = "$(qemu_ovmf_family "$vars")" ]; then
        BTT_OVMF_SRC_CODE="$code"
        BTT_OVMF_SRC_VARS="$vars"
        BTT_OVMF_FAMILY="$(qemu_ovmf_family "$code")"
        return 0
    fi

    return 1
}

qemu_select_aavmf_pair() {
    local code="" vars=""
    code="$(qemu_first_existing \
        "${AAVMF_CODE:-}" \
        /usr/share/AAVMF/AAVMF_CODE.fd \
        /usr/share/AAVMF/AAVMF_CODE.ms.fd \
        /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
        /usr/share/edk2/aarch64/QEMU_EFI-pflash.raw \
        /usr/share/edk2/aarch64/QEMU_EFI.fd || true)"
    vars="$(qemu_first_existing \
        "${AAVMF_VARS:-}" \
        /usr/share/AAVMF/AAVMF_VARS.fd \
        /usr/share/edk2/aarch64/vars-template-pflash.raw || true)"
    if [ -z "$code" ] || [ -z "$vars" ]; then
        echo "[-] No matching AAVMF/QEMU_EFI ARM64 firmware pair found." >&2
        return 1
    fi
    BTT_OVMF_SRC_CODE="$code"
    BTT_OVMF_SRC_VARS="$vars"
    BTT_OVMF_FAMILY="AAVMF"
    return 0
}

qemu_select_ovmf_pair() {
    if [ "$BTT_ARCH" = "aarch64" ]; then
        qemu_select_aavmf_pair
        return $?
    fi
    local dir
    for dir in \
        /usr/share/OVMF \
        /usr/share/edk2/ovmf \
        /usr/share/qemu \
        /usr/share/ovmf \
        "$BTT_ROOT"
    do
        if qemu_pair_from_dir "$dir"; then
            return 0
        fi
    done
    echo "[-] No matching OVMF CODE+VARS pair found under /usr/share/OVMF, /usr/share/edk2/ovmf, /usr/share/qemu, or the repo root." >&2
    return 1
}

qemu_is_default_workspace() {
    [ "$BTT_WORKSPACE" = "$BTT_ROOT/workspace" ]
}

qemu_migrate_root_vars() {
    if ! qemu_is_default_workspace; then
        return 1
    fi
    if [ "$BTT_RESET_VARS" -eq 1 ] || [ -f "$BTT_OVMF_VARS" ]; then
        return 1
    fi
    if [ ! -f "$BTT_ROOT/OVMF_VARS.fd" ]; then
        return 1
    fi
    if [ "$(qemu_ovmf_family "$BTT_ROOT/OVMF_VARS.fd")" != "$BTT_OVMF_FAMILY" ]; then
        echo "[*] Skipping migration of $BTT_ROOT/OVMF_VARS.fd (family differs from $BTT_OVMF_FAMILY)."
        return 1
    fi
    echo "[*] Migrating existing $BTT_ROOT/OVMF_VARS.fd into $BTT_OVMF_VARS"
    cp "$BTT_ROOT/OVMF_VARS.fd" "$BTT_OVMF_VARS"
    if [ -f "$BTT_ROOT/OVMF_CODE.fd" ] && [ ! -f "$BTT_OVMF_CODE" ]; then
        cp "$BTT_ROOT/OVMF_CODE.fd" "$BTT_OVMF_CODE"
    fi
    return 0
}

qemu_write_stamp() {
    cat > "$BTT_OVMF_STAMP" <<EOF
CODE_SRC=$BTT_OVMF_SRC_CODE
CODE_SHA256=$(qemu_sha256 "$BTT_OVMF_SRC_CODE")
CODE_SIZE=$(qemu_file_size "$BTT_OVMF_SRC_CODE")
VARS_SRC=$BTT_OVMF_SRC_VARS
VARS_SHA256=$(qemu_sha256 "$BTT_OVMF_SRC_VARS")
VARS_SIZE=$(qemu_file_size "$BTT_OVMF_SRC_VARS")
FAMILY=$BTT_OVMF_FAMILY
EOF
}

qemu_stamp_field() {
    local key="$1"
    awk -F= -v k="$key" '$1==k {print substr($0, index($0,"=")+1)}' "$BTT_OVMF_STAMP" 2>/dev/null || true
}

qemu_stage_ovmf() {
    qemu_select_ovmf_pair
    local src_code_hash src_stamp_hash vars_stamp_hash vars_now_hash dest_family vars_family
    src_code_hash="$(qemu_sha256 "$BTT_OVMF_SRC_CODE")"
    vars_now_hash="$(qemu_sha256 "$BTT_OVMF_SRC_VARS")"

    if [ -f "$BTT_OVMF_STAMP" ] && [ -f "$BTT_OVMF_CODE" ] && [ -f "$BTT_OVMF_VARS" ] && [ "$BTT_RESET_VARS" -eq 0 ]; then
        src_stamp_hash="$(qemu_stamp_field CODE_SHA256)"
        if [ -n "$src_stamp_hash" ] && [ "$src_stamp_hash" != "$src_code_hash" ]; then
            echo "[-] OVMF CODE source changed ($BTT_OVMF_SRC_CODE)." >&2
            echo "    Stamped: $src_stamp_hash" >&2
            echo "    Current: $src_code_hash" >&2
            echo "    Refusing to mix a new CODE image with an existing VARS store." >&2
            echo "    Re-run with --reset-vars to recopy the VARS template (this drops enrollments)." >&2
            return 1
        fi
        vars_stamp_hash="$(qemu_stamp_field VARS_SHA256)"
        if [ -n "$vars_stamp_hash" ] && [ "$vars_stamp_hash" != "$vars_now_hash" ]; then
            echo "[-] OVMF VARS template changed ($BTT_OVMF_SRC_VARS)." >&2
            echo "    Stamped: $vars_stamp_hash" >&2
            echo "    Current: $vars_now_hash" >&2
            echo "    This happens when switching between --empty-keys and --ms-keys." >&2
            echo "    Re-run with --reset-vars to recopy the new VARS template (this drops enrollments)." >&2
            return 1
        fi
    fi

    if [ "$BTT_DRY_RUN" -eq 1 ]; then
        echo "[*] --dry-run (read-only): would stage $BTT_OVMF_SRC_CODE -> $BTT_OVMF_CODE"
        echo "[*] --dry-run (read-only): would use VARS template $BTT_OVMF_SRC_VARS -> $BTT_OVMF_VARS"
        qemu_feature "firmware" "on" "$BTT_OVMF_SRC_CODE + $(basename "$BTT_OVMF_SRC_VARS") ($BTT_OVMF_FAMILY)"
        return 0
    fi

    mkdir -p "$BTT_OVMF_DIR"
    qemu_migrate_root_vars || true

    cp "$BTT_OVMF_SRC_CODE" "$BTT_OVMF_CODE"
    if [ "$BTT_RESET_VARS" -eq 1 ] || [ ! -f "$BTT_OVMF_VARS" ]; then
        echo "[*] Initializing NVRAM from $BTT_OVMF_SRC_VARS"
        cp "$BTT_OVMF_SRC_VARS" "$BTT_OVMF_VARS"
    else
        echo "[*] Reusing existing NVRAM $BTT_OVMF_VARS"
    fi

    dest_family="$(qemu_ovmf_family "$BTT_OVMF_CODE")"
    vars_family="$(qemu_ovmf_family "$BTT_OVMF_VARS")"
    if [ "$dest_family" != "$vars_family" ]; then
        echo "[-] OVMF family mismatch: CODE is $dest_family ($(qemu_file_size "$BTT_OVMF_CODE") bytes), VARS is $vars_family ($(qemu_file_size "$BTT_OVMF_VARS") bytes)." >&2
        echo "    Refusing to launch. Pass --reset-vars to recopy a matching pair." >&2
        return 1
    fi
    BTT_OVMF_FAMILY="$dest_family"
    qemu_write_stamp

    if qemu_is_default_workspace; then
        cp "$BTT_OVMF_CODE" "$BTT_ROOT/OVMF_CODE.fd"
        cp "$BTT_OVMF_VARS" "$BTT_ROOT/OVMF_VARS.fd"
    fi

    echo "[*] OVMF CODE: $BTT_OVMF_SRC_CODE -> $BTT_OVMF_CODE"
    echo "[*] OVMF VARS: $BTT_OVMF_VARS ($BTT_OVMF_FAMILY pair)"
    qemu_feature "firmware" "on" "$BTT_OVMF_SRC_CODE + $(basename "$BTT_OVMF_SRC_VARS") ($BTT_OVMF_FAMILY)"
}

qemu_has_kvm() {
    [ -e /dev/kvm ] && [ -r /dev/kvm ]
}

# Probe q35 + KVM with a QMP handshake inside a private mktemp -d directory so
# broken /dev/kvm hosts safely fall back to TCG without /tmp socket races.
BTT_KVM_USABLE_CACHED=""
BTT_KVM_PROBE_PID=""
BTT_KVM_PROBE_DIR=""

qemu_kvm_probe_cleanup() {
    if [ -n "${BTT_KVM_PROBE_PID:-}" ]; then
        kill "$BTT_KVM_PROBE_PID" 2>/dev/null || true
        wait "$BTT_KVM_PROBE_PID" 2>/dev/null || true
        BTT_KVM_PROBE_PID=""
    fi
    if [ -n "${BTT_KVM_PROBE_DIR:-}" ] && [ -d "$BTT_KVM_PROBE_DIR" ]; then
        rm -rf "$BTT_KVM_PROBE_DIR"
        BTT_KVM_PROBE_DIR=""
    fi
}

qemu_kvm_usable() {
    if [ -n "$BTT_KVM_USABLE_CACHED" ]; then
        [ "$BTT_KVM_USABLE_CACHED" = "yes" ]
        return
    fi
    if ! qemu_has_kvm; then
        BTT_KVM_USABLE_CACHED="no"
        return 1
    fi
    local sock rc=1
    BTT_KVM_PROBE_DIR="$(mktemp -d)"
    chmod 700 "$BTT_KVM_PROBE_DIR"
    sock="${BTT_KVM_PROBE_DIR}/kvmprobe.sock"
    qemu_register_cleanup
    "$BTT_QEMU_BIN" -display none -machine q35 -m 64 -accel kvm \
        -qmp "unix:$sock,server,nowait" -serial none -monitor none \
        >/dev/null 2>&1 &
    BTT_KVM_PROBE_PID=$!
    local _
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if [ -S "$sock" ]; then
            break
        fi
        if ! kill -0 "$BTT_KVM_PROBE_PID" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if [ -S "$sock" ] && command -v python3 >/dev/null 2>&1; then
        if python3 - "$sock" <<'USVKVMPY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
s.connect(sys.argv[1])
s.recv(4096)
s.sendall(b'{"execute":"qmp_capabilities"}\n')
r = s.recv(4096)
sys.exit(0 if b"return" in r else 1)
USVKVMPY
        then
            rc=0
        fi
    fi
    qemu_kvm_probe_cleanup
    if [ "$rc" -eq 0 ]; then
        BTT_KVM_USABLE_CACHED="yes"
        return 0
    fi
    BTT_KVM_USABLE_CACHED="no"
    return 1
}

qemu_nested_ok() {
    local val path
    for path in /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested; do
        if [ -r "$path" ]; then
            val="$(tr -d '[:space:]' < "$path")"
            case "$val" in
                Y|y|1) return 0 ;;
            esac
        fi
    done
    return 1
}

qemu_host_virt_flag() {
    if [ -d /sys/module/kvm_intel ]; then
        echo "+vmx"
    elif [ -d /sys/module/kvm_amd ]; then
        echo "+svm"
    elif grep -qw vmx /proc/cpuinfo 2>/dev/null; then
        echo "+vmx"
    elif grep -qw svm /proc/cpuinfo 2>/dev/null; then
        echo "+svm"
    else
        echo ""
    fi
}

# Query QEMU CPU property help directly instead of probing -cpu host under TCG.
qemu_hv_passthrough_ok() {
    local help_out
    help_out="$("$BTT_QEMU_BIN" -cpu max,help 2>&1 || true)"
    if printf '%s\n' "$help_out" | grep -qw "hv-passthrough"; then
        return 0
    fi
    return 1
}

qemu_sysfs_truthy() {
    local path="$1"
    local val
    [ -r "$path" ] || return 1
    val="$(tr -d '[:space:]' < "$path")"
    case "$val" in
        Y|y|1) return 0 ;;
    esac
    return 1
}

qemu_sev_available() {
    [ -e /dev/sev ] || [ -e /dev/sev-guest ] || qemu_sysfs_truthy /sys/module/kvm_amd/parameters/sev_snp || qemu_sysfs_truthy /sys/module/kvm_amd/parameters/sev
}

qemu_tdx_available() {
    [ -e /dev/tdx-guest ] || [ -e /dev/tdx_guest ] || qemu_sysfs_truthy /sys/module/kvm_intel/parameters/tdx
}

qemu_swtpm_stop() {
    local pidfile="$BTT_TPM_DIR/swtpm.pid"
    local pid=""
    if [ -n "${BTT_SWTPM_PID:-}" ]; then
        pid="$BTT_SWTPM_PID"
    elif [ -f "$pidfile" ]; then
        pid="$(tr -d '[:space:]' < "$pidfile")"
    fi
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        local _
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    fi
    BTT_SWTPM_PID=""
    if [ -n "${BTT_TPM_DIR:-}" ]; then
        rm -f "$BTT_TPM_DIR/swtpm-sock" "$pidfile"
    fi
}

qemu_cleanup() {
    if [ -n "${BTT_QEMU_PID:-}" ] && kill -0 "$BTT_QEMU_PID" 2>/dev/null; then
        kill -TERM "$BTT_QEMU_PID" 2>/dev/null || true
        sleep 0.2
        if kill -0 "$BTT_QEMU_PID" 2>/dev/null; then
            kill -KILL "$BTT_QEMU_PID" 2>/dev/null || true
        fi
        wait "$BTT_QEMU_PID" 2>/dev/null || true
        BTT_QEMU_PID=""
    fi
    qemu_kvm_probe_cleanup
    qemu_swtpm_stop
}

qemu_register_cleanup() {
    if [ "$BTT_CLEANUP_REGISTERED" -eq 0 ]; then
        trap qemu_cleanup EXIT INT TERM
        BTT_CLEANUP_REGISTERED=1
    fi
}

qemu_swtpm_setup() {
    mkdir -p "$BTT_TPM_DIR"
    if [ -f "$BTT_TPM_DIR/tpm2-00.permall" ]; then
        return 0
    fi
    echo "[*] Authoring swtpm TPM 2.0 state in $BTT_TPM_DIR"
    local log="$BTT_LOG_DIR/swtpm_setup_${BTT_VM_NAME}.log"
    if swtpm_setup --tpm2 --tpm-state "$BTT_TPM_DIR" \
        --create-ek-cert --create-platform-cert --lock-nvram --not-overwrite \
        >"$log" 2>&1
    then
        BTT_TPM_CERTS="ek+platform"
        return 0
    fi
    echo "[*] swtpm_setup with EK/platform certs failed; retrying without certificates."
    if swtpm_setup --tpm2 --tpm-state "$BTT_TPM_DIR" --lock-nvram --not-overwrite \
        >>"$log" 2>&1
    then
        BTT_TPM_CERTS="none (swtpm_localca not usable; PCRs still measured)"
        return 0
    fi
    echo "[-] swtpm_setup failed. See $log" >&2
    tail -n 20 "$log" >&2 || true
    return 1
}

qemu_swtpm_start() {
    local sock="$BTT_TPM_DIR/swtpm-sock"
    local pidfile="$BTT_TPM_DIR/swtpm.pid"
    if [ -S "$sock" ]; then
        qemu_swtpm_stop
    fi
    rm -f "$sock" "$pidfile"
    swtpm socket \
        --tpm2 \
        --tpmstate "dir=$BTT_TPM_DIR" \
        --ctrl "type=unixio,path=$sock" \
        --pid "file=$pidfile" \
        --log "file=$BTT_TPM_DIR/swtpm.log" \
        --daemon
    local _
    for _ in $(seq 1 50); do
        if [ -S "$sock" ]; then
            if [ -f "$pidfile" ]; then
                BTT_SWTPM_PID="$(tr -d '[:space:]' < "$pidfile")"
            fi
            BTT_SWTPM_SOCK="$sock"
            return 0
        fi
        sleep 0.1
    done
    echo "[-] swtpm did not create $sock" >&2
    cat "$BTT_TPM_DIR/swtpm.log" >&2 || true
    return 1
}

qemu_prepare_accel_and_cpu() {
    BTT_HAS_KVM=0
    BTT_NESTED_OK=0
    BTT_VBS_EFFECTIVE="off"
    BTT_ACCEL="tcg"
    BTT_CPU="max"
    BTT_HV_MODE="none"

    if qemu_kvm_usable; then
        BTT_HAS_KVM=1
        BTT_ACCEL="kvm"
        BTT_CPU="host"
        local virt
        virt="$(qemu_host_virt_flag)"
        if [ -n "$virt" ]; then
            BTT_CPU="host,$virt"
        fi
        qemu_feature "kvm" "on" "/dev/kvm usable (QMP probe succeeded)"
    elif qemu_has_kvm; then
        BTT_HAS_KVM=0
        qemu_feature "kvm" "skipped" "/dev/kvm is present but a QMP probe did not respond; TCG fallback"
    else
        qemu_feature "kvm" "off" "/dev/kvm missing or not readable; TCG fallback"
    fi

    if qemu_nested_ok; then
        BTT_NESTED_OK=1
        qemu_feature "nested" "on" "kvm_intel/kvm_amd nested parameter is Y or 1"
    else
        qemu_feature "nested" "off" "nested virtualization is not enabled"
    fi

    local want_vbs=0
    case "$BTT_VBS" in
        on) want_vbs=1 ;;
        off) want_vbs=0 ;;
        auto)
            if [ "$BTT_HAS_KVM" -eq 1 ] && [ "$BTT_NESTED_OK" -eq 1 ]; then
                want_vbs=1
            fi
            ;;
    esac

    if [ "$want_vbs" -eq 1 ]; then
        if [ "$BTT_HAS_KVM" -ne 1 ]; then
            qemu_feature "vbs" "skipped" "--vbs requested but /dev/kvm is not available"
        elif [ "$BTT_NESTED_OK" -ne 1 ]; then
            qemu_feature "vbs" "skipped" "--vbs requested but nested virtualization is off"
        else
            BTT_VBS_EFFECTIVE="on"
            if qemu_hv_passthrough_ok; then
                BTT_CPU="${BTT_CPU},hv-passthrough"
                BTT_HV_MODE="hv-passthrough"
            else
                BTT_CPU="${BTT_CPU},hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-vpindex,hv-runtime,hv-synic,hv-stimer,hv-time,hv-frequencies,hv-tlbflush,hv-ipi"
                BTT_HV_MODE="explicit"
            fi
            qemu_feature "vbs" "on" "KVM + nested, $BTT_HV_MODE (VBS/HVCI guest enlightenments)"
        fi
    elif [ "$BTT_VBS" = "auto" ]; then
        qemu_feature "vbs" "off" "auto: needs both /dev/kvm and nested virtualization"
    else
        qemu_feature "vbs" "off" "not requested (or --vbs off / --no-nested)"
    fi
}

qemu_prepare_iommu() {
    BTT_IOMMU_EFFECTIVE="off"
    if [ "$BTT_IOMMU" -ne 1 ]; then
        qemu_feature "iommu" "off" "not requested"
        return 0
    fi
    if [ "$BTT_HAS_KVM" -ne 1 ]; then
        qemu_feature "iommu" "skipped" "--iommu requires KVM"
        return 0
    fi
    BTT_IOMMU_EFFECTIVE="on"
    qemu_feature "iommu" "on" "intel-iommu intremap=on,caching-mode=on; kernel-irqchip=split"
}

qemu_prepare_smm() {
    BTT_SMM_EFFECTIVE="off"
    if [ "$BTT_SMM" -eq 1 ]; then
        BTT_SMM_EFFECTIVE="on"
        qemu_feature "smm" "on" "-machine q35,smm=on; cfi.pflash01 secure=on"
    else
        qemu_feature "smm" "off" "--no-smm"
    fi
}

qemu_prepare_confidential() {
    BTT_SEV_EFFECTIVE="off"
    BTT_TDX_EFFECTIVE="off"
    if [ "$BTT_SEV" -eq 1 ]; then
        if [ "$BTT_SMM_EFFECTIVE" = "on" ]; then
            qemu_feature "sev" "skipped" "refused: experimental SEV is not mixed with SMM"
        elif ! qemu_sev_available; then
            qemu_feature "sev" "skipped" "no /dev/sev, /dev/sev-guest, or sev_snp/sev module flag"
        else
            qemu_feature "sev" "skipped" "host SEV present, but no tested SEV object line is emitted"
        fi
    else
        qemu_feature "sev" "off" "not requested"
    fi
    if [ "$BTT_TDX" -eq 1 ]; then
        if [ "$BTT_SMM_EFFECTIVE" = "on" ]; then
            qemu_feature "tdx" "skipped" "refused: experimental TDX is not mixed with SMM"
        elif ! qemu_tdx_available; then
            qemu_feature "tdx" "skipped" "no TDX device or kvm_intel tdx parameter"
        else
            qemu_feature "tdx" "skipped" "host TDX present, but no tested TDX object line is emitted"
        fi
    else
        qemu_feature "tdx" "off" "not requested"
    fi
}

qemu_prepare_tpm() {
    BTT_TPM_EFFECTIVE="off"
    BTT_TPM_CERTS=""
    if [ "$BTT_TPM" -ne 1 ]; then
        qemu_feature "tpm" "off" "--no-tpm"
        return 0
    fi
    if ! command -v swtpm >/dev/null 2>&1 || ! command -v swtpm_setup >/dev/null 2>&1; then
        qemu_feature "tpm" "skipped" "swtpm / swtpm_setup not installed"
        return 0
    fi
    if [ "$BTT_DRY_RUN" -eq 1 ]; then
        BTT_TPM_EFFECTIVE="on"
        BTT_SWTPM_SOCK="$BTT_TPM_DIR/swtpm-sock"
        qemu_feature "tpm" "on" "swtpm TPM 2.0 tpm-$BTT_TPM_MODEL (dry-run; state $BTT_TPM_DIR)"
        return 0
    fi
    qemu_register_cleanup
    qemu_swtpm_setup
    qemu_swtpm_start
    BTT_TPM_EFFECTIVE="on"
    local extra="tpm-$BTT_TPM_MODEL, state $BTT_TPM_DIR"
    if [ -n "$BTT_TPM_CERTS" ]; then
        extra="$extra; certs: $BTT_TPM_CERTS"
    fi
    qemu_feature "tpm" "on" "$extra"
}

qemu_build_machine() {
    if [ "$BTT_ARCH" = "aarch64" ]; then
        BTT_MACHINE="virt"
        BTT_SMM_EFFECTIVE="off"
        BTT_IOMMU_EFFECTIVE="off"
        return 0
    fi
    BTT_MACHINE="q35"
    if [ "$BTT_SMM_EFFECTIVE" = "on" ]; then
        BTT_MACHINE="${BTT_MACHINE},smm=on"
    fi
    if [ "$BTT_IOMMU_EFFECTIVE" = "on" ]; then
        BTT_MACHINE="${BTT_MACHINE},kernel-irqchip=split"
    fi
}

qemu_append_fw_cfg() {
    if [ "$BTT_FW_PROTECTIONS" -eq 1 ]; then
        BTT_QEMU_ARGS+=(-fw_cfg "name=opt/ovmf/PcdSetNxForStack,string=yes")
        BTT_QEMU_ARGS+=(-fw_cfg "name=opt/org.tianocore/EnableLegacyLoader,string=no")
        qemu_feature "fw-protections" "on" "opt/ovmf/PcdSetNxForStack=yes, opt/org.tianocore/EnableLegacyLoader=no"
    else
        qemu_feature "fw-protections" "off" "not requested"
    fi
    local spec
    for spec in "${BTT_FW_CFG_ITEMS[@]+"${BTT_FW_CFG_ITEMS[@]}"}"; do
        BTT_QEMU_ARGS+=(-fw_cfg "$spec")
    done
    if [ "${#BTT_FW_CFG_ITEMS[@]}" -gt 0 ]; then
        qemu_feature "fw-cfg" "on" "${#BTT_FW_CFG_ITEMS[@]} pass-through item(s)"
    else
        qemu_feature "fw-cfg" "off" "no extra --fw-cfg items"
    fi
}

qemu_append_smbios() {
    if [ -z "$BTT_SMBIOS_PROFILE" ]; then
        qemu_feature "smbios" "off" "no profile"
        return 0
    fi
    if [ ! -f "$BTT_SMBIOS_PROFILE" ]; then
        echo "[-] SMBIOS profile not found: $BTT_SMBIOS_PROFILE" >&2
        return 1
    fi
    local line count=0
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            ''|\#*) continue ;;
        esac
        if [[ "$line" != type=* ]]; then
            echo "[-] SMBIOS profile line must start with type=: $line" >&2
            return 1
        fi
        BTT_QEMU_ARGS+=(-smbios "$line")
        count=$((count + 1))
    done < "$BTT_SMBIOS_PROFILE"
    qemu_feature "smbios" "on" "$BTT_SMBIOS_PROFILE ($count type line(s))"
}

qemu_append_acpi() {
    local f
    if [ "${#BTT_ACPI_TABLES[@]}" -eq 0 ]; then
        qemu_feature "acpitable" "off" "not requested"
        return 0
    fi
    for f in "${BTT_ACPI_TABLES[@]}"; do
        if [ ! -f "$f" ]; then
            echo "[-] ACPI table not found: $f" >&2
            return 1
        fi
        BTT_QEMU_ARGS+=(-acpitable "file=$f")
    done
    qemu_feature "acpitable" "on" "${#BTT_ACPI_TABLES[@]} table file(s)"
}

qemu_shell_quote() {
    local out="" arg
    for arg in "$@"; do
        out+=" $(printf '%q' "$arg")"
    done
    printf '%s\n' "${out# }"
}

qemu_build_args() {
    BTT_QEMU_ARGS=("$BTT_QEMU_BIN")
    BTT_QEMU_ARGS+=(-machine "$BTT_MACHINE")
    BTT_QEMU_ARGS+=(-accel "$BTT_ACCEL")
    BTT_QEMU_ARGS+=(-cpu "$BTT_CPU")
    BTT_QEMU_ARGS+=(-smp "$BTT_SMP")
    BTT_QEMU_ARGS+=(-m "$BTT_MEM")

    if [ "$BTT_SMM_EFFECTIVE" = "on" ]; then
        BTT_QEMU_ARGS+=(-global "driver=cfi.pflash01,property=secure,value=on")
        BTT_QEMU_ARGS+=(-global "ICH9-LPC.disable_s3=1")
    fi
    BTT_QEMU_ARGS+=(-drive "if=pflash,format=raw,unit=0,file=$BTT_OVMF_CODE,readonly=on")
    BTT_QEMU_ARGS+=(-drive "if=pflash,format=raw,unit=1,file=$BTT_OVMF_VARS")

    if [ "$BTT_TPM_EFFECTIVE" = "on" ]; then
        BTT_QEMU_ARGS+=(-chardev "socket,id=chrtpm,path=$BTT_SWTPM_SOCK")
        BTT_QEMU_ARGS+=(-tpmdev "emulator,id=tpm0,chardev=chrtpm")
        if [ "$BTT_ARCH" = "aarch64" ]; then
            BTT_QEMU_ARGS+=(-device "tpm-tis-device,tpmdev=tpm0")
        elif [ "$BTT_TPM_MODEL" = "tis" ]; then
            BTT_QEMU_ARGS+=(-device "tpm-tis,tpmdev=tpm0")
        else
            BTT_QEMU_ARGS+=(-device "tpm-crb,tpmdev=tpm0")
        fi
    fi

    if [ -n "$BTT_OPTION_ROM" ]; then
        if [ ! -f "$BTT_OPTION_ROM" ] && [ "$BTT_DRY_RUN" -ne 1 ]; then
            echo "[-] --option-rom file not found: $BTT_OPTION_ROM" >&2
            return 1
        fi
        BTT_QEMU_ARGS+=(-netdev "user,id=usvromnet")
        BTT_QEMU_ARGS+=(-device "e1000,netdev=usvromnet,romfile=$BTT_OPTION_ROM")
        qemu_feature "option-rom" "on" "e1000 romfile=$BTT_OPTION_ROM (PCR 2 measurement)"
    else
        qemu_feature "option-rom" "off" "not requested"
    fi

    if [ "$BTT_IOMMU_EFFECTIVE" = "on" ]; then
        BTT_QEMU_ARGS+=(-device "intel-iommu,intremap=on,caching-mode=on")
    fi

    qemu_append_fw_cfg
    qemu_append_smbios
    qemu_append_acpi

    if [ "$BTT_DEBUGCON" -eq 1 ]; then
        if [ "$BTT_DRY_RUN" -ne 1 ]; then
            mkdir -p "$(dirname "$BTT_DEBUGCON_PATH")"
        fi
        BTT_QEMU_ARGS+=(-debugcon "file:$BTT_DEBUGCON_PATH")
        BTT_QEMU_ARGS+=(-global isa-debugcon.iobase=0x402)
        qemu_feature "debugcon" "on" "isa-debugcon 0x402 -> $BTT_DEBUGCON_PATH"
    else
        qemu_feature "debugcon" "off" "not requested"
    fi

    if [ -n "$BTT_SERIAL_LOG" ]; then
        if [ "$BTT_DRY_RUN" -ne 1 ]; then
            mkdir -p "$(dirname "$BTT_SERIAL_LOG")"
        fi
        BTT_QEMU_ARGS+=(-serial "file:$BTT_SERIAL_LOG")
        qemu_feature "serial" "on" "file:$BTT_SERIAL_LOG"
    elif [ "$BTT_NOGRAPHIC" -eq 1 ]; then
        BTT_QEMU_ARGS+=(-serial mon:stdio)
        qemu_feature "serial" "on" "mon:stdio (headless)"
    else
        qemu_feature "serial" "off" "QEMU default"
    fi

    if [ "$BTT_NOGRAPHIC" -eq 1 ]; then
        BTT_QEMU_ARGS+=(-display none)
        qemu_feature "display" "off" "--nographic / -display none"
    elif [ "$BTT_ARCH" = "aarch64" ]; then
        qemu_feature "display" "on" "caller video device (virtio-gpu-pci)"
    else
        qemu_feature "display" "on" "caller video device (-vga std)"
    fi

    if [ -n "$BTT_QMP_PATH" ]; then
        if [ "$BTT_DRY_RUN" -ne 1 ]; then
            mkdir -p "$(dirname "$BTT_QMP_PATH")"
            rm -f "$BTT_QMP_PATH"
        fi
        BTT_QEMU_ARGS+=(-qmp "unix:$BTT_QMP_PATH,server,nowait")
        qemu_feature "qmp" "on" "$BTT_QMP_PATH"
    else
        qemu_feature "qmp" "off" "not requested"
    fi

    if [ -n "$BTT_MONITOR_PATH" ]; then
        if [ "$BTT_DRY_RUN" -ne 1 ]; then
            mkdir -p "$(dirname "$BTT_MONITOR_PATH")"
            rm -f "$BTT_MONITOR_PATH"
        fi
        BTT_QEMU_ARGS+=(-monitor "unix:$BTT_MONITOR_PATH,server,nowait")
        qemu_feature "monitor" "on" "$BTT_MONITOR_PATH"
    else
        qemu_feature "monitor" "off" "not requested"
    fi

    if [ "$BTT_GDB" -eq 1 ]; then
        local port="${BTT_GDB_PORT:-1234}"
        # Bind strictly to loopback so the unauthenticated GDB stub is never exposed on 0.0.0.0.
        BTT_QEMU_ARGS+=(-gdb "tcp:127.0.0.1:$port" -S)
        qemu_feature "gdb" "on" "tcp:127.0.0.1:$port (loopback, waits with -S)"
    else
        qemu_feature "gdb" "off" "not requested"
    fi

    if [ -n "$BTT_BOOT_ORDER" ]; then
        BTT_QEMU_ARGS+=(-boot "$BTT_BOOT_ORDER")
        qemu_feature "boot" "on" "-boot $BTT_BOOT_ORDER"
    else
        qemu_feature "boot" "off" "firmware default boot order"
    fi

    local drv i=0
    for drv in "${BTT_EXTRA_DRIVES[@]+"${BTT_EXTRA_DRIVES[@]}"}"; do
        if [ ! -f "$drv" ] && [ "$BTT_DRY_RUN" -ne 1 ]; then
            echo "[-] --extra-drive file not found: $drv" >&2
            return 1
        fi
        i=$((i + 1))
        BTT_QEMU_ARGS+=(-drive "file=$drv,format=raw,if=none,id=bttextra${i}")
        if [ "$BTT_ARCH" = "aarch64" ]; then
            BTT_QEMU_ARGS+=(-device "virtio-blk-device,drive=bttextra${i},bootindex=${i}")
        else
            BTT_QEMU_ARGS+=(-device "ide-hd,drive=bttextra${i},bootindex=${i}")
        fi
    done
    if [ "${#BTT_EXTRA_DRIVES[@]}" -gt 0 ]; then
        qemu_feature "extra-drive" "on" "${#BTT_EXTRA_DRIVES[@]} raw drive(s)"
    fi

    if [ "${#BTT_EXTRA_ARGS[@]}" -gt 0 ]; then
        BTT_QEMU_ARGS+=("${BTT_EXTRA_ARGS[@]}")
    fi
}

qemu_prepare() {
    if [ "$BTT_ARCH" = "aarch64" ]; then
        BTT_QEMU_BIN="${BTT_QEMU_BIN_AARCH64:-qemu-system-aarch64}"
        BTT_SMM=0
        BTT_IOMMU=0
        BTT_VBS="off"
    fi
    qemu_common_init
    BTT_FEATURE_LINES=()
    if ! command -v "$BTT_QEMU_BIN" >/dev/null 2>&1; then
        echo "[-] $BTT_QEMU_BIN is not on PATH. Run ./check_deps.sh --profile qemu." >&2
        return 2
    fi
    qemu_feature "arch" "$BTT_ARCH" "$BTT_QEMU_BIN"
    qemu_stage_ovmf
    if [ "$BTT_ARCH" = "aarch64" ]; then
        BTT_HAS_KVM=0
        BTT_ACCEL="tcg"
        BTT_CPU="cortex-a57"
        BTT_VBS_EFFECTIVE="off"
        qemu_feature "kvm" "off" "aarch64 TCG cross-emulation"
    else
        qemu_prepare_accel_and_cpu
    fi
    qemu_prepare_smm
    qemu_prepare_iommu
    qemu_prepare_confidential
    qemu_prepare_tpm
    qemu_build_machine
    qemu_build_args
    qemu_print_feature_table
}

qemu_print_command() {
    echo "[*] QEMU command:"
    qemu_shell_quote "${BTT_QEMU_ARGS[@]}"
    if [ "$BTT_TPM" -eq 1 ]; then
        echo "[*] swtpm state directory: $BTT_TPM_DIR"
        echo "[*] swtpm command (started unless --dry-run):"
        qemu_shell_quote swtpm socket --tpm2 --tpmstate "dir=$BTT_TPM_DIR" \
            --ctrl "type=unixio,path=$BTT_TPM_DIR/swtpm-sock" \
            --pid "file=$BTT_TPM_DIR/swtpm.pid" \
            --log "file=$BTT_TPM_DIR/swtpm.log" \
            --daemon
    fi
}

qemu_exec() {
    qemu_print_command
    if [ "$BTT_DRY_RUN" -eq 1 ]; then
        echo "[*] --dry-run: not launching QEMU or swtpm."
        return 0
    fi
    echo "[*] Launching QEMU..."
    local rc=0
    if [ -t 0 ]; then
        "${BTT_QEMU_ARGS[@]}" || rc=$?
    else
        qemu_register_cleanup
        "${BTT_QEMU_ARGS[@]}" <&0 &
        BTT_QEMU_PID=$!
        wait "$BTT_QEMU_PID" || rc=$?
        BTT_QEMU_PID=""
    fi
    if [ -f "$BTT_OVMF_VARS" ] && qemu_is_default_workspace; then
        cp "$BTT_OVMF_VARS" "$BTT_ROOT/OVMF_VARS.fd"
    fi
    return "$rc"
}
