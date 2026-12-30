#!/usr/bin/env bash
# Shared host capability, toolchain version, library, and firmware auto-detection
# library for BootTrust Toolkit. Strictly read-only (never modifies disk).
# Sourced by check_deps.sh and deploy_suite.sh.
# shellcheck shell=bash
# shellcheck disable=SC2034  # Exported BTT_* probe state is read by callers

# Compare dotted numeric versions: returns 0 iff $1 >= $2.
btt_ver_ge() {
    local a="$1" b="$2"
    [ -n "$a" ] && [ -n "$b" ] || return 1
    local first
    first="$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n 1)"
    [ "$first" = "$b" ]
}

btt_detect_os() {
    BTT_OS_KERNEL="$(uname -s 2>/dev/null || echo unknown)"
    BTT_HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
    BTT_DISTRO_ID="unknown"
    BTT_DISTRO_VERSION="unknown"
    if [ -r /etc/os-release ]; then
        BTT_DISTRO_ID="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release)"
        BTT_DISTRO_VERSION="$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release)"
    elif [ "$BTT_OS_KERNEL" = "Darwin" ]; then
        BTT_DISTRO_ID="macos"
        BTT_DISTRO_VERSION="$(sw_vers -productVersion 2>/dev/null || echo unknown)"
    fi

    BTT_PM="$(btt_detect_pm)"
    if [ "$(id -u)" -eq 0 ]; then
        BTT_PRIVILEGE="root"
    elif command -v sudo >/dev/null 2>&1; then
        if sudo -n true >/dev/null 2>&1; then
            BTT_PRIVILEGE="sudo-nopass"
        else
            BTT_PRIVILEGE="sudo"
        fi
    else
        BTT_PRIVILEGE="user"
    fi
}

btt_detect_host_caps() {
    if [ -c /dev/kvm ]; then
        if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
            BTT_KVM="rw"
        else
            BTT_KVM="present-no-rw"
        fi
    else
        BTT_KVM="absent"
    fi

    BTT_NESTED_VIRT="unknown"
    local nf
    for nf in /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested; do
        if [ -r "$nf" ]; then
            local nv
            nv="$(cat "$nf" 2>/dev/null || echo "")"
            case "$nv" in
                Y|y|1) BTT_NESTED_VIRT="yes" ;;
                N|n|0) BTT_NESTED_VIRT="no" ;;
            esac
            break
        fi
    done

    if [ -c /dev/fuse ] && [ -r /dev/fuse ] && [ -w /dev/fuse ] && command -v fusermount >/dev/null 2>&1; then
        BTT_FUSE="ready"
    else
        BTT_FUSE="unavailable"
    fi

    if [ -n "${TMPDIR:-}" ] && [ -d "${TMPDIR}" ] && [ -w "${TMPDIR}" ]; then
        BTT_TMPDIR="$TMPDIR"
    elif [ -d /tmp ] && [ -w /tmp ]; then
        BTT_TMPDIR="/tmp"
    else
        BTT_TMPDIR="/var/tmp"
    fi
}

btt_detect_firmware() {
    local suite_root="${1:-.}"
    BTT_OVMF_CODE=""
    BTT_OVMF_VARS=""
    BTT_OVMF_VARS_MS=""
    BTT_AAVMF_CODE=""
    BTT_AAVMF_VARS=""
    BTT_SHELL_EFI_FOUND=""

    local c
    for c in \
        "${OVMF_CODE:-}" \
        /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
        /usr/share/OVMF/OVMF_CODE_4M.fd \
        /usr/share/OVMF/OVMF_CODE.secboot.fd \
        /usr/share/OVMF/OVMF_CODE.fd \
        /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd \
        /usr/share/edk2/ovmf/OVMF_CODE.fd \
        /usr/share/edk2-ovmf/x64/OVMF_CODE.secboot.fd \
        /usr/share/edk2-ovmf/x64/OVMF_CODE.fd \
        /usr/share/qemu/OVMF_CODE.fd
    do
        if [ -n "$c" ] && [ -f "$c" ]; then
            BTT_OVMF_CODE="$c"
            break
        fi
    done

    for c in \
        "${OVMF_VARS:-}" \
        /usr/share/OVMF/OVMF_VARS_4M.fd \
        /usr/share/OVMF/OVMF_VARS.fd \
        /usr/share/edk2/ovmf/OVMF_VARS.fd \
        /usr/share/edk2-ovmf/x64/OVMF_VARS.fd \
        /usr/share/qemu/OVMF_VARS.fd
    do
        if [ -n "$c" ] && [ -f "$c" ]; then
            BTT_OVMF_VARS="$c"
            break
        fi
    done

    for c in \
        /usr/share/OVMF/OVMF_VARS_4M.ms.fd \
        /usr/share/OVMF/OVMF_VARS.ms.fd \
        /usr/share/edk2/ovmf/OVMF_VARS.secboot.fd
    do
        if [ -f "$c" ]; then
            BTT_OVMF_VARS_MS="$c"
            break
        fi
    done

    for c in \
        "${AAVMF_CODE:-}" \
        /usr/share/AAVMF/AAVMF_CODE.fd \
        /usr/share/AAVMF/AAVMF_CODE.ms.fd \
        /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
        /usr/share/edk2/aarch64/QEMU_EFI-pflash.raw \
        /usr/share/edk2/aarch64/QEMU_EFI.fd \
        /usr/share/edk2-armvirt/aarch64/QEMU_CODE.fd
    do
        if [ -n "$c" ] && [ -f "$c" ]; then
            BTT_AAVMF_CODE="$c"
            break
        fi
    done

    for c in \
        "${AAVMF_VARS:-}" \
        /usr/share/AAVMF/AAVMF_VARS.fd \
        /usr/share/edk2/aarch64/vars-template-pflash.raw \
        /usr/share/edk2-armvirt/aarch64/QEMU_VARS.fd
    do
        if [ -n "$c" ] && [ -f "$c" ]; then
            BTT_AAVMF_VARS="$c"
            break
        fi
    done

    for c in \
        "${BTT_SHELL_EFI:-}" \
        "${suite_root}/uefi/build/Shell.efi" \
        /usr/share/ovmf/Shell.efi \
        /usr/share/edk2-shell/x64/Shell.efi \
        /usr/share/edk2/ovmf/Shell.efi \
        /usr/share/edk2-ovmf/x64/Shell.efi \
        /usr/share/efi-shell-x64/shellx64.efi \
        /usr/lib/edk2-shell/x64/Shell.efi
    do
        if [ -n "$c" ] && [ -f "$c" ]; then
            BTT_SHELL_EFI_FOUND="$c"
            break
        fi
    done
}

btt_detect_edk2_and_libs() {
    BTT_EDK2_FOUND=""
    BTT_EDK2_BASETOOLS="no"
    BTT_EFI_INC_FOUND=""
    BTT_EFI_LIBDIR_FOUND=""
    BTT_UUID_HEADER="no"
    BTT_LIBTSS_SWTPM="no"

    local c
    for c in "${EDK2_ROOT:-}" "${HOME:-}/src/edk2" /opt/edk2; do
        if [ -n "$c" ] && [ -f "$c/edksetup.sh" ]; then
            BTT_EDK2_FOUND="$c"
            if [ -x "$c/BaseTools/Source/C/bin/GenFw" ]; then
                BTT_EDK2_BASETOOLS="yes"
            fi
            if [ -z "${BTT_SHELL_EFI_FOUND:-}" ]; then
                local shc
                for shc in \
                    "$c/Build/Shell/RELEASE_GCC5/X64/ShellPkg/Application/Shell/Shell/OUTPUT/Shell.efi" \
                    "$c/Build/Shell/DEBUG_GCC5/X64/ShellPkg/Application/Shell/Shell/OUTPUT/Shell.efi"
                do
                    if [ -f "$shc" ]; then
                        BTT_SHELL_EFI_FOUND="$shc"
                        break
                    fi
                done
            fi
            break
        fi
    done

    for c in \
        "${EFI_INC:-}" \
        /usr/include/efi \
        "${HOME:-}/.local/lib/btt-tools/root/usr/include/efi" \
        "${HOME:-}/.local/lib/usv-tools/root/usr/include/efi"
    do
        if [ -n "$c" ] && [ -f "$c/efi.h" ]; then
            BTT_EFI_INC_FOUND="$c"
            break
        fi
    done

    for c in \
        "${EFI_LIBDIR:-}" \
        /usr/lib \
        /usr/lib64 \
        /usr/lib/x86_64-linux-gnu \
        "${HOME:-}/.local/lib/btt-tools/root/usr/lib" \
        "${HOME:-}/.local/lib/usv-tools/root/usr/lib"
    do
        if [ -n "$c" ] && [ -f "$c/crt0-efi-x86_64.o" ]; then
            BTT_EFI_LIBDIR_FOUND="$c"
            break
        fi
    done

    for c in /usr/include/uuid/uuid.h /usr/local/include/uuid/uuid.h; do
        if [ -f "$c" ]; then
            BTT_UUID_HEADER="yes"
            break
        fi
    done

    for c in \
        /usr/lib/x86_64-linux-gnu/libtss2-tcti-swtpm.so* \
        /usr/lib64/libtss2-tcti-swtpm.so* \
        /usr/lib/libtss2-tcti-swtpm.so*
    do
        if [ -e "$c" ]; then
            BTT_LIBTSS_SWTPM="yes"
            break
        fi
    done
}

btt_detect_tool_versions() {
    BTT_PYTHON_VER=""
    BTT_NASM_VER=""
    BTT_NASM_EDK2_OK="missing"
    BTT_EFITOOLS_VER=""
    BTT_EFITOOLS_AUTH_QUIRK="no"
    BTT_SWTPM_VER=""
    BTT_QEMU_X86_VER=""
    BTT_QEMU_AA64_VER=""
    BTT_MINGW_VER=""
    BTT_MINGW_STATIC_OK="missing"

    if command -v python3 >/dev/null 2>&1; then
        BTT_PYTHON_VER="$(python3 -V 2>&1 | awk '{print $2}')"
    fi

    if command -v nasm >/dev/null 2>&1; then
        BTT_NASM_VER="$(nasm -v 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
        if [ -n "$BTT_NASM_VER" ] && btt_ver_ge "$BTT_NASM_VER" "2.15"; then
            BTT_NASM_EDK2_OK="yes"
        else
            BTT_NASM_EDK2_OK="too-old"
        fi
    fi

    if command -v sign-efi-sig-list >/dev/null 2>&1; then
        BTT_EFITOOLS_VER="$(sign-efi-sig-list --version 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
        if [ -z "$BTT_EFITOOLS_VER" ] && command -v dpkg-query >/dev/null 2>&1; then
            BTT_EFITOOLS_VER="$(dpkg-query -W -f='${Version}\n' efitools 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
        fi
        if [ -z "$BTT_EFITOOLS_VER" ] && command -v rpm >/dev/null 2>&1; then
            BTT_EFITOOLS_VER="$(rpm -q --qf '%{VERSION}\n' efitools 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
        fi
        if [ -n "$BTT_EFITOOLS_VER" ] && ! btt_ver_ge "$BTT_EFITOOLS_VER" "1.9.2"; then
            BTT_EFITOOLS_AUTH_QUIRK="yes"
        fi
    fi

    if command -v swtpm >/dev/null 2>&1; then
        BTT_SWTPM_VER="$(swtpm --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
    fi

    if command -v qemu-system-x86_64 >/dev/null 2>&1; then
        BTT_QEMU_X86_VER="$(qemu-system-x86_64 --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
    fi

    if command -v qemu-system-aarch64 >/dev/null 2>&1; then
        BTT_QEMU_AA64_VER="$(qemu-system-aarch64 --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
    fi

    if command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
        BTT_MINGW_VER="$(x86_64-w64-mingw32-g++ --version 2>/dev/null | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
        BTT_MINGW_STATIC_OK="yes"
    fi
}

btt_profile_cmds() {
    local profile="$1"
    BTT_PROFILE_CMDS=()
    case "$profile" in
        minimal|core|audit)
            BTT_PROFILE_CMDS=(openssl python3 xxd uuidgen curl)
            ;;
        signing)
            BTT_PROFILE_CMDS=(cert-to-efi-sig-list sbattach sbsign sbverify pesign certutil pk12util)
            ;;
        qemu)
            BTT_PROFILE_CMDS=(qemu-system-x86_64 qemu-img swtpm swtpm_setup)
            ;;
        aarch64)
            BTT_PROFILE_CMDS=(qemu-system-aarch64 qemu-img swtpm swtpm_setup)
            ;;
        iso)
            BTT_PROFILE_CMDS=(xorriso wimlib-imagex mkfs.vfat mcopy mmd mdir)
            ;;
        edk2)
            BTT_PROFILE_CMDS=(gcc g++ make git nasm iasl)
            ;;
        win32)
            BTT_PROFILE_CMDS=(x86_64-w64-mingw32-g++)
            ;;
        labs)
            BTT_PROFILE_CMDS=(
                openssl python3 xxd uuidgen
                cert-to-efi-sig-list sbattach sbsign sbverify pesign certutil pk12util
                qemu-system-x86_64 qemu-img swtpm swtpm_setup
                xorriso mkfs.vfat mcopy mmd mdir
            )
            ;;
        all)
            BTT_PROFILE_CMDS=(
                openssl python3 xxd uuidgen curl
                cert-to-efi-sig-list sbattach sbsign sbverify pesign certutil pk12util
                qemu-system-x86_64 qemu-img swtpm swtpm_setup
                xorriso wimlib-imagex mkfs.vfat mcopy mmd mdir
                gcc g++ make git nasm iasl
                x86_64-w64-mingw32-g++
            )
            ;;
        *)
            return 1
            ;;
    esac
    return 0
}

btt_probe_profile_cmds() {
    local profile="$1"
    btt_profile_cmds "$profile" || return 1
    BTT_PRESENT_CMDS=()
    BTT_MISSING_CMDS=()
    local cmd
    for cmd in "${BTT_PROFILE_CMDS[@]}"; do
        if command -v "$cmd" >/dev/null 2>&1; then
            BTT_PRESENT_CMDS+=("$cmd")
        else
            BTT_MISSING_CMDS+=("$cmd")
        fi
    done
    return 0
}

btt_detect_all() {
    local suite_root="${1:-.}"
    local profile="${2:-all}"
    btt_detect_os
    btt_detect_host_caps
    btt_detect_firmware "$suite_root"
    btt_detect_edk2_and_libs
    btt_detect_tool_versions
    btt_probe_profile_cmds "$profile"
}

btt_emit_detect_json() {
    local profile="$1"
    local present_csv="" missing_csv=""
    if [ "${#BTT_PRESENT_CMDS[@]}" -gt 0 ]; then
        present_csv="$(printf '%s\n' "${BTT_PRESENT_CMDS[@]}")"
    fi
    if [ "${#BTT_MISSING_CMDS[@]}" -gt 0 ]; then
        missing_csv="$(printf '%s\n' "${BTT_MISSING_CMDS[@]}")"
    fi
    BTT_J_PROFILE="$profile" \
    BTT_J_PRESENT="$present_csv" \
    BTT_J_MISSING="$missing_csv" \
    BTT_OS_KERNEL="$BTT_OS_KERNEL" \
    BTT_HOST_ARCH="$BTT_HOST_ARCH" \
    BTT_DISTRO_ID="$BTT_DISTRO_ID" \
    BTT_DISTRO_VERSION="$BTT_DISTRO_VERSION" \
    BTT_PM="$BTT_PM" \
    BTT_PRIVILEGE="$BTT_PRIVILEGE" \
    BTT_KVM="$BTT_KVM" \
    BTT_NESTED_VIRT="$BTT_NESTED_VIRT" \
    BTT_FUSE="$BTT_FUSE" \
    BTT_TMPDIR="$BTT_TMPDIR" \
    BTT_OVMF_CODE="$BTT_OVMF_CODE" \
    BTT_OVMF_VARS="$BTT_OVMF_VARS" \
    BTT_OVMF_VARS_MS="$BTT_OVMF_VARS_MS" \
    BTT_AAVMF_CODE="$BTT_AAVMF_CODE" \
    BTT_AAVMF_VARS="$BTT_AAVMF_VARS" \
    BTT_SHELL_EFI_FOUND="$BTT_SHELL_EFI_FOUND" \
    BTT_EDK2_FOUND="$BTT_EDK2_FOUND" \
    BTT_EDK2_BASETOOLS="$BTT_EDK2_BASETOOLS" \
    BTT_EFI_INC_FOUND="$BTT_EFI_INC_FOUND" \
    BTT_EFI_LIBDIR_FOUND="$BTT_EFI_LIBDIR_FOUND" \
    BTT_UUID_HEADER="$BTT_UUID_HEADER" \
    BTT_LIBTSS_SWTPM="$BTT_LIBTSS_SWTPM" \
    BTT_PYTHON_VER="$BTT_PYTHON_VER" \
    BTT_NASM_VER="$BTT_NASM_VER" \
    BTT_NASM_EDK2_OK="$BTT_NASM_EDK2_OK" \
    BTT_EFITOOLS_VER="$BTT_EFITOOLS_VER" \
    BTT_EFITOOLS_AUTH_QUIRK="$BTT_EFITOOLS_AUTH_QUIRK" \
    BTT_SWTPM_VER="$BTT_SWTPM_VER" \
    BTT_QEMU_X86_VER="$BTT_QEMU_X86_VER" \
    BTT_QEMU_AA64_VER="$BTT_QEMU_AA64_VER" \
    BTT_MINGW_VER="$BTT_MINGW_VER" \
    python3 - <<'PYEOF'
import json, os, shutil

def lines(name):
    raw = os.environ.get(name, "").strip()
    return [x for x in raw.splitlines() if x]

present = lines("BTT_J_PRESENT")
missing = lines("BTT_J_MISSING")
doc = {
    "profile": os.environ["BTT_J_PROFILE"],
    "host": {
        "kernel": os.environ["BTT_OS_KERNEL"],
        "arch": os.environ["BTT_HOST_ARCH"],
        "distro": os.environ["BTT_DISTRO_ID"],
        "distro_version": os.environ["BTT_DISTRO_VERSION"],
        "package_manager": os.environ["BTT_PM"],
        "privilege": os.environ["BTT_PRIVILEGE"],
    },
    "capabilities": {
        "kvm": os.environ["BTT_KVM"],
        "nested_virt": os.environ["BTT_NESTED_VIRT"],
        "fuse": os.environ["BTT_FUSE"],
        "tmpdir": os.environ["BTT_TMPDIR"],
        "uuid_header": os.environ["BTT_UUID_HEADER"] == "yes",
        "libtss2_tcti_swtpm": os.environ["BTT_LIBTSS_SWTPM"] == "yes",
    },
    "firmware": {
        "ovmf_code": os.environ["BTT_OVMF_CODE"] or None,
        "ovmf_vars": os.environ["BTT_OVMF_VARS"] or None,
        "ovmf_vars_ms": os.environ["BTT_OVMF_VARS_MS"] or None,
        "aavmf_code": os.environ["BTT_AAVMF_CODE"] or None,
        "aavmf_vars": os.environ["BTT_AAVMF_VARS"] or None,
        "shell_efi": os.environ["BTT_SHELL_EFI_FOUND"] or None,
    },
    "toolchains": {
        "edk2_root": os.environ["BTT_EDK2_FOUND"] or None,
        "edk2_basetools_built": os.environ["BTT_EDK2_BASETOOLS"] == "yes",
        "efi_inc": os.environ["BTT_EFI_INC_FOUND"] or None,
        "efi_libdir": os.environ["BTT_EFI_LIBDIR_FOUND"] or None,
        "python": os.environ["BTT_PYTHON_VER"] or None,
        "nasm": os.environ["BTT_NASM_VER"] or None,
        "nasm_edk2_ok": os.environ["BTT_NASM_EDK2_OK"],
        "efitools": os.environ["BTT_EFITOOLS_VER"] or None,
        "efitools_contentinfo_quirk": os.environ["BTT_EFITOOLS_AUTH_QUIRK"] == "yes",
        "swtpm": os.environ["BTT_SWTPM_VER"] or None,
        "qemu_x86_64": os.environ["BTT_QEMU_X86_VER"] or None,
        "qemu_aarch64": os.environ["BTT_QEMU_AA64_VER"] or None,
        "mingw_gxx": os.environ["BTT_MINGW_VER"] or None,
    },
    "commands": {
        "present": {c: shutil.which(c) for c in present},
        "missing": missing,
        "present_count": len(present),
        "missing_count": len(missing),
    },
    "ready": len(missing) == 0,
}
print(json.dumps(doc, indent=2))
PYEOF
}
