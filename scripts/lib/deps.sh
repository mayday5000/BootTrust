#!/usr/bin/env bash
# Shared multi-platform host dependency probe for BootTrust Toolkit.
# Sourced by lab scripts, check_deps.sh, and deploy_suite.sh. Reports missing
# commands and exact distro install instructions without ever running sudo mid-run.
# shellcheck shell=bash

# Ensure user-space tool dirs and sbin dirs are searchable (mkfs.vfat, ~/.local/bin).
for _btt_p in "${HOME:-}/.local/bin" /usr/local/bin /usr/sbin /sbin; do
    if [ -n "$_btt_p" ] && [ -d "$_btt_p" ]; then
        case ":${PATH}:" in
            *":${_btt_p}:"*) ;;
            *) export PATH="${_btt_p}:${PATH}" ;;
        esac
    fi
done
unset _btt_p

btt_detect_pm() {
    if command -v apt-get >/dev/null 2>&1; then
        echo "apt"
    elif command -v dnf >/dev/null 2>&1; then
        echo "dnf"
    elif command -v pacman >/dev/null 2>&1; then
        echo "pacman"
    elif command -v zypper >/dev/null 2>&1; then
        echo "zypper"
    elif command -v brew >/dev/null 2>&1; then
        echo "brew"
    else
        echo "unknown"
    fi
}

btt_pkg_for_cmd() {
    local pm="$1" cmd="$2"
    case "$pm" in
        apt)
            case "$cmd" in
                openssl)                  echo "openssl" ;;
                uuidgen)                  echo "uuid-runtime" ;;
                xxd)                      echo "xxd" ;;
                cert-to-efi-sig-list|sign-efi-sig-list|hash-to-efi-sig-list) echo "efitools" ;;
                sbattach|sbsign|sbverify) echo "sbsigntool" ;;
                pesign)                   echo "pesign" ;;
                certutil|pk12util)        echo "libnss3-tools" ;;
                xorriso)                  echo "xorriso" ;;
                wimlib-imagex|wimmountrw|wimunmount) echo "wimtools" ;;
                mkfs.vfat|mkfs.fat)       echo "dosfstools" ;;
                mcopy|mmd|mdir)           echo "mtools" ;;
                qemu-system-x86_64)       echo "qemu-system-x86" ;;
                qemu-system-aarch64)      echo "qemu-system-arm" ;;
                qemu-img)                 echo "qemu-utils" ;;
                swtpm|swtpm_setup)        echo "swtpm swtpm-tools" ;;
                tpm2_pcrread)             echo "tpm2-tools" ;;
                x86_64-w64-mingw32-g++)   echo "g++-mingw-w64-x86-64" ;;
                gcc|g++|make)             echo "build-essential" ;;
                python3)                  echo "python3" ;;
                git)                      echo "git" ;;
                nasm)                     echo "nasm" ;;
                iasl)                     echo "acpica-tools" ;;
                curl)                     echo "curl" ;;
                shellcheck)               echo "shellcheck" ;;
                pytest)                   echo "python3-pytest" ;;
                *)                        echo "$cmd" ;;
            esac
            ;;
        dnf)
            case "$cmd" in
                openssl)                  echo "openssl" ;;
                uuidgen)                  echo "util-linux" ;;
                xxd)                      echo "vim-common" ;;
                cert-to-efi-sig-list|sign-efi-sig-list|hash-to-efi-sig-list) echo "efitools" ;;
                sbattach|sbsign|sbverify) echo "sbsigntools" ;;
                pesign)                   echo "pesign" ;;
                certutil|pk12util)        echo "nss-tools" ;;
                xorriso)                  echo "xorriso" ;;
                wimlib-imagex|wimmountrw|wimunmount) echo "wimlib-utils" ;;
                mkfs.vfat|mkfs.fat)       echo "dosfstools" ;;
                mcopy|mmd|mdir)           echo "mtools" ;;
                qemu-system-x86_64)       echo "qemu-system-x86" ;;
                qemu-system-aarch64)      echo "qemu-system-aarch64" ;;
                qemu-img)                 echo "qemu-img" ;;
                swtpm|swtpm_setup)        echo "swtpm swtpm-tools" ;;
                tpm2_pcrread)             echo "tpm2-tools" ;;
                x86_64-w64-mingw32-g++)   echo "mingw64-gcc-c++" ;;
                gcc)                      echo "gcc" ;;
                g++)                      echo "gcc-c++" ;;
                make)                     echo "make" ;;
                python3)                  echo "python3" ;;
                git)                      echo "git" ;;
                nasm)                     echo "nasm" ;;
                iasl)                     echo "acpica-tools" ;;
                curl)                     echo "curl" ;;
                shellcheck)               echo "ShellCheck" ;;
                pytest)                   echo "python3-pytest" ;;
                *)                        echo "$cmd" ;;
            esac
            ;;
        pacman)
            case "$cmd" in
                openssl)                  echo "openssl" ;;
                uuidgen)                  echo "util-linux" ;;
                xxd)                      echo "vim" ;;
                cert-to-efi-sig-list|sign-efi-sig-list|hash-to-efi-sig-list) echo "efitools" ;;
                sbattach|sbsign|sbverify) echo "sbsigntools" ;;
                pesign)                   echo "pesign" ;;
                certutil|pk12util)        echo "nss" ;;
                xorriso)                  echo "xorriso" ;;
                wimlib-imagex|wimmountrw|wimunmount) echo "wimlib" ;;
                mkfs.vfat|mkfs.fat)       echo "dosfstools" ;;
                mcopy|mmd|mdir)           echo "mtools" ;;
                qemu-system-x86_64|qemu-system-aarch64|qemu-img) echo "qemu-full" ;;
                swtpm|swtpm_setup)        echo "swtpm" ;;
                tpm2_pcrread)             echo "tpm2-tools" ;;
                x86_64-w64-mingw32-g++)   echo "mingw-w64-gcc" ;;
                gcc|g++|make)             echo "base-devel" ;;
                python3)                  echo "python" ;;
                git)                      echo "git" ;;
                nasm)                     echo "nasm" ;;
                iasl)                     echo "acpica" ;;
                curl)                     echo "curl" ;;
                shellcheck)               echo "shellcheck" ;;
                pytest)                   echo "python-pytest" ;;
                *)                        echo "$cmd" ;;
            esac
            ;;
        zypper)
            case "$cmd" in
                openssl)                  echo "openssl" ;;
                uuidgen)                  echo "util-linux" ;;
                xxd)                      echo "vim" ;;
                cert-to-efi-sig-list|sign-efi-sig-list|hash-to-efi-sig-list) echo "efitools" ;;
                sbattach|sbsign|sbverify) echo "sbsigntools" ;;
                pesign)                   echo "pesign" ;;
                certutil|pk12util)        echo "mozilla-nss-tools" ;;
                xorriso)                  echo "xorriso" ;;
                wimlib-imagex|wimmountrw|wimunmount) echo "wimtools" ;;
                mkfs.vfat|mkfs.fat)       echo "dosfstools" ;;
                mcopy|mmd|mdir)           echo "mtools" ;;
                qemu-system-x86_64)       echo "qemu-x86" ;;
                qemu-system-aarch64)      echo "qemu-arm" ;;
                qemu-img)                 echo "qemu-tools" ;;
                swtpm|swtpm_setup)        echo "swtpm" ;;
                tpm2_pcrread)             echo "tpm2.0-tools" ;;
                x86_64-w64-mingw32-g++)   echo "mingw64-cross-gcc-c++" ;;
                gcc)                      echo "gcc" ;;
                g++)                      echo "gcc-c++" ;;
                make)                     echo "make" ;;
                python3)                  echo "python3" ;;
                git)                      echo "git" ;;
                nasm)                     echo "nasm" ;;
                iasl)                     echo "acpica" ;;
                curl)                     echo "curl" ;;
                shellcheck)               echo "ShellCheck" ;;
                pytest)                   echo "python3-pytest" ;;
                *)                        echo "$cmd" ;;
            esac
            ;;
        brew)
            case "$cmd" in
                openssl)                  echo "openssl@3" ;;
                xorriso)                  echo "xorriso" ;;
                wimlib-imagex)            echo "wimlib" ;;
                mkfs.vfat|mkfs.fat)       echo "dosfstools" ;;
                mcopy|mmd|mdir)           echo "mtools" ;;
                qemu-system-x86_64|qemu-system-aarch64|qemu-img) echo "qemu" ;;
                swtpm|swtpm_setup)        echo "swtpm" ;;
                x86_64-w64-mingw32-g++)   echo "mingw-w64" ;;
                nasm)                     echo "nasm" ;;
                iasl)                     echo "acpica" ;;
                shellcheck)               echo "shellcheck" ;;
                *)                        echo "$cmd" ;;
            esac
            ;;
        *)
            echo "$cmd"
            ;;
    esac
}

# Verify every listed command is on PATH. If any are absent, print a clear
# report with exact distro install guidance and exit 2.
btt_require_cmds() {
    local missing=() cmd pm pkg pkgs=() seen=" "
    for cmd in "$@"; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            missing+=("$cmd")
        fi
    done
    if [ "${#missing[@]}" -eq 0 ]; then
        return 0
    fi

    pm="$(btt_detect_pm)"
    echo "[-] Missing required host command(s): ${missing[*]}" >&2
    for cmd in "${missing[@]}"; do
        for pkg in $(btt_pkg_for_cmd "$pm" "$cmd"); do
            case "$seen" in
                *" $pkg "*) ;;
                *) pkgs+=("$pkg"); seen+="$pkg " ;;
            esac
        done
    done
    case "$pm" in
        apt)
            echo "    Debian/Ubuntu: sudo apt-get update && sudo apt-get install -y ${pkgs[*]}" >&2
            ;;
        dnf)
            echo "    Fedora/RHEL:   sudo dnf install -y ${pkgs[*]}" >&2
            ;;
        pacman)
            echo "    Arch Linux:    sudo pacman -Sy --needed ${pkgs[*]}" >&2
            ;;
        zypper)
            echo "    openSUSE:      sudo zypper install -y ${pkgs[*]}" >&2
            ;;
        brew)
            echo "    macOS (brew):  brew install ${pkgs[*]}" >&2
            ;;
        *)
            echo "    Install packages providing: ${missing[*]}" >&2
            ;;
    esac
    echo "    Run ./check_deps.sh or ./deploy_suite.sh --check for a full host report." >&2
    return 2
}
