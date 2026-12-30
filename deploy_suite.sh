#!/usr/bin/env bash
# BootTrust Toolkit — deploy_suite.sh
# Single unified, idempotent, multi-platform suite deployer with deep host
# auto-detection (OS, package manager, privilege tier, tool versions, libraries,
# firmware images, KVM/nested-virt/FUSE, and hash-gated artifact staging).
#
# Preserves backward-compatible EDK2-only deployment via --uefi-only (or
# delegates to deploy_uefi_apps.sh when invoked with --uefi-only).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
# shellcheck source=scripts/lib/detect_env.sh
source "$ROOT/scripts/lib/detect_env.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
PROFILE="all"
MODE="auto"
DO_INSTALL=0
CHECK_ONLY=0
DRY_RUN=0
AS_JSON=0
UEFI_ONLY=0
INIT_CERTS=0
FORCE_CERTS=0
REBUILD=0
DO_VERIFY=0

PrintHelp() {
    cat <<EOF
Usage: $0 [options] [-h|--help]

Single unified, idempotent deployer for BootTrust Toolkit. Auto-detects
installed tools, versions, libraries, OVMF/AAVMF firmware, EDK2 checkouts, and
prebuilt release/ artifacts; never overwrites keys or rebuilds unchanged sources.

Options:
  --profile NAME   Target workflow profile:
                   minimal|audit|signing|qemu|aarch64|iso|edk2|win32|labs|all (default: all)
  --mode MODE      Provisioning strategy:
                   auto       Detect system vs userspace automatically (default)
                   system     Use distro package manager (apt/dnf/pacman/zypper/brew) with --install
                   userspace  Never run sudo; prefer user-space tools in ~/.local
                   offline    Zero network calls; stage & verify prebuilt release/ binaries
  --install        Opt-in installation of missing packages/tools (never runs silently).
  --check          Strictly read-only probe: report host readiness and exit 0 (ready) or 2 (missing).
  --dry-run        Strictly read-only: show planned idempotent actions without modifying disk.
  --json           Emit machine-readable JSON discovery + deployment plan report.
  --uefi-only      Delegate directly to deploy_uefi_apps.sh (legacy EDK2-only workflow).
  --init-certs     Initialize workspace/certs via setup_certs.sh if keys do not yet exist.
  --force-certs    Allow --init-certs to regenerate existing lab keys (explicit opt-in).
  --rebuild        Force recompilation of Win32 / UEFI targets even if source hashes match.
  --verify         Run release/SHA256SUMS.txt integrity check and smoke verification at the end.
  -h, --help       Show this help and exit 0 (strictly side-effect-free).

Environment:
  BTT_WORKSPACE     Workspace root (default: ./workspace)
  EDK2_ROOT         Optional existing EDK2 checkout path
  BTT_SHELL_EFI     Optional UEFI Shell.efi path
  TARGET_ARCH       EDK2 target arch: X64 or AARCH64 (default: X64)
  BUILD_TARGET      EDK2 build target: RELEASE or DEBUG (default: RELEASE)

Exit codes:
  0  Deployment / probe succeeded (or --help)
  1  Invalid option or build/verification failure
  2  Required host commands missing in --check or non-install mode
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --profile)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --profile requires a value." >&2; exit 1
            fi
            PROFILE="$2"; shift 2 ;;
        --mode)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --mode requires auto, system, userspace, or offline." >&2; exit 1
            fi
            MODE="$2"; shift 2 ;;
        --offline)      MODE="offline"; shift ;;
        --install)      DO_INSTALL=1; shift ;;
        --check)        CHECK_ONLY=1; shift ;;
        --dry-run)      DRY_RUN=1; shift ;;
        --json)         AS_JSON=1; shift ;;
        --uefi-only)    UEFI_ONLY=1; shift ;;
        --init-certs)   INIT_CERTS=1; shift ;;
        --force-certs)  FORCE_CERTS=1; shift ;;
        --rebuild)      REBUILD=1; shift ;;
        --verify)       DO_VERIFY=1; shift ;;
        -h|--help)      PrintHelp; exit 0 ;;
        *)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
    esac
done

case "$MODE" in
    auto|system|userspace|offline) ;;
    *) echo "[-] Invalid --mode: $MODE (expected auto|system|userspace|offline)" >&2; exit 1 ;;
esac

if [ "$FORCE_CERTS" -eq 1 ] && [ "$INIT_CERTS" -eq 0 ]; then
    echo "[-] --force-certs requires --init-certs (refusing implicit key regeneration)." >&2
    exit 1
fi

if [ "$UEFI_ONLY" -eq 1 ]; then
    exec "$ROOT/deploy_uefi_apps.sh"
fi

if ! btt_detect_all "$ROOT" "$PROFILE"; then
    echo "[-] Invalid --profile: $PROFILE" >&2
    PrintHelp >&2
    exit 1
fi

# Resolve effective mode when MODE=auto.
EFFECTIVE_MODE="$MODE"
if [ "$EFFECTIVE_MODE" = "auto" ]; then
    if [ "$BTT_PRIVILEGE" = "root" ] || [ "$BTT_PRIVILEGE" = "sudo-nopass" ]; then
        EFFECTIVE_MODE="system"
    else
        EFFECTIVE_MODE="userspace"
    fi
fi

# Compute deterministic SHA-256 source stamps for idempotent hash-gated builds.
compute_tree_hash() {
    local dir="$1"
    shift
    python3 - "$dir" "$@" <<'PYEOF'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
patterns = sys.argv[2:]
h = hashlib.sha256()
files = []
for pat in patterns:
    files.extend(root.glob(pat))
for p in sorted({f.resolve(): f for f in files if f.is_file()}.values(), key=lambda x: str(x)):
    h.update(str(p.relative_to(root)).encode("utf-8"))
    h.update(b"\x00")
    h.update(p.read_bytes())
    h.update(b"\x00")
print(h.hexdigest())
PYEOF
}

WIN32_STAMP_NOW="$(compute_tree_hash "$ROOT/win32" "*.cpp" "*.h")"
UEFI_STAMP_NOW="$(compute_tree_hash "$ROOT/uefi" "*/*.c" "*/*.inf" "*/*.h")"

STAMPS_DIR="${BTT_WORKSPACE}/.deploy_stamps"
WIN32_STAMP_OLD=""
UEFI_STAMP_OLD=""
[ -f "${STAMPS_DIR}/win32.sha256" ] && WIN32_STAMP_OLD="$(cat "${STAMPS_DIR}/win32.sha256")"
[ -f "${STAMPS_DIR}/uefi.sha256" ]  && UEFI_STAMP_OLD="$(cat "${STAMPS_DIR}/uefi.sha256")"

WIN32_EXES=(
    AuditMeasuredBootLog.exe
    DumpNtfsVolume.exe
    LowLevelBootTools.exe
    ParseSmBios.exe
    VerifyRuntimeBoundaries.exe
    WinVerifyTrust.exe
)
UEFI_EFIS=(
    SecureManagerApp.efi
    SignatureParserApp.efi
    LabShimApp.efi
)

all_present_in() {
    local dir="$1"; shift
    local f
    for f in "$@"; do
        [ -f "$dir/$f" ] || return 1
    done
    return 0
}

# Decide idempotent action per component.
PLAN_WIN32="skip-up-to-date"
if [ "$PROFILE" = "all" ] || [ "$PROFILE" = "win32" ] || [ "$PROFILE" = "iso" ] || [ "$PROFILE" = "labs" ]; then
    if [ "$EFFECTIVE_MODE" != "offline" ] && command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
        if [ "$REBUILD" -eq 1 ] || [ "$WIN32_STAMP_NOW" != "$WIN32_STAMP_OLD" ] || ! all_present_in "${BTT_WORKSPACE}/win32" "${WIN32_EXES[@]}"; then
            PLAN_WIN32="build-mingw"
        fi
    elif all_present_in "$ROOT/release/win32" "${WIN32_EXES[@]}"; then
        if [ "$REBUILD" -eq 1 ] || ! all_present_in "${BTT_WORKSPACE}/win32" "${WIN32_EXES[@]}"; then
            PLAN_WIN32="stage-release"
        fi
    else
        PLAN_WIN32="unavailable"
    fi
else
    PLAN_WIN32="not-in-profile"
fi

PLAN_UEFI="skip-up-to-date"
if [ "$PROFILE" = "all" ] || [ "$PROFILE" = "edk2" ] || [ "$PROFILE" = "qemu" ] || [ "$PROFILE" = "labs" ]; then
    if [ "$EFFECTIVE_MODE" != "offline" ] && [ -n "$BTT_EDK2_FOUND" ] && [ "$BTT_NASM_EDK2_OK" = "yes" ] && command -v iasl >/dev/null 2>&1; then
        if [ "$REBUILD" -eq 1 ] || [ "$UEFI_STAMP_NOW" != "$UEFI_STAMP_OLD" ] || ! all_present_in "${BTT_WORKSPACE}/esp" "${UEFI_EFIS[@]}"; then
            PLAN_UEFI="build-edk2"
        fi
    elif all_present_in "$ROOT/release/uefi" "${UEFI_EFIS[@]}"; then
        if [ "$REBUILD" -eq 1 ] || ! all_present_in "${BTT_WORKSPACE}/esp" "${UEFI_EFIS[@]}"; then
            PLAN_UEFI="stage-release"
        fi
    else
        PLAN_UEFI="unavailable"
    fi
else
    PLAN_UEFI="not-in-profile"
fi

PLAN_CERTS="preserve-existing"
if [ "$INIT_CERTS" -eq 1 ]; then
    if [ -f "${BTT_WORKSPACE}/certs/PK.key" ] && [ "$FORCE_CERTS" -eq 0 ]; then
        PLAN_CERTS="skip-existing"
    elif [ "$FORCE_CERTS" -eq 1 ]; then
        PLAN_CERTS="regenerate-forced"
    else
        PLAN_CERTS="generate-new"
    fi
fi

PLAN_INSTALL="none"
if [ "${#BTT_MISSING_CMDS[@]}" -gt 0 ]; then
    if [ "$DO_INSTALL" -eq 1 ] && [ "$EFFECTIVE_MODE" = "system" ]; then
        PLAN_INSTALL="install-system-packages"
    elif [ "$DO_INSTALL" -eq 1 ] && [ "$EFFECTIVE_MODE" = "userspace" ]; then
        PLAN_INSTALL="userspace-guidance"
    else
        PLAN_INSTALL="missing-cmds-reported"
    fi
fi

emit_deploy_json() {
    local status_str="$1"
    local env_path="${2:-}"
    local base_json
    base_json="$(btt_emit_detect_json "$PROFILE")"
    BASE_JSON="$base_json" \
    EFFECTIVE_MODE="$EFFECTIVE_MODE" \
    PLAN_INSTALL="$PLAN_INSTALL" \
    PLAN_WIN32="$PLAN_WIN32" \
    PLAN_UEFI="$PLAN_UEFI" \
    PLAN_CERTS="$PLAN_CERTS" \
    BTT_WORKSPACE="$BTT_WORKSPACE" \
    CHECK_ONLY="$CHECK_ONLY" \
    DRY_RUN="$DRY_RUN" \
    STATUS_STR="$status_str" \
    ENV_PATH="$env_path" \
    python3 - <<'PYEOF'
import json, os
doc = json.loads(os.environ["BASE_JSON"])
doc["deploy"] = {
    "status": os.environ["STATUS_STR"],
    "workspace": os.environ["BTT_WORKSPACE"],
    "env_file": os.environ["ENV_PATH"] or None,
    "effective_mode": os.environ["EFFECTIVE_MODE"],
    "check_only": os.environ["CHECK_ONLY"] == "1",
    "dry_run": os.environ["DRY_RUN"] == "1",
    "plan": {
        "install": os.environ["PLAN_INSTALL"],
        "win32": os.environ["PLAN_WIN32"],
        "uefi": os.environ["PLAN_UEFI"],
        "certs": os.environ["PLAN_CERTS"],
    },
}
print(json.dumps(doc, indent=2))
PYEOF
}

log_msg() {
    if [ "$AS_JSON" -eq 1 ]; then
        echo "$@" >&2
    else
        echo "$@"
    fi
}

if [ "$CHECK_ONLY" -eq 1 ] || [ "$DRY_RUN" -eq 1 ]; then
    if [ "$AS_JSON" -eq 1 ]; then
        emit_deploy_json "$( [ "$CHECK_ONLY" -eq 1 ] && echo "check" || echo "dry-run" )" ""
        if [ "$CHECK_ONLY" -eq 1 ] && [ "${#BTT_MISSING_CMDS[@]}" -gt 0 ]; then
            exit 2
        fi
        exit 0
    fi
fi

if [ "$AS_JSON" -eq 0 ]; then
    btt_print_banner 2 "Unified Idempotent Deployer"
    echo "========================================================================="
    echo "[+] BootTrust Toolkit: Unified Idempotent Deployer"
    echo "========================================================================="
    echo "[*] Profile / Mode : ${PROFILE} / ${EFFECTIVE_MODE} (requested=${MODE})"
    echo "[*] Workspace      : ${BTT_WORKSPACE}"
    echo "[*] Host           : ${BTT_OS_KERNEL} ${BTT_HOST_ARCH} (${BTT_DISTRO_ID} ${BTT_DISTRO_VERSION}, pm=${BTT_PM}, priv=${BTT_PRIVILEGE})"
    echo "[*] Capabilities   : KVM=${BTT_KVM}, nested=${BTT_NESTED_VIRT}, FUSE=${BTT_FUSE}, TMPDIR=${BTT_TMPDIR}"
    echo "[*] Firmware       : OVMF_CODE=${BTT_OVMF_CODE:-missing}, AAVMF_CODE=${BTT_AAVMF_CODE:-missing}, Shell.efi=${BTT_SHELL_EFI_FOUND:-missing}"
    echo "[*] Plan           : install=${PLAN_INSTALL}, win32=${PLAN_WIN32}, uefi=${PLAN_UEFI}, certs=${PLAN_CERTS}"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    if [ "${#BTT_MISSING_CMDS[@]}" -gt 0 ]; then
        btt_require_cmds "${BTT_MISSING_CMDS[@]}"
        exit $?
    fi
    log_msg "[+] Check passed: profile '${PROFILE}' is ready."
    exit 0
fi

if [ "$DRY_RUN" -eq 1 ]; then
    log_msg "[*] Dry-run complete: no files were created or modified."
    exit 0
fi

# In offline mode, verify release/SHA256SUMS.txt before staging prebuilt binaries.
if [ "$EFFECTIVE_MODE" = "offline" ] && [ -f "$ROOT/release/SHA256SUMS.txt" ]; then
    log_msg "[*] Offline mode: verifying release/SHA256SUMS.txt before staging..."
    (cd "$ROOT/release" && sha256sum -c SHA256SUMS.txt >/dev/null)
    log_msg "[+] Offline release integrity verified."
fi

# 1. Opt-in installation of missing system packages.
if [ "$PLAN_INSTALL" = "install-system-packages" ]; then
    pkgs=()
    seen=" "
    for cmd in "${BTT_MISSING_CMDS[@]}"; do
        for pkg in $(btt_pkg_for_cmd "$BTT_PM" "$cmd"); do
            case "$seen" in
                *" $pkg "*) ;;
                *) pkgs+=("$pkg"); seen+="$pkg " ;;
            esac
        done
    done
    sudo_cmd=""
    if [ "$(id -u)" -ne 0 ] && [ "$BTT_PM" != "brew" ]; then
        sudo_cmd="${SUDO:-sudo}"
    fi
    echo "[*] Installing missing packages (${BTT_PM}): ${pkgs[*]}"
    case "$BTT_PM" in
        apt)    $sudo_cmd apt-get update && $sudo_cmd apt-get install -y "${pkgs[@]}" ;;
        dnf)    $sudo_cmd dnf install -y "${pkgs[@]}" ;;
        pacman) $sudo_cmd pacman -Sy --needed --noconfirm "${pkgs[@]}" ;;
        zypper) $sudo_cmd zypper --non-interactive install "${pkgs[@]}" ;;
        brew)   brew install "${pkgs[@]}" ;;
        *)
            echo "[-] Unsupported package manager '${BTT_PM}'; install manually: ${BTT_MISSING_CMDS[*]}" >&2
            exit 2
            ;;
    esac
    # Re-probe after install.
    btt_detect_all "$ROOT" "$PROFILE"
elif [ "$PLAN_INSTALL" = "userspace-guidance" ]; then
    echo "[!] Mode is 'userspace' (no sudo). Missing tools: ${BTT_MISSING_CMDS[*]}" >&2
    echo "    Install user-space binaries into ~/.local/bin or re-run with --mode system --install." >&2
    btt_require_cmds "${BTT_MISSING_CMDS[@]}" || true
fi

# 2. Idempotent workspace directory structure.
mkdir -p \
    "${BTT_WORKSPACE}/certs" \
    "${BTT_WORKSPACE}/esp" \
    "${BTT_WORKSPACE}/ovmf" \
    "${BTT_WORKSPACE}/tpm" \
    "${BTT_WORKSPACE}/logs" \
    "${BTT_WORKSPACE}/images" \
    "${BTT_WORKSPACE}/win32" \
    "${STAMPS_DIR}"
chmod 700 "${BTT_WORKSPACE}/certs"

# 3. Optional lab certificate initialization (never overwrites unless --force-certs).
case "$PLAN_CERTS" in
    generate-new)
        if [ "$AS_JSON" -eq 1 ]; then
            BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/setup_certs.sh" >&2
        else
            BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/setup_certs.sh"
        fi
        ;;
    regenerate-forced)
        if [ "$AS_JSON" -eq 1 ]; then
            BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/setup_certs.sh" --force >&2
        else
            BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/setup_certs.sh" --force
        fi
        ;;
    skip-existing)
        log_msg "[*] Lab certs already exist in ${BTT_WORKSPACE}/certs (preserving)."
        ;;
esac

# 4. Hash-gated Win32 compilation or verified release staging.
case "$PLAN_WIN32" in
    build-mingw)
        log_msg "[*] Compiling Win32 diagnostics via compile_win32_diagnostics.sh..."
        if [ "$AS_JSON" -eq 1 ]; then
            BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/compile_win32_diagnostics.sh" >&2
        else
            BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/compile_win32_diagnostics.sh"
        fi
        printf '%s\n' "$WIN32_STAMP_NOW" > "${STAMPS_DIR}/win32.sha256"
        ;;
    stage-release)
        log_msg "[*] Staging prebuilt Win32 binaries from release/win32/..."
        for f in "${WIN32_EXES[@]}"; do
            cp -p "$ROOT/release/win32/$f" "${BTT_WORKSPACE}/win32/$f"
        done
        printf '%s\n' "$WIN32_STAMP_NOW" > "${STAMPS_DIR}/win32.sha256"
        ;;
    skip-up-to-date)
        log_msg "[*] Win32 diagnostics up to date (hash unchanged)."
        ;;
esac

# 5. Hash-gated EDK2 UEFI compilation or verified release staging.
case "$PLAN_UEFI" in
    build-edk2)
        log_msg "[*] Building UEFI applications via deploy_uefi_apps.sh..."
        if [ "$AS_JSON" -eq 1 ]; then
            EDK2_ROOT="$BTT_EDK2_FOUND" BUILD_TARGET="${BUILD_TARGET:-RELEASE}" BTT_WORKSPACE="$BTT_WORKSPACE" \
                "$ROOT/deploy_uefi_apps.sh" >&2
        else
            EDK2_ROOT="$BTT_EDK2_FOUND" BUILD_TARGET="${BUILD_TARGET:-RELEASE}" BTT_WORKSPACE="$BTT_WORKSPACE" \
                "$ROOT/deploy_uefi_apps.sh"
        fi
        printf '%s\n' "$UEFI_STAMP_NOW" > "${STAMPS_DIR}/uefi.sha256"
        ;;
    stage-release)
        log_msg "[*] Staging prebuilt UEFI applications from release/uefi/..."
        for f in "${UEFI_EFIS[@]}"; do
            cp -p "$ROOT/release/uefi/$f" "${BTT_WORKSPACE}/esp/$f"
        done
        printf '%s\n' "$UEFI_STAMP_NOW" > "${STAMPS_DIR}/uefi.sha256"
        ;;
    skip-up-to-date)
        log_msg "[*] UEFI applications up to date (hash unchanged)."
        ;;
esac

# 6. Write idempotent sourceable environment file ($BTT_WORKSPACE/.btt_env).
ENV_FILE="${BTT_WORKSPACE}/.btt_env"
ENV_TMP="$(mktemp)"
cat > "$ENV_TMP" <<EOF
# Auto-generated by deploy_suite.sh — source this file before running lab scripts or pytest.
export BTT_WORKSPACE="${BTT_WORKSPACE}"
export TMPDIR="${BTT_TMPDIR}"
EOF
[ -n "$BTT_EDK2_FOUND" ]       && echo "export EDK2_ROOT=\"${BTT_EDK2_FOUND}\"" >> "$ENV_TMP"
[ -n "$BTT_SHELL_EFI_FOUND" ]  && echo "export BTT_SHELL_EFI=\"${BTT_SHELL_EFI_FOUND}\"" >> "$ENV_TMP"
[ -n "$BTT_EFI_INC_FOUND" ]    && echo "export EFI_INC=\"${BTT_EFI_INC_FOUND}\"" >> "$ENV_TMP"
[ -n "$BTT_EFI_LIBDIR_FOUND" ] && echo "export EFI_LIBDIR=\"${BTT_EFI_LIBDIR_FOUND}\"" >> "$ENV_TMP"
[ -n "$BTT_OVMF_CODE" ]        && echo "export OVMF_CODE=\"${BTT_OVMF_CODE}\"" >> "$ENV_TMP"
[ -n "$BTT_OVMF_VARS" ]        && echo "export OVMF_VARS=\"${BTT_OVMF_VARS}\"" >> "$ENV_TMP"
[ -n "$BTT_AAVMF_CODE" ]       && echo "export AAVMF_CODE=\"${BTT_AAVMF_CODE}\"" >> "$ENV_TMP"
[ -n "$BTT_AAVMF_VARS" ]       && echo "export AAVMF_VARS=\"${BTT_AAVMF_VARS}\"" >> "$ENV_TMP"

if [ ! -f "$ENV_FILE" ] || ! cmp -s "$ENV_TMP" "$ENV_FILE"; then
    mv "$ENV_TMP" "$ENV_FILE"
    log_msg "[+] Updated environment profile: $ENV_FILE"
else
    rm -f "$ENV_TMP"
    log_msg "[*] Environment profile unchanged: $ENV_FILE"
fi

# 7. Optional verification gate.
if [ "$DO_VERIFY" -eq 1 ]; then
    log_msg "[*] Verifying release/SHA256SUMS.txt..."
    (cd "$ROOT/release" && sha256sum -c SHA256SUMS.txt >/dev/null)
    log_msg "[+] release/SHA256SUMS.txt: OK"
    "$ROOT/check_deps.sh" --profile "$PROFILE" >/dev/null
    log_msg "[+] check_deps.sh --profile ${PROFILE}: OK"
fi

if [ "$AS_JSON" -eq 1 ]; then
    emit_deploy_json "completed" "$ENV_FILE"
else
    echo "[+] deploy_suite.sh complete. Source ${ENV_FILE} to load detected paths."
fi
exit 0
