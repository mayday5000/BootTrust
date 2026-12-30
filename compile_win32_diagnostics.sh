#!/usr/bin/env bash
# BootTrust Toolkit — compile_win32_diagnostics.sh
# Cross-compiles all six Win32 diagnostic binaries from Linux using MinGW-w64
# and stages them under $BTT_WORKSPACE/win32/ (host-only, outside guest esp/).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
OUT_DIR="${BTT_WORKSPACE}/win32"

PrintHelp() {
    cat <<EOF
Usage: $0 [--out-dir DIR] [-h|--help]

Cross-compiles the six Win32 diagnostic binaries using x86_64-w64-mingw32-g++.

Options:
  --out-dir DIR   Destination directory (default: \$BTT_WORKSPACE/win32)
  -h, --help      Show this help and exit 0

Environment:
  BTT_WORKSPACE   Override workspace root (default: ./workspace)

Reads:
  win32/PlatformProbe.h
  win32/VerifyRuntimeBoundaries.cpp
  win32/AuditMeasuredBootLog.cpp
  win32/LowLevelBootTools.cpp
  win32/ParseSmBios.cpp
  win32/WinVerifyTrust.cpp
  win32/DumpNtfsVolume.cpp

Writes:
  <out-dir>/VerifyRuntimeBoundaries.exe
  <out-dir>/AuditMeasuredBootLog.exe
  <out-dir>/LowLevelBootTools.exe
  <out-dir>/ParseSmBios.exe
  <out-dir>/WinVerifyTrust.exe
  <out-dir>/DumpNtfsVolume.exe

Exit codes:
  0  All six binaries compiled cleanly (or --help)
  1  Usage error, missing source file, or compiler failure
  2  Required host tool missing (x86_64-w64-mingw32-g++)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --out-dir)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[-] --out-dir requires a directory path." >&2
                exit 1
            fi
            OUT_DIR="$2"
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

btt_require_cmds x86_64-w64-mingw32-g++

btt_print_banner 43 "Win32 Diagnostics Cross-Compiler"
echo "========================================================================="
echo "[+] BootTrust Toolkit: Win32 Diagnostics Cross-Compiler"
echo "========================================================================="

mkdir -p "$OUT_DIR"
CXX=(x86_64-w64-mingw32-g++ -std=c++17 -O2 -static -Wall -Wextra -municode)

compile_one() {
    local src="$ROOT/$1"
    local out="$OUT_DIR/$2"
    shift 2
    if [ ! -f "$src" ]; then
        echo "[-] Error: required source missing: $src" >&2
        exit 1
    fi
    echo "[*] Cross-compiling $src -> $out"
    "${CXX[@]}" "$src" -o "$out" "$@"
    echo "[+] Built $(basename "$out")"
}

compile_one win32/VerifyRuntimeBoundaries.cpp VerifyRuntimeBoundaries.exe -ladvapi32
compile_one win32/AuditMeasuredBootLog.cpp    AuditMeasuredBootLog.exe    -ltbs
compile_one win32/LowLevelBootTools.cpp       LowLevelBootTools.exe       -lwintrust -lcrypt32 -lole32 -ladvapi32
compile_one win32/ParseSmBios.cpp             ParseSmBios.exe
compile_one win32/WinVerifyTrust.cpp          WinVerifyTrust.exe          -lwintrust
compile_one win32/DumpNtfsVolume.cpp          DumpNtfsVolume.exe

echo ""
echo "[+] All six Win32 executables staged in: $OUT_DIR"
echo "[*] Next: inject into WinPE with ./patch_winpe_image.sh"
