#!/usr/bin/env bash
# BootTrust Toolkit — Shared CLI Banner Helper (sourced by host scripts and labs)
# Prints a curated ASCII/Unicode logo with Antigravity truecolor gradients plus
# the canonical legend:
#   BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)
# Automatically silenced when BTT_NO_BANNER=1 or when --json / --sarif is passed.

_BTT_BANNER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

btt_has_machine_output_flag() {
    local a
    for a in "$@"; do
        if [ "$a" = "--json" ] || [ "$a" = "--sarif" ]; then
            return 0
        fi
    done
    return 1
}

btt_print_banner() {
    local logo_id="${1:-1}"
    local subtitle="${2:-}"
    if [ "${BTT_NO_BANNER:-0}" = "1" ]; then
        return 0
    fi
    if command -v python3 >/dev/null 2>&1 && [ -f "$_BTT_BANNER_DIR/banner.py" ]; then
        python3 "$_BTT_BANNER_DIR/banner.py" "$logo_id" "$subtitle"
        return 0
    fi
    echo "========================================================================="
    if [ -n "$subtitle" ]; then
        echo "[+] BootTrust Toolkit: $subtitle"
    else
        echo "[+] BootTrust Toolkit"
    fi
    echo "    BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)"
    echo "========================================================================="
}
