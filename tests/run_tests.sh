#!/usr/bin/env bash
# BootTrust Toolkit — tests/run_tests.sh
# Runs the isolated pytest suite from the repository root without modifying
# live workspace/, OVMF_*.fd, or tmp_iso_* state.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="/usr/local/bin:/usr/sbin:/sbin:${PATH}"

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    cat <<EOF
Usage: $0 [pytest arguments...]

Runs the BootTrust Toolkit automated pytest suite in isolated temporary
directories (never modifies live ./workspace or ./OVMF_*.fd).

Examples:
  $0
  $0 -k "not test_headless_ovmf and not test_enroll and not test_ovmf_boots"

Exit codes:
  0  All non-skipped tests passed (or --help)
  1  Test failure or missing python3/pytest
EOF
    exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[-] python3 is required to run tests." >&2
    exit 1
fi
if ! python3 -c "import pytest" 2>/dev/null; then
    echo "[-] pytest is required (Debian/Ubuntu: sudo apt-get install -y python3-pytest)." >&2
    exit 1
fi

set +e
python3 -m pytest -v tests/ "$@"
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
    echo "[-] pytest exited $rc" >&2
fi
exit "$rc"
