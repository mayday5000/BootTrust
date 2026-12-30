#!/usr/bin/env bash
# Lab 02: Signed bootloader rollback under SecureBoot=1 -> dbx Append (0x67) remediation.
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

Lab 02: Signs two distinct lab EFI binaries (v1_vuln and v2_patched) with the
same db key, demonstrates both verify under db, builds a KEK-signed dbx Append
(0x67) Auth2 packet revoking v1_vuln's PE/COFF Authenticode SHA-256, and verifies
posture remediation with verify_signatures.sh.

Options:
  --live    Also run live OVMF dbx Append revocation + anti-replay test via pytest.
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

btt_require_cmds openssl python3 sbsign sbverify pesign certutil pk12util

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export BTT_WORKSPACE="$WORK/ws"

btt_print_banner 18 "Lab: Bootloader Rollback & dbx Remediation"
echo "=== Lab 02: Signed Bootloader Rollback & dbx Append Remediation ==="
"$ROOT/setup_certs.sh" >/dev/null

# Two distinct EFI apps signed by the same trusted db key:
# v1_vuln = SignatureParserApp.efi, v2_patched = SecureManagerApp.efi
"$ROOT/sign_custom_winboot.sh" "$ROOT/release/uefi/SignatureParserApp.efi" >/dev/null
cp -f "$BTT_WORKSPACE/esp/winboot_signed.efi" "$WORK/v1_vuln.efi"
"$ROOT/sign_custom_winboot.sh" "$ROOT/release/uefi/SecureManagerApp.efi" >/dev/null
cp -f "$BTT_WORKSPACE/esp/winboot_signed.efi" "$WORK/v2_patched.efi"

sbverify --cert "$BTT_WORKSPACE/certs/db.crt" "$WORK/v1_vuln.efi" >/dev/null
sbverify --cert "$BTT_WORKSPACE/certs/db.crt" "$WORK/v2_patched.efi" >/dev/null
echo "[+] Both v1_vuln.efi and v2_patched.efi verify cleanly against db.crt (rollback possible before dbx)."

# Audit before dbx revocation.
"$ROOT/verify_signatures.sh" audit-nvram "$BTT_WORKSPACE/esp" --json > "$WORK/before.json"

# Generate KEK-signed dbx Append (0x67) packet revoking v1_vuln.efi by Authenticode SHA-256.
"$ROOT/generate_auth_update.sh" "$WORK/v1_vuln.efi" dbx --append --static >/dev/null
"$ROOT/verify_signatures.sh" auth "$BTT_WORKSPACE/esp/update_target_dbx.auth" dbx "$BTT_WORKSPACE/certs/KEK.crt" --append >/dev/null

# Extract dbx ESL into esp/dbx.esl and re-audit posture diff.
python3 - "$ROOT/scripts/lib/uefi_crypto.py" "$BTT_WORKSPACE/esp/update_target_dbx.auth" "$BTT_WORKSPACE/esp/dbx.esl" <<'PYEOF'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("uefi_crypto", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
raw = pathlib.Path(sys.argv[2]).read_bytes()
info = mod.parse_auth2_offsets(raw)
pathlib.Path(sys.argv[3]).write_bytes(raw[info["esl_start"]:info["esl_end"]])
PYEOF

"$ROOT/verify_signatures.sh" audit-nvram "$BTT_WORKSPACE/esp" --json > "$WORK/after.json"
"$ROOT/verify_signatures.sh" diff-audit "$WORK/before.json" "$WORK/after.json"

if [ "$LIVE" -eq 1 ]; then
    echo "[*] Running live OVMF dbx Append revocation + timestamp rollback enforcement..."
    (cd "$ROOT" && TMPDIR="${TMPDIR:-/tmp}" python3 -m pytest -v tests/test_uefi_apps_ovmf.py::test_dbx_append_revocation_and_timestamp_rollback_in_ovmf)
fi
echo "[+] Lab 02 PASSED."
