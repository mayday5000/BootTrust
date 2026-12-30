#!/usr/bin/env bash
# BootTrust Toolkit — Lab 10: Cross-Layer Telemetry Correlation & Regression Gating
# Isolated runner (uses temporary workspace; never modifies ./workspace).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

PrintHelp() {
    cat <<EOF
Usage: $0 [-h|--help]

Builds compromised vs. hardened multi-layer telemetry bundles (UEFI NVRAM,
TPM 2.0 crypto-agile TCG logs across PCR 0/2/4/7/11, Win32 runtime JSON,
BootNext/ESP scans, and Windows Event Logs), runs cross-layer correlation
and multi-PCR diffing, and verifies CI regression gating.

Options:
  -h, --help  Show this help and exit 0
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) PrintHelp; exit 0 ;;
        *) echo "[-] Unknown argument: $1" >&2; PrintHelp >&2; exit 1 ;;
    esac
done

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMPDIR%/}/btt_lab10.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

export BTT_WORKSPACE="$WORK/workspace"
mkdir -p "$BTT_WORKSPACE"

btt_print_banner 6 "Lab: Cross-Layer Telemetry Correlation"
echo "========================================================================="
echo "[+] Lab 10: Cross-Layer Firmware-to-Windows Telemetry Correlation"
echo "========================================================================="

# 1. Generate clean lab keys and a compromised PKfail test key.
"$ROOT/setup_certs.sh" >/dev/null
openssl req -new -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
    -subj "/CN=DO NOT TRUST - AMI Test PK/" \
    -keyout "$WORK/pkfail.key" -out "$WORK/pkfail.crt" 2>/dev/null
python3 "$ROOT/scripts/lib/uefi_crypto.py" build-esl-x509 "$WORK/pkfail.crt" "$WORK/pkfail.esl"

# 2. Construct compromised and hardened telemetry bundles + before/after TCG logs.
python3 - "$WORK" "$BTT_WORKSPACE/esp" "$ROOT" <<'PY'
import hashlib, json, struct, sys, uuid
from pathlib import Path

work = Path(sys.argv[1])
esp = Path(sys.argv[2])
root = Path(sys.argv[3])

# Helper: build crypto-agile TPM 2.0 TCG event log (Spec ID Event03 + TCG_PCR_EVENT2).
def build_tcg_log(events):
    spec = b"Spec ID Event03\x00" + struct.pack("<IBBBBIHHIH", 0, 0, 2, 0, 2, 0x000B, 32, 0x0004, 20, 0)
    # Wait: exact Spec ID Event03 layout: Signature(16), platformClass(4), specVerMinor(1), specVerMajor(1),
    # specErrata(1), uintnSize(1), numberOfAlgorithms(4), [algId(2), digestSize(2)]*N, vendorInfoSize(1)
    spec = (
        b"Spec ID Event03\x00"
        + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, 1)
        + struct.pack("<HH", 0x000B, 32)
        + b"\x00"
    )
    out = bytearray()
    out += struct.pack("<II", 0, 0x00000003) + b"\x00" * 20 + struct.pack("<I", len(spec)) + spec
    for pcr, ev_type, payload in events:
        dig = hashlib.sha256(payload).digest()
        out += struct.pack("<IIIH", pcr, ev_type, 1, 0x000B) + dig + struct.pack("<I", len(payload)) + payload
    return bytes(out)

def efi_var_event(var_guid_str, name, data):
    g = uuid.UUID(var_guid_str).bytes_le
    nb = name.encode("utf-16le")
    return g + struct.pack("<QQ", len(name), len(data)) + nb + data

def efi_img_event(path_str):
    fp = (path_str + "\x00").encode("utf-16le")
    dp = struct.pack("<BBH", 4, 4, 4 + len(fp)) + fp + struct.pack("<BBH", 0x7F, 0xFF, 4)
    return struct.pack("<QQQQ", 0x100000, 4096, 0x100000, len(dp)) + dp

EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
clean_tcg = build_tcg_log([
    (0, 0x00000008, b"OVMF-1.0"),
    (4, 0x80000003, efi_img_event(r"\EFI\Microsoft\Boot\bootmgfw.efi")),
    (7, 0x80000001, efi_var_event(EFI_GLOBAL, "SecureBoot", b"\x01")),
    (7, 0x800000E0, efi_var_event(EFI_GLOBAL, "db", b"lab-signer-v1")),
    (11, 0x00000005, b"BitLocker-Clean"),
])
tampered_tcg = build_tcg_log([
    (0, 0x00000008, b"OVMF-1.0"),
    (4, 0x80000003, efi_img_event(r"\EFI\BOOT\BOOTX64.EFI")),
    (7, 0x80000001, efi_var_event(EFI_GLOBAL, "SecureBoot", b"\x01")),
    (7, 0x800000E0, efi_var_event(EFI_GLOBAL, "db", b"rogue-signer-v2")),
    (11, 0x00000005, b"BitLocker-Clean"),
])
(work / "tcg_clean.bin").write_bytes(clean_tcg)
(work / "tcg_tampered.bin").write_bytes(tampered_tcg)

# A. Compromised / drifting bundle
bad = work / "bundle_compromised"
(bad / "nvram").mkdir(parents=True)
(bad / "nvram" / "PK.esl").write_bytes((work / "pkfail.esl").read_bytes())
(bad / "nvram" / "KEK.esl").write_bytes((esp / "KEK.esl").read_bytes())
(bad / "nvram" / "db.esl").write_bytes((esp / "db.esl").read_bytes())
(bad / "nvram" / "SecureBoot.bin").write_bytes(b"\x01")
(bad / "tcg_log.bin").write_bytes(tampered_tcg)
(bad / "verify_runtime.json").write_text(json.dumps({
    "secure_boot": {"secure_boot": 1, "unsigned_pk_rejected": True},
    "vbs": {"hvci_enabled": False, "testsigning": True},
    "cert_padding_check": {"enabled": False},
    "wdac": {"vulnerable_driver_blocklist_enabled": False},
}, indent=2))
(bad / "boot_vars.json").write_text(json.dumps({
    "boot_next": 1,
    "driver_order": [{"var": "Driver0001", "description": "RogueDrv"}],
}, indent=2))
(bad / "esp_scan.json").write_text(json.dumps({
    "files": [{"path": r"\EFI\BOOT\BOOTX64.EFI", "verified": False, "fallback_boot_path": True}],
}, indent=2))
(bad / "windows_events.json").write_text(json.dumps([
    {"Id": 1796, "ProviderName": "Microsoft-Windows-TPM-WMI", "Message": "Secure Boot update warning"},
    {"Id": 3077, "ProviderName": "Microsoft-Windows-CodeIntegrity", "Message": "Unsigned driver blocked"},
], indent=2))

# B. Hardened / remediated bundle
good = work / "bundle_hardened"
(good / "nvram").mkdir(parents=True)
(good / "nvram" / "PK.esl").write_bytes((esp / "PK.esl").read_bytes())
(good / "nvram" / "KEK.esl").write_bytes((esp / "KEK.esl").read_bytes())
(good / "nvram" / "db.esl").write_bytes((esp / "db.esl").read_bytes())
# Enroll one dbx revocation hash so dbx is non-empty.
import subprocess
dbx_esl = good / "nvram" / "dbx.esl"
subprocess.run(
    [sys.executable, str(root / "scripts/lib/uefi_crypto.py"), "build-esl-sha256", "ab" * 32, str(dbx_esl)],
    check=True,
)
(good / "nvram" / "SecureBoot.bin").write_bytes(b"\x01")
(good / "nvram" / "SetupMode.bin").write_bytes(b"\x00")
(good / "tcg_log.bin").write_bytes(clean_tcg)
(good / "verify_runtime.json").write_text(json.dumps({
    "secure_boot": {"secure_boot": 1, "unsigned_pk_rejected": True},
    "vbs": {"hvci_enabled": True, "testsigning": False},
    "cert_padding_check": {"enabled": True},
    "wdac": {"vulnerable_driver_blocklist_enabled": True},
}, indent=2))
(good / "boot_vars.json").write_text(json.dumps({"boot_next": None, "driver_order": []}, indent=2))
(good / "esp_scan.json").write_text(json.dumps({
    "files": [{"path": r"\EFI\Microsoft\Boot\bootmgfw.efi", "verified": True}],
}, indent=2))
(good / "windows_events.json").write_text(json.dumps([
    {"Id": 1033, "ProviderName": "Microsoft-Windows-TPM-WMI", "Message": "Secure Boot policy active"},
], indent=2))
PY

# 3. Correlate compromised bundle and verify cross-layer detections.
"$ROOT/verify_signatures.sh" correlate-telemetry "$WORK/bundle_compromised" --json > "$WORK/corr_bad.json"
"$ROOT/verify_signatures.sh" correlate-telemetry "$WORK/bundle_hardened" --json > "$WORK/corr_good.json"
"$ROOT/verify_signatures.sh" pcr7-diff "$WORK/tcg_clean.bin" "$WORK/tcg_tampered.bin" --pcrs 0,2,4,7,11 --json > "$WORK/pcr_diff.json"

# 4. Run baseline vs hardened audit-nvram & diff-audit CI regression gates.
"$ROOT/verify_signatures.sh" audit-nvram "$WORK/bundle_compromised/nvram" --json > "$WORK/audit_bad.json"
"$ROOT/verify_signatures.sh" audit-nvram "$WORK/bundle_hardened/nvram" --json > "$WORK/audit_good.json"
"$ROOT/verify_signatures.sh" diff-audit "$WORK/audit_bad.json" "$WORK/audit_good.json" --fail-on-regression >/dev/null
if "$ROOT/verify_signatures.sh" diff-audit "$WORK/audit_good.json" "$WORK/audit_bad.json" --fail-on-regression >/dev/null 2>&1; then
    echo "[-] ERROR: diff-audit failed to block regression!" >&2
    exit 1
fi

python3 - "$WORK/corr_bad.json" "$WORK/corr_good.json" "$WORK/pcr_diff.json" <<'PY'
import json, sys
bad = json.loads(open(sys.argv[1]).read())
good = json.loads(open(sys.argv[2]).read())
pcr = json.loads(open(sys.argv[3]).read())

bad_map = {r["control"]: r for r in bad["scorecard"]}
good_map = {r["control"]: r for r in good["scorecard"]}

assert bad_map["UEFI Secure Boot NVRAM Posture"]["status"] == "GAP"
assert "BTT-SB-002" in bad_map["UEFI Secure Boot NVRAM Posture"]["evidence"]
os_ev = set(bad_map["OS Runtime Boundaries (VBS/HVCI/WDAC/PaddingCheck)"]["evidence"])
for expected in ("HVCI_DISABLED", "TESTSIGNING_ENABLED", "CVE_2013_3900_PADDING_UNHARDENED", "BYOVD_BLOCKLIST_DISABLED", "CROSS_LAYER_SECUREBOOT_DRIFT"):
    assert expected in os_ev, f"missing expected gap {expected} in {os_ev}"
assert bad_map["UEFI Boot Variables & ESP Integrity"]["status"] == "DETECTED"

assert good_map["UEFI Secure Boot NVRAM Posture"]["status"] == "ENFORCED"
assert good_map["OS Runtime Boundaries (VBS/HVCI/WDAC/PaddingCheck)"]["status"] == "ENFORCED"
assert good_map["UEFI Boot Variables & ESP Integrity"]["status"] == "ENFORCED"

assert pcr["pcr_deltas"]["0"]["changed"] is False
assert pcr["pcr_deltas"]["4"]["changed"] is True
assert pcr["pcr_deltas"]["7"]["changed"] is True
assert pcr["pcr_deltas"]["11"]["changed"] is False
print("[+] Cross-layer telemetry correlation, multi-PCR diff (PCR 4/7 drift), and CI regression gate verified!")
PY

echo "[+] Lab 10 PASSED."
