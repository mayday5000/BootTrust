#!/usr/bin/env bash
# BootTrust Toolkit — simulate_integrity_violation.sh
# Generates controlled Authenticode / Auth2 integrity-violation and parser
# edge-case test specimens for firmware & WinVerifyTrust validation:
#   - Default / --mode auth-pkcs7   : flip 4 bytes in PKCS#7 SignedData of .auth
#   - --region payload / auth-payload: flip 4 bytes in trailing ESL of .auth
#   - --mode pe-overlay-pad         : CVE-2013-3900 WIN_CERTIFICATE padding probe
#   - --mode dual-sign-revoked      : co-signed PE + single-signer dbx revocation
#   - --mode dbt-revocation-boundary: EFI_CERT_X509_SHA256 dbx with TimeOfRevocation
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
CRYPTO_PY="$ROOT/scripts/lib/uefi_crypto.py"
VALID_AUTH="${BTT_WORKSPACE}/esp/update_target_db.auth"
CORRUPTED_AUTH="${BTT_WORKSPACE}/esp/violation_test_corrupted.auth"
REGION="pkcs7"
MODE="auth"
PE_IN=""
OUT_PATH=""
CERT_IN=""
PAD_BYTES=64
REV_DATE="2026-01-01"

PrintHelp() {
    cat <<EOF
Usage:
  $0 [valid.auth] [corrupted.auth] [--region pkcs7|payload]
  $0 --mode pe-overlay-pad --pe <signed.efi> --out <padded.efi> [--pad-bytes 64]
  $0 --mode dual-sign-revoked --pe <app.efi> --out <outdir>
  $0 --mode dbt-revocation-boundary --cert <signer.crt> --out <dbx_rev.esl> [--revocation-time YYYY-MM-DD]
  $0 [-h|--help]

Generates deterministic integrity-violation and Authenticode parser-differential
specimens for QEMU/OVMF and WinVerifyTrust validation.

Options:
  --region pkcs7|payload       Byte region to flip for .auth tampering (default: pkcs7).
  --mode MODE                  auth | auth-pkcs7 | auth-payload | pe-overlay-pad |
                               dual-sign-revoked | dbt-revocation-boundary
  --pe FILE                    Input PE/EFI binary (for pe-overlay-pad / dual-sign-revoked).
  --cert FILE                  Input X.509 certificate (for dbt-revocation-boundary).
  --out PATH                   Output file or directory path.
  --pad-bytes N                Multiple-of-8 padding bytes to append in WIN_CERTIFICATE (default: 64).
  --revocation-time YYYY-MM-DD TimeOfRevocation date for EFI_CERT_X509_SHA256 (default: 2026-01-01).
  -h, --help                   Show this help and exit 0.

Note on TPM PCR 7 (TCG PC Client PFP spec):
  Rejected SetVariable() .auth updates are refused by firmware with
  EFI_SECURITY_VIOLATION without modifying NVRAM; they are NOT extended into PCR 7.

Exit codes:
  0  Specimen generated cleanly (or --help)
  1  Invalid arguments, missing input, or malformed binary structure
  2  Required host tool missing (python3)
EOF
}

POSITIONAL=()
while [ $# -gt 0 ]; do
    case "$1" in
        --region)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --region requires pkcs7 or payload." >&2; exit 1; fi
            REGION="$2"; shift 2 ;;
        --mode)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --mode requires a value." >&2; exit 1; fi
            MODE="$2"; shift 2 ;;
        --pe)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --pe requires a file path." >&2; exit 1; fi
            PE_IN="$2"; shift 2 ;;
        --cert)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --cert requires a file path." >&2; exit 1; fi
            CERT_IN="$2"; shift 2 ;;
        --out)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then echo "[-] --out requires a path." >&2; exit 1; fi
            OUT_PATH="$2"; shift 2 ;;
        --pad-bytes)
            if [ $# -lt 2 ] || ! [[ "${2:-}" =~ ^[1-9][0-9]*$ ]]; then echo "[-] --pad-bytes requires a positive integer." >&2; exit 1; fi
            PAD_BYTES="$2"; shift 2 ;;
        --revocation-time)
            if [ $# -lt 2 ] || ! [[ "${2:-}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then echo "[-] --revocation-time requires YYYY-MM-DD." >&2; exit 1; fi
            REV_DATE="$2"; shift 2 ;;
        -h|--help) PrintHelp; exit 0 ;;
        -*)
            echo "[-] Unknown argument: $1" >&2
            PrintHelp >&2
            exit 1
            ;;
        *) POSITIONAL+=("$1"); shift ;;
    esac
done

case "$MODE" in
    auth-pkcs7)   MODE="auth"; REGION="pkcs7" ;;
    auth-payload) MODE="auth"; REGION="payload" ;;
    auth|pe-overlay-pad|dual-sign-revoked|dbt-revocation-boundary) ;;
    *) echo "[-] Invalid --mode: $MODE" >&2; PrintHelp >&2; exit 1 ;;
esac

btt_require_cmds python3
btt_print_banner 29 "Integrity Violation & Parser Differential Generator"

if [ "$MODE" = "auth" ]; then
    if [ "${#POSITIONAL[@]}" -gt 2 ]; then
        echo "[-] Error: expected at most two positional arguments." >&2
        PrintHelp >&2
        exit 1
    fi
    if [ "${#POSITIONAL[@]}" -ge 1 ]; then VALID_AUTH="${POSITIONAL[0]}"; fi
    if [ "${#POSITIONAL[@]}" -ge 2 ]; then CORRUPTED_AUTH="${POSITIONAL[1]}"; fi
    if [ -n "$OUT_PATH" ]; then CORRUPTED_AUTH="$OUT_PATH"; fi

    if [ "$REGION" != "pkcs7" ] && [ "$REGION" != "payload" ]; then
        echo "[-] Error: --region must be pkcs7 or payload (got '$REGION')." >&2
        exit 1
    fi
    if [ ! -f "$VALID_AUTH" ]; then
        echo "[-] Error: valid .auth packet not found: $VALID_AUTH" >&2
        exit 1
    fi
    mkdir -p "$(dirname "$CORRUPTED_AUTH")"

    python3 - "$CRYPTO_PY" "$VALID_AUTH" "$CORRUPTED_AUTH" "$REGION" <<'PYEOF'
import importlib.util, pathlib, sys
crypto_path, src_path, dst_path, region = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("uefi_crypto", crypto_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

data = bytearray(pathlib.Path(src_path).read_bytes())
info = mod.parse_auth2_offsets(bytes(data))
if region == "pkcs7":
    if info["pkcs7_len"] < 4:
        raise SystemExit("[-] .auth has empty/too-short PKCS#7 region; cannot corrupt pkcs7.")
    offset = max(info["pkcs7_start"], info["pkcs7_end"] - 8)
else:
    if info["esl_len"] < 4:
        raise SystemExit("[-] .auth has empty/too-short ESL payload; cannot corrupt payload.")
    offset = max(info["esl_start"], info["esl_end"] - 4)
for i in range(4):
    data[offset + i] ^= 0xFF
pathlib.Path(dst_path).write_bytes(bytes(data))
print(f"[*] Parsed .auth: PKCS#7=[{info['pkcs7_start']}..{info['pkcs7_end']}), ESL=[{info['esl_start']}..{info['esl_end']})")
print(f"[*] Flipped 4 bytes in '{region}' region at byte offset {offset} (file length preserved: {len(data)} bytes).")
PYEOF
    echo ""
    echo "[+] Corrupted .auth packet written: $CORRUPTED_AUTH"
    exit 0
fi

if [ "$MODE" = "pe-overlay-pad" ]; then
    if [ -z "$PE_IN" ] || [ ! -f "$PE_IN" ] || [ -z "$OUT_PATH" ]; then
        echo "[-] Usage: $0 --mode pe-overlay-pad --pe <signed.efi> --out <padded.efi> [--pad-bytes 64]" >&2
        exit 1
    fi
    mkdir -p "$(dirname "$OUT_PATH")"
    python3 - "$CRYPTO_PY" "$PE_IN" "$OUT_PATH" "$PAD_BYTES" <<'PYEOF'
import importlib.util, pathlib, struct, sys
crypto_py, src_p, dst_p, pad_n = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), int(sys.argv[4])
spec = importlib.util.spec_from_file_location("uefi_crypto", crypto_py)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

raw = bytearray(src_p.read_bytes())
if not mod.is_pe_file(bytes(raw)):
    raise SystemExit("[-] Input is not a valid PE32/PE32+ file.")
orig_digest = mod.pe_authenticode_sha256(bytes(raw))

e_lfanew = struct.unpack_from("<I", raw, 60)[0]
opt_off = e_lfanew + 24
magic = struct.unpack_from("<H", raw, opt_off)[0]
data_dir_off = opt_off + (112 if magic == 0x20B else 96)
sec_dir_off = data_dir_off + 4 * 8
sec_va, sec_size = struct.unpack_from("<II", raw, sec_dir_off)
if sec_va == 0 or sec_size < 8 or sec_va + sec_size != len(raw):
    raise SystemExit("[-] Signed PE must have an existing trailing Authenticode SECURITY directory.")

pad_aligned = ((pad_n + 7) // 8) * 8
marker = (b"BTT_CVE_2013_3900_PAD_" * ((pad_aligned // 22) + 1))[:pad_aligned]

# Extend WIN_CERTIFICATE.dwLength and DataDirectory[SECURITY].Size (CVE-2013-3900 test).
dw_len = struct.unpack_from("<I", raw, sec_va)[0]
struct.pack_into("<I", raw, sec_va, dw_len + pad_aligned)
struct.pack_into("<I", raw, sec_dir_off + 4, sec_size + pad_aligned)
raw.extend(marker)

new_digest = mod.pe_authenticode_sha256(bytes(raw))
assert new_digest == orig_digest, "Authenticode digest unexpectedly changed"
dst_p.write_bytes(bytes(raw))
print(f"[+] Wrote CVE-2013-3900 padding probe: {dst_p} (+{pad_aligned} bytes inside WIN_CERTIFICATE)")
print(f"[*] Authenticode SHA-256 unchanged : {new_digest.hex()}")
print("[*] Compare behavior: OVMF / unhardened WinVerifyTrust vs EnableCertPaddingCheck=1.")
PYEOF
    exit 0
fi

if [ "$MODE" = "dual-sign-revoked" ]; then
    if [ -z "$PE_IN" ] || [ ! -f "$PE_IN" ] || [ -z "$OUT_PATH" ]; then
        echo "[-] Usage: $0 --mode dual-sign-revoked --pe <app.efi> --out <outdir>" >&2
        exit 1
    fi
    mkdir -p "$OUT_PATH"
    BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/sign_custom_winboot.sh" "$PE_IN"
    cp -f "${BTT_WORKSPACE}/esp/winboot_signed.efi" "$OUT_PATH/primary_signed.efi"
    BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/cosign_application.sh" "$OUT_PATH/primary_signed.efi" "$OUT_PATH/dual_signed.efi"
    SEC_CRT="${BTT_WORKSPACE}/certs/secondary/vendor2.crt"
    BTT_WORKSPACE="$BTT_WORKSPACE" "$ROOT/generate_auth_update.sh" "$SEC_CRT" dbx --cert-hash --append --static
    cp -f "${BTT_WORKSPACE}/esp/update_target_dbx.auth" "$OUT_PATH/revoke_secondary_dbx.auth"
    echo "[+] Generated dual-signed PE ($OUT_PATH/dual_signed.efi) + secondary-signer dbx revocation ($OUT_PATH/revoke_secondary_dbx.auth)."
    exit 0
fi

if [ "$MODE" = "dbt-revocation-boundary" ]; then
    if [ -z "$CERT_IN" ] || [ ! -f "$CERT_IN" ] || [ -z "$OUT_PATH" ]; then
        echo "[-] Usage: $0 --mode dbt-revocation-boundary --cert <signer.crt> --out <dbx_rev.esl> [--revocation-time YYYY-MM-DD]" >&2
        exit 1
    fi
    mkdir -p "$(dirname "$OUT_PATH")"
    python3 - "$CRYPTO_PY" "$CERT_IN" "$OUT_PATH" "$REV_DATE" <<'PYEOF'
import datetime, importlib.util, pathlib, struct, sys
crypto_py, cert_p, out_p, rev_str = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), sys.argv[4]
spec = importlib.util.spec_from_file_location("uefi_crypto", crypto_py)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

dt = datetime.datetime.strptime(rev_str, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
efi_time = struct.pack("<HBBBBBBIhBB", dt.year, dt.month, dt.day, 0, 0, 0, 0, 0, 0, 0, 0)
ders = mod.certs_to_ders(cert_p.read_bytes())
tbs = mod.x509_tbs_sha256(ders[0])
esl = mod.build_esl_x509_sha256(tbs, revocation_time=efi_time)
out_p.write_bytes(esl)
print(f"[+] Built EFI_CERT_X509_SHA256 dbx ESL: {out_p} ({len(esl)} bytes)")
print(f"[*] TBSCertificate SHA-256 : {tbs.hex()}")
print(f"[*] TimeOfRevocation       : {rev_str} 00:00:00 UTC")
PYEOF
    exit 0
fi
