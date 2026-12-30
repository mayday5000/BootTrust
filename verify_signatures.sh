#!/usr/bin/env bash
# BootTrust Toolkit — verify_signatures.sh
# Host-side OpenSSL / DER / ESL / Auth2 / OVMF_VARS / TCG PCR / NVRAM Posture
# / Telemetry verification utility.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/deps.sh
source "$ROOT/scripts/lib/deps.sh"
# shellcheck source=scripts/lib/banner.sh
source "$ROOT/scripts/lib/banner.sh"
# shellcheck source=scripts/lib/auth2.sh
source "$ROOT/scripts/lib/auth2.sh"

BTT_WORKSPACE="${BTT_WORKSPACE:-$ROOT/workspace}"
CMS_PY="$ROOT/scripts/lib/cms_to_signed_data.py"
CRYPTO_PY="$ROOT/scripts/lib/uefi_crypto.py"
OVMF_VARS_PY="$ROOT/scripts/lib/ovmf_vars.py"
PCR7_PY="$ROOT/scripts/lib/pcr7_diff.py"
AUDIT_PY="$ROOT/scripts/lib/nvram_audit.py"
CORRELATE_PY="$ROOT/scripts/lib/telemetry_correlator.py"

PrintHelp() {
    cat <<EOF
Usage:
  $0 p7b  <file.p7b>                                   Print certificates from a DER PKCS#7 blob.
  $0 x509 <file.crt|file.cer>                          Print subject, issuer, and SHA-256 fingerprint (PEM or DER).
  $0 esl  <file.esl>                                   Decode EFI_SIGNATURE_LIST entries and dump header hex.
  $0 cms  <file.pkcs7> <signed.bin> [signer.crt]       Verify a DER CMS or bare SignedData blob (-binary).
  $0 auth <file.auth> <PK|KEK|db|dbx> <signer.crt> [--append]
                                                       Cryptographically verify an .auth packet end-to-end.
  $0 vars-timestamps [OVMF_VARS.fd] [--all] [--json]   Parse real internal anti-replay EFI_TIME timestamps
                                                       directly from an EDK2/OVMF VARS store
                                                       (default: \$BTT_WORKSPACE/ovmf/VARS.fd).
  $0 tcg-log <eventlog.bin> [--json]                   Inspect a binary TPM 2.0 crypto-agile or SHA-1 TCG log,
                                                       replaying PCR digests and decoding PCR 2/4/7 events.
  $0 pcr7-diff <before> <after> [--pcrs 0,2,4,7,11] [--json]
                                                       Compare two binary TCG event logs or tpm2_pcrread
                                                       snapshots across PCR 7 (and optional --pcrs).
  $0 audit-nvram <nvram_dir|OVMF_VARS.fd> [--ref-dbx FILE] [--catalog FILE] [--json|--sarif]
                                                       Audit PKfail, weak crypto, CA 2011/2023 exposure,
                                                       and dbx revocation coverage (text, JSON, or SARIF).
  $0 diff-audit <baseline.json> <current.json> [--json] [--fail-on-regression]
                                                       Compare two audit-nvram JSON baselines.
  $0 correlate-telemetry <bundle_dir> [--json]         Correlate NVRAM audit, TCG log, Win32 JSON, and
                                                       Windows Event Logs into a purple-team scorecard.
  $0 -h | --help                                       Show this help and exit 0.

Environment:
  BTT_WORKSPACE  Workspace root (default: ./workspace)

Reads:   Specified input files (uses mktemp -d for scratch; never writes predictable /tmp paths)
Writes:  None (stdout diagnostic output only)

Exit codes:
  0  Inspection or cryptographic verification succeeded (or --help)
  1  Missing/invalid arguments, cryptographic failure, or regression detected
  2  Required host tool missing (openssl, python3)
EOF
}

if [ $# -ge 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    PrintHelp
    exit 0
fi

if [ $# -lt 1 ]; then
    echo "[-] Error: mode is required." >&2
    PrintHelp >&2
    exit 1
fi

MODE="$1"
shift

btt_require_cmds openssl python3
if ! btt_has_machine_output_flag "$@"; then
    case "$MODE" in
        vars-timestamps) btt_print_banner 34 "OVMF NVRAM Anti-Replay Timestamp Inspector" ;;
        audit-nvram|diff-audit) btt_print_banner 39 "Secure Boot NVRAM Posture Auditor" ;;
        *) btt_print_banner 3 "Cryptographic & Measured Boot Verifier" ;;
    esac
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

case "$MODE" in
    p7b)
        if [ $# -ne 1 ] || [ ! -f "$1" ]; then
            echo "[-] Usage: $0 p7b <file.p7b>" >&2
            exit 1
        fi
        openssl pkcs7 -inform DER -in "$1" -print_certs -noout -text
        ;;

    x509)
        if [ $# -ne 1 ] || [ ! -f "$1" ]; then
            echo "[-] Usage: $0 x509 <file.crt|file.cer>" >&2
            exit 1
        fi
        if grep -q "BEGIN CERTIFICATE" "$1" 2>/dev/null; then
            openssl x509 -inform PEM -in "$1" -noout -subject -issuer -dates -fingerprint -sha256
        else
            openssl x509 -inform DER -in "$1" -noout -subject -issuer -dates -fingerprint -sha256
        fi
        ;;

    esl)
        if [ $# -ne 1 ] || [ ! -f "$1" ]; then
            echo "[-] Usage: $0 esl <file.esl>" >&2
            exit 1
        fi
        python3 - "$CRYPTO_PY" "$1" <<'PYEOF'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("uefi_crypto", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
raw = pathlib.Path(sys.argv[2]).read_bytes()
entries = mod.parse_esl_entries(raw)
print(f"[*] File: {sys.argv[2]} ({len(raw)} bytes), {len(entries)} signature entry(ies)")
for idx, ent in enumerate(entries, start=1):
    t = ent["type"]
    label = {
        mod.EFI_CERT_X509_GUID: "EFI_CERT_X509",
        mod.EFI_CERT_SHA256_GUID: "EFI_CERT_SHA256",
        mod.EFI_CERT_X509_SHA256_GUID: "EFI_CERT_X509_SHA256",
    }.get(t, str(t))
    print(f"  [{idx}] type={label} owner={ent['owner']} data_bytes={len(ent['data'])}")
    if t in (mod.EFI_CERT_SHA256_GUID, mod.EFI_CERT_X509_SHA256_GUID):
        print(f"      sha256={ent['data'][:32].hex()}")
print("[*] First 64 bytes (hex):")
head = raw[:64]
for off in range(0, len(head), 16):
    chunk = head[off:off+16]
    print(f"  {off:04x}: " + " ".join(f"{b:02x}" for b in chunk))
PYEOF
        ;;

    cms)
        if [ $# -lt 2 ] || [ $# -gt 3 ]; then
            echo "[-] Usage: $0 cms <file.pkcs7> <signed.bin> [signer.crt]" >&2
            exit 1
        fi
        SIG_IN="$1"
        CONTENT_IN="$2"
        CERT_IN="${3:-}"
        if [ ! -f "$SIG_IN" ] || [ ! -f "$CONTENT_IN" ]; then
            echo "[-] Error: signature or content file not found." >&2
            exit 1
        fi
        WRAPPED="${TMP_DIR}/wrapped.p7s"
        python3 "$CMS_PY" --wrap "$SIG_IN" "$WRAPPED"
        cms_args=(cms -verify -binary -inform DER -in "$WRAPPED" -content "$CONTENT_IN" -noverify -out "${TMP_DIR}/verified.bin")
        if [ -n "$CERT_IN" ]; then
            if [ ! -f "$CERT_IN" ]; then
                echo "[-] Error: signer cert not found: $CERT_IN" >&2
                exit 1
            fi
            cms_args+=(-certfile "$CERT_IN" -nointern)
        fi
        openssl "${cms_args[@]}"
        echo "[+] CMS cryptographic signature verified (binary mode)."
        ;;

    auth)
        if [ $# -lt 3 ] || [ $# -gt 4 ]; then
            echo "[-] Usage: $0 auth <file.auth> <PK|KEK|db|dbx> <signer.crt> [--append]" >&2
            exit 1
        fi
        AUTH_IN="$1"
        VAR_NAME="$2"
        SIGNER_CRT="$3"
        APPEND_FLAG="${4:-}"
        if [ ! -f "$AUTH_IN" ] || [ ! -f "$SIGNER_CRT" ]; then
            echo "[-] Error: auth packet or signer certificate not found." >&2
            exit 1
        fi
        ATTRS_HEX="$AUTH2_ATTRS_REPLACE_HEX"
        if [ "$APPEND_FLAG" = "--append" ]; then
            ATTRS_HEX="$AUTH2_ATTRS_APPEND_HEX"
        elif [ -n "$APPEND_FLAG" ]; then
            echo "[-] Unknown option for auth mode: $APPEND_FLAG" >&2
            exit 1
        fi
        case "$VAR_NAME" in
            PK)  printf 'P\0K\0'    > "${TMP_DIR}/vname.bin"; VGUID="$AUTH2_GLOBAL_VARIABLE_GUID_HEX" ;;
            KEK) printf 'K\0E\0K\0' > "${TMP_DIR}/vname.bin"; VGUID="$AUTH2_GLOBAL_VARIABLE_GUID_HEX" ;;
            db)  printf 'd\0b\0'    > "${TMP_DIR}/vname.bin"; VGUID="$AUTH2_IMAGE_SECURITY_GUID_HEX" ;;
            dbx) printf 'd\0b\0x\0' > "${TMP_DIR}/vname.bin"; VGUID="$AUTH2_IMAGE_SECURITY_GUID_HEX" ;;
            *)   echo "[-] Error: target must be PK, KEK, db, or dbx." >&2; exit 1 ;;
        esac
        python3 - "$CRYPTO_PY" "$CMS_PY" "$AUTH_IN" "$VGUID" "$ATTRS_HEX" "$TMP_DIR" <<'PYEOF'
import importlib.util, pathlib, sys
crypto_py, cms_py, auth_in, vguid_hex, attrs_hex, tmp_dir = sys.argv[1:7]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
crypto = load("uefi_crypto", crypto_py)
cms = load("cms_to_signed_data", cms_py)
raw = pathlib.Path(auth_in).read_bytes()
info = crypto.parse_auth2_offsets(raw)
tdir = pathlib.Path(tmp_dir)
vname = (tdir / "vname.bin").read_bytes()
tbs = vname + bytes.fromhex(vguid_hex) + bytes.fromhex(attrs_hex) + raw[:16] + raw[info["esl_start"]:]
(tdir / "tbs.bin").write_bytes(tbs)
(tdir / "sig.p7s").write_bytes(cms.wrap_content_info(raw[info["pkcs7_start"]:info["pkcs7_end"]]))
print(f"[*] Auth2 parsed: PKCS#7={info['pkcs7_len']}B, ESL={info['esl_len']}B, attrs=0x{attrs_hex[:2]}")
PYEOF
        openssl cms -verify -binary -inform DER \
            -in "${TMP_DIR}/sig.p7s" \
            -content "${TMP_DIR}/tbs.bin" \
            -certfile "$SIGNER_CRT" \
            -nointern \
            -noverify \
            -out "${TMP_DIR}/verified.bin"
        echo "[+] Auth2 packet signature verified for ${VAR_NAME} against $(basename "$SIGNER_CRT")."
        ;;

    vars-timestamps)
        VARS_TARGET="${BTT_WORKSPACE}/ovmf/VARS.fd"
        EXTRA_FLAGS=()
        for arg in "$@"; do
            case "$arg" in
                --all|--include-deleted|--json) EXTRA_FLAGS+=("$arg") ;;
                -*) echo "[-] Unknown option for vars-timestamps: $arg" >&2; exit 1 ;;
                *) VARS_TARGET="$arg" ;;
            esac
        done
        python3 "$OVMF_VARS_PY" "$VARS_TARGET" "${EXTRA_FLAGS[@]+"${EXTRA_FLAGS[@]}"}"
        ;;

    tcg-log)
        if [ $# -lt 1 ] || [ ! -f "$1" ]; then
            echo "[-] Usage: $0 tcg-log <eventlog.bin> [--json]" >&2
            exit 1
        fi
        python3 "$PCR7_PY" inspect "$@"
        ;;

    pcr7-diff)
        if [ $# -lt 2 ] || [ ! -f "$1" ] || [ ! -f "$2" ]; then
            echo "[-] Usage: $0 pcr7-diff <before_log_or_pcrread> <after_log_or_pcrread> [--pcrs 0,2,4,7,11] [--json]" >&2
            exit 1
        fi
        python3 "$PCR7_PY" diff "$@"
        ;;

    audit-nvram)
        if [ $# -lt 1 ]; then
            echo "[-] Usage: $0 audit-nvram <nvram_dir|OVMF_VARS.fd> [--ref-dbx FILE] [--catalog FILE] [--json|--sarif]" >&2
            exit 1
        fi
        python3 "$AUDIT_PY" audit "$@"
        ;;

    diff-audit)
        if [ $# -lt 2 ]; then
            echo "[-] Usage: $0 diff-audit <baseline.json> <current.json> [--json] [--fail-on-regression]" >&2
            exit 1
        fi
        python3 "$AUDIT_PY" diff "$@"
        ;;

    correlate-telemetry)
        if [ $# -lt 1 ]; then
            echo "[-] Usage: $0 correlate-telemetry <bundle_dir> [--json]" >&2
            exit 1
        fi
        python3 "$CORRELATE_PY" "$@"
        ;;

    *)
        echo "[-] Unknown mode: $MODE" >&2
        PrintHelp >&2
        exit 1
        ;;
esac
