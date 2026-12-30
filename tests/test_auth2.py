"""Auth2 packet structure, Authenticode PE hashing, X509_SHA256, DER hardening, and 03/06/09/10/16."""
from __future__ import annotations

import hashlib
import importlib.util
import struct
from pathlib import Path

import pytest

from helpers import REPO, have_cmd, isolated_env, parse_auth2, run, run_ok

PKCS7_GUID = bytes.fromhex("9dd2af4adf68ee498aa9347d375665a7")
IMAGE_SECURITY_GUID = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
GLOBAL_VARIABLE_GUID = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
STATIC_TIME = bytes.fromhex("EA070A04171E00000000000000000000")
ATTR_REPLACE = bytes.fromhex("27000000")
ATTR_APPEND = bytes.fromhex("67000000")
WIN_CERT_REVISION = 0x0200
WIN_CERT_TYPE_EFI_GUID = 0x0EF1


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _openssl_cms_verify(pkcs7: bytes, tbs: bytes, cert: Path, tmp: Path) -> None:
    cms_mod = _load_mod("cms_to_signed_data", REPO / "scripts" / "lib" / "cms_to_signed_data.py")
    p7 = tmp / "sig.p7s"
    content = tmp / "tbs.bin"
    p7.write_bytes(cms_mod.wrap_content_info(pkcs7))
    content.write_bytes(tbs)
    result = run(
        [
            "openssl",
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            str(p7),
            "-content",
            str(content),
            "-certfile",
            str(cert),
            "-noverify",
            "-out",
            str(tmp / "out.bin"),
        ],
        capture_output=True,
    )
    assert result.returncode == 0, f"cms verify failed:\n{result.stderr}"


def _build_synthetic_pe64(*, checksum: int = 0, sec_blob: bytes = b"", code_byte: int = 0xC3) -> bytes:
    """Build a minimal valid PE32+ file for Authenticode hashing unit tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 60, 0x80)

    pe_sig = b"PE\x00\x00"
    # Machine=AMD64(0x8664), Sections=1, OptionalHeaderSize=240
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x0022)

    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", opt, 64, checksum)  # CheckSum
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes

    sec_hdr = bytearray(40)
    sec_hdr[0:5] = b".text"
    struct.pack_into("<IIII", sec_hdr, 8, 0x200, 0x1000, 0x200, 0x200)  # VirtSize, RVA, RawSize, RawPtr

    code_section = bytearray(0x200)
    code_section[0] = code_byte

    if sec_blob:
        sec_va = 0x400
        struct.pack_into("<II", opt, 112 + 4 * 8, sec_va, len(sec_blob))

    headers = bytes(dos) + pe_sig + coff + bytes(opt) + bytes(sec_hdr)
    headers = headers.ljust(0x200, b"\x00")
    return headers + bytes(code_section) + sec_blob


@pytest.fixture
def isolated_lab(tmp_path):
    if not have_cmd("openssl"):
        pytest.skip("openssl not installed")
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    assert (paths["certs"] / "PK.key").is_file()
    assert (paths["esp"] / "db.esl").is_file()
    return env, paths


def test_static_timestamp_bytes():
    year, month, day, hour, minute, second, pad1 = struct.unpack_from("<HBBBBBB", STATIC_TIME)
    assert (year, month, day, hour, minute, second, pad1) == (2026, 10, 4, 23, 30, 0, 0)
    assert STATIC_TIME[8:] == b"\x00" * 8


def test_cms_der_hardening():
    cms_mod = _load_mod("cms_to_signed_data", REPO / "scripts" / "lib" / "cms_to_signed_data.py")
    # Indefinite-length BER must be rejected.
    with pytest.raises(ValueError):
        cms_mod.to_signed_data(b"\x30\x80\x02\x01\x01\x00\x00")
    # Truncated length octets must be rejected.
    with pytest.raises(ValueError):
        cms_mod.to_signed_data(b"\x30\x82\x01")
    # Non-canonical long-form length (< 128) must be rejected.
    with pytest.raises(ValueError):
        cms_mod.to_signed_data(b"\x30\x81\x03\x02\x01\x01")
    # Trailing bytes outside the declared SignedData length must be sliced away.
    bare = b"\x30\x03\x02\x01\x01"
    assert cms_mod.to_signed_data(bare + b"TRAILING") == bare


def test_pe_authenticode_excludes_checksum_and_cert_table():
    crypto = _load_mod("uefi_crypto", REPO / "scripts" / "lib" / "uefi_crypto.py")
    unsigned_pe = _build_synthetic_pe64(checksum=0x00000000, sec_blob=b"", code_byte=0xC3)
    signed_pe = _build_synthetic_pe64(
        checksum=0x12345678,
        sec_blob=struct.pack("<IHH", 24, 0x0200, 0x0002) + b"\xAB" * 16,
        code_byte=0xC3,
    )
    tampered_pe = _build_synthetic_pe64(checksum=0x00000000, sec_blob=b"", code_byte=0x90)

    d_unsigned = crypto.pe_authenticode_sha256(unsigned_pe)
    d_signed = crypto.pe_authenticode_sha256(signed_pe)
    d_tampered = crypto.pe_authenticode_sha256(tampered_pe)

    assert d_unsigned == d_signed, "Authenticode hash must ignore CheckSum, SECURITY directory, and cert table"
    assert d_unsigned != d_tampered, "Authenticode hash must change when code section bytes change"
    assert d_unsigned != hashlib.sha256(unsigned_pe).digest(), "Authenticode hash must differ from plain file sha256"


def test_03_pk_cryptographically_verifies_with_global_guid(isolated_lab, tmp_path):
    env, paths = isolated_lab
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "PK.esl"), "PK", "--static"],
        env=env,
        capture_output=True,
    )
    auth = paths["esp"] / "update_target_PK.auth"
    assert auth.is_file()
    parsed = parse_auth2(auth)
    assert parsed["efi_time"] == STATIC_TIME
    assert parsed["cert_guid"] == PKCS7_GUID
    assert parsed["esl"] == (paths["esp"] / "PK.esl").read_bytes()

    tbs = (
        "PK".encode("utf-16le")
        + GLOBAL_VARIABLE_GUID
        + ATTR_REPLACE
        + parsed["efi_time"]
        + parsed["esl"]
    )
    _openssl_cms_verify(parsed["pkcs7"], tbs, paths["certs"] / "PK.crt", tmp_path)


def test_03_and_09_append_mode_uses_0x67_and_verifies(isolated_lab, tmp_path):
    env, paths = isolated_lab
    # --append on PK must be rejected per UEFI spec.
    bad = run(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "PK.esl"), "PK", "--append"],
        env=env,
        capture_output=True,
    )
    assert bad.returncode != 0

    # --append on db via 03
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "db.esl"), "db", "--static", "--append"],
        env=env,
        capture_output=True,
    )
    auth_03 = paths["esp"] / "update_target_db.auth"
    parsed_03 = parse_auth2(auth_03)
    tbs_03 = (
        "db".encode("utf-16le")
        + IMAGE_SECURITY_GUID
        + ATTR_APPEND
        + parsed_03["efi_time"]
        + parsed_03["esl"]
    )
    _openssl_cms_verify(parsed_03["pkcs7"], tbs_03, paths["certs"] / "KEK.crt", tmp_path)

    # Verify via verify_signatures.sh auth --append
    run_ok(
        [
            str(REPO / "verify_signatures.sh"),
            "auth",
            str(auth_03),
            "db",
            str(paths["certs"] / "KEK.crt"),
            "--append",
        ],
        env=env,
        capture_output=True,
    )

    # --append on dbx via 09
    run_ok(
        [str(REPO / "sign_db_with_kek.sh"), str(paths["esp"] / "db.esl"), "dbx", "--append"],
        env=env,
        capture_output=True,
    )
    auth_09 = paths["esp"] / "update_dbx_secured.auth"
    run_ok(
        [
            str(REPO / "verify_signatures.sh"),
            "auth",
            str(auth_09),
            "dbx",
            str(paths["certs"] / "KEK.crt"),
            "--append",
        ],
        env=env,
        capture_output=True,
    )


def test_03_dbx_cert_hash_uses_x509_sha256_guid_and_06_handles_pem_and_der(isolated_lab, tmp_path):
    env, paths = isolated_lab
    crypto = _load_mod("uefi_crypto", REPO / "scripts" / "lib" / "uefi_crypto.py")

    # --cert-hash targeting db must be refused (only valid in dbx).
    bad = run(
        [str(REPO / "generate_auth_update.sh"), str(paths["certs"] / "db.crt"), "db", "--cert-hash"],
        env=env,
        capture_output=True,
    )
    assert bad.returncode != 0

    # --cert-hash targeting dbx produces EFI_CERT_X509_SHA256_GUID (64-byte record).
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["certs"] / "db.crt"), "dbx", "--cert-hash", "--static"],
        env=env,
        capture_output=True,
    )
    parsed = parse_auth2(paths["esp"] / "update_target_dbx.auth")
    entries = crypto.parse_esl_entries(parsed["esl"])
    assert len(entries) == 1
    assert entries[0]["type"] == crypto.EFI_CERT_X509_SHA256_GUID
    assert len(entries[0]["data"]) == 48  # 32B TBS hash + 16B TimeOfRevocation

    # 06 on PEM cert and DER cert must produce the exact same TBSCertificate SHA-256.
    run_ok([str(REPO / "hash_cert_for_nvram.sh"), str(paths["certs"] / "db.crt")], env=env, capture_output=True)
    pem_hash = (paths["certs"] / "cert_fingerprint.hex").read_text().strip()
    der_path = tmp_path / "db.cer"
    run_ok(["openssl", "x509", "-in", str(paths["certs"] / "db.crt"), "-outform", "DER", "-out", str(der_path)])
    run_ok([str(REPO / "hash_cert_for_nvram.sh"), str(der_path)], env=env, capture_output=True)
    der_hash = (paths["certs"] / "cert_fingerprint.hex").read_text().strip()
    assert pem_hash == der_hash == entries[0]["data"][:32].hex()


def test_10_corrupts_pkcs7_and_16_detects_tampering(isolated_lab, tmp_path):
    env, paths = isolated_lab
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "db.esl"), "db", "--static"],
        env=env,
        capture_output=True,
    )
    valid = paths["esp"] / "update_target_db.auth"
    bad = paths["esp"] / "violation_test_corrupted.auth"

    run_ok([str(REPO / "simulate_integrity_violation.sh"), str(valid), str(bad)], env=env, capture_output=True)
    assert valid.stat().st_size == bad.stat().st_size
    v_parsed = parse_auth2(valid)
    b_parsed = parse_auth2(bad)
    # Default --region pkcs7 must alter PKCS#7 bytes, leaving ESL untouched.
    assert v_parsed["pkcs7"] != b_parsed["pkcs7"]
    assert v_parsed["esl"] == b_parsed["esl"]

    # 16 auth must pass on valid and fail on corrupted.
    run_ok(
        [str(REPO / "verify_signatures.sh"), "auth", str(valid), "db", str(paths["certs"] / "KEK.crt")],
        env=env,
        capture_output=True,
    )
    fail = run(
        [str(REPO / "verify_signatures.sh"), "auth", str(bad), "db", str(paths["certs"] / "KEK.crt")],
        env=env,
        capture_output=True,
    )
    assert fail.returncode != 0


def test_ovmf_vars_timestamp_parser(tmp_path):
    """Verify scripts/lib/ovmf_vars.py parses AUTHENTICATED_VARIABLE_HEADER timestamps."""
    import json
    import uuid

    # Build a synthetic EDK2 authenticated variable store containing PK with 2026-10-04 23:30:00 UTC.
    store_sig = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792").bytes_le
    pk_guid = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c").bytes_le
    name_bytes = "PK\x00".encode("utf-16le")
    data_bytes = b"\xAA\xBB\xCC\xDD"
    entry_hdr = struct.pack(
        "<HBB I Q 16s I I I",
        0x55AA,
        0x3F,
        0,
        0x27,
        0,
        STATIC_TIME,
        0,
        len(name_bytes),
        len(data_bytes),
    ) + pk_guid
    entry = entry_hdr + name_bytes + data_bytes
    entry = entry.ljust((len(entry) + 3) & ~3, b"\xFF")
    body = entry + b"\xFF" * 64
    store_hdr = store_sig + struct.pack("<IBBHI", 28 + len(body), 0x5A, 0xFE, 0, 0)
    vars_img = tmp_path / "OVMF_VARS_test.fd"
    vars_img.write_bytes(b"\x00" * 64 + store_hdr + body)

    res = run_ok(
        [str(REPO / "verify_signatures.sh"), "vars-timestamps", str(vars_img), "--json"],
        capture_output=True,
    )
    items = json.loads(res.stdout)
    assert len(items) == 1
    assert items[0]["name"] == "PK"
    assert items[0]["timestamp"] == "2026-10-04 23:30:00 UTC"
    assert items[0]["attributes_hex"] == "0x00000027"


def test_pcr7_diff_detects_policy_change_and_authority(tmp_path):
    """Verify scripts/lib/pcr7_diff.py replays SHA-256 PCR 7 and detects policy/authority diffs."""
    import json
    import uuid

    spec_id = (
        b"Spec ID Event03\x00"
        + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, 1)
        + struct.pack("<HH", 0x000B, 32)
        + b"\x00"
    )
    ev0 = struct.pack("<II20sI", 0, 0x00000003, b"\x00" * 20, len(spec_id)) + spec_id

    def make_pcr7_var_ev(ev_type: int, name: str, payload: bytes, dig: bytes) -> bytes:
        g = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f").bytes_le
        wname = name.encode("utf-16le")
        vdata = g + struct.pack("<QQ", len(name), len(payload)) + wname + payload
        return (
            struct.pack("<III", 7, ev_type, 1)
            + struct.pack("<H", 0x000B)
            + dig
            + struct.pack("<I", len(vdata))
            + vdata
        )

    ev_db_before = make_pcr7_var_ev(0x80000001, "db", b"old-db", hashlib.sha256(b"old-db").digest())
    ev_db_after = make_pcr7_var_ev(0x80000001, "db", b"new-db", hashlib.sha256(b"new-db").digest())
    ev_auth = make_pcr7_var_ev(0x800000E0, "db", b"signer-cert", hashlib.sha256(b"signer-cert").digest())

    log_before = tmp_path / "before.bin"
    log_same = tmp_path / "same.bin"
    log_after = tmp_path / "after.bin"
    log_before.write_bytes(ev0 + ev_db_before)
    log_same.write_bytes(ev0 + ev_db_before)
    log_after.write_bytes(ev0 + ev_db_after + ev_auth)

    # Identical logs (e.g., rejected .auth) -> unchanged.
    r_same = run_ok(
        [str(REPO / "verify_signatures.sh"), "pcr7-diff", str(log_before), str(log_same), "--json"],
        capture_output=True,
    )
    same_j = json.loads(r_same.stdout)
    assert same_j["changed"] is False

    # Updated db + EV_EFI_VARIABLE_AUTHORITY -> changed.
    r_diff = run_ok(
        [str(REPO / "verify_signatures.sh"), "pcr7-diff", str(log_before), str(log_after), "--json"],
        capture_output=True,
    )
    diff_j = json.loads(r_diff.stdout)
    assert diff_j["changed"] is True
    assert diff_j["before_digest"] != diff_j["after_digest"]
    assert diff_j["after_authority_events"] == 1


def test_dynamic_timestamp_03_and_09(isolated_lab):
    """Verify --dynamic and signed +/- second offsets work end-to-end in 03 and 09."""
    env, paths = isolated_lab
    crypto = _load_mod("uefi_crypto", REPO / "scripts" / "lib" / "uefi_crypto.py")
    # 2026-10-04 23:30:00 UTC == epoch 1791156600 must match STATIC_TIME byte-for-byte.
    assert crypto.epoch_to_efi_time(1791156600) == STATIC_TIME

    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "db.esl"), "db", "--dynamic", "-3600"],
        env=env,
        capture_output=True,
    )
    run_ok(
        [str(REPO / "verify_signatures.sh"), "auth", str(paths["esp"] / "update_target_db.auth"), "db", str(paths["certs"] / "KEK.crt")],
        env=env,
        capture_output=True,
    )
    run_ok(
        [str(REPO / "sign_db_with_kek.sh"), "--dynamic", "+600"],
        env=env,
        capture_output=True,
    )
    run_ok(
        [str(REPO / "verify_signatures.sh"), "auth", str(paths["esp"] / "update_db_secured.auth"), "db", str(paths["certs"] / "KEK.crt")],
        env=env,
        capture_output=True,
    )


def test_offline_ovmf_vars_enroll_without_pk_key(isolated_lab, tmp_path):
    """Verify scripts/lib/ovmf_vars.py enrolls raw PK/KEK/db ESLs into OVMF_VARS.fd without PK.key."""
    import uuid
    env, paths = isolated_lab
    ovmf_mod = _load_mod("ovmf_vars", REPO / "scripts" / "lib" / "ovmf_vars.py")

    # Delete PK.key to confirm offline enrollment requires zero private keys.
    (paths["certs"] / "PK.key").unlink()
    store_hdr = (
        uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792").bytes_le
        + struct.pack("<IBBHI", 0xE000, 0x5A, 0xFE, 0, 0)
    )
    fake_vars = b"\x00" * 0x48 + store_hdr + b"\xFF" * (0xE000 - 28)
    vars_path = tmp_path / "OVMF_VARS.fd"
    vars_path.write_bytes(fake_vars)

    run_ok(
        [
            str(REPO / "enroll_ovmf_vars.sh"),
            "--vars", str(vars_path),
            "--from-dir", str(paths["esp"]),
        ],
        env=env,
        capture_output=True,
    )
    entries = {e["name"]: e for e in ovmf_mod.parse_ovmf_vars(vars_path.read_bytes())}
    assert {"PK", "KEK", "db", "SecureBootEnable", "CustomMode"} <= set(entries.keys())
    assert entries["PK"]["attributes_hex"] == "0x00000027"
    assert entries["PK"]["data_size"] == (paths["esp"] / "PK.esl").stat().st_size


