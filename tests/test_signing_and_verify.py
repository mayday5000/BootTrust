"""End-to-end host tests for signing (04/05/07/08), verification (16), offline VARS (17),
ISO staging (11), URL guards (00), PE/EFI binary validation, and release checksums."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import uuid
from pathlib import Path

import pytest

from helpers import REPO, find_efi_inc, have_cmd, isolated_env, parse_auth2, run, run_ok


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _get_real_unsigned_efi(tmp_path: Path) -> Path:
    """Return a real unsigned PE32+ EFI application for signing tests."""
    for candidate in (
        REPO / "uefi" / "build" / "SignatureParserApp.efi",
        REPO / "release" / "uefi" / "SignatureParserApp.efi",
    ):
        if candidate.is_file():
            dst = tmp_path / "sample_unsigned.efi"
            dst.write_bytes(candidate.read_bytes())
            return dst
    if (find_efi_inc() / "x86_64" / "efibind.h").is_file() and have_cmd("gcc", "ld", "objcopy"):
        authset = tmp_path / "BttAuthSet.efi"
        hello = tmp_path / "BttHello.efi"
        res = run(["bash", str(REPO / "tests" / "efi" / "build_btt_authset.sh"), str(authset), str(hello)], capture_output=True)
        if res.returncode == 0 and hello.is_file():
            return hello
    pytest.skip("no real unsigned .efi binary available (build uefi/ or install gnu-efi)")


def test_00_download_rejects_placeholder_and_invalid_urls(tmp_path):
    env, _ = isolated_env(tmp_path)
    script = str(REPO / "download_windows_iso.sh")
    for bad_args in (
        ["--win11", "--url", "https://microsoft.com"],
        ["--win11", "--url", "https://microsoft.com/"],
        ["--win10", "--url", "https://example.invalid/win10.iso"],
        ["--win11", "--url", "ftp://mirror.local/win11.iso"],
        ["--url", "https://mirror.local/win11.iso"],  # missing --win10/--win11/--output
    ):
        res = run([script, *bad_args], env=env, capture_output=True)
        assert res.returncode != 0, f"expected failure for {bad_args}, got 0"


def test_04_05_07_08_full_pe_signing_extraction_and_cosigning(tmp_path):
    if not have_cmd("openssl", "sbattach", "sbsign", "sbverify", "pesign", "certutil", "pk12util"):
        pytest.skip("signing toolchain (openssl/sbsigntool/pesign/nss) not installed")
    crypto = _load_mod("uefi_crypto", REPO / "scripts" / "lib" / "uefi_crypto.py")
    env, paths = isolated_env(tmp_path)

    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    unsigned_efi = _get_real_unsigned_efi(tmp_path)
    orig_auth_hash = crypto.pe_authenticode_sha256(unsigned_efi.read_bytes())

    # 05: Sign unsigned binary with lab db key.
    res05 = run_ok([str(REPO / "sign_custom_winboot.sh"), str(unsigned_efi)], env=env, capture_output=True)
    assert "Signatures stripped: 0" in res05.stdout
    signed_efi = paths["esp"] / "winboot_signed.efi"
    assert signed_efi.is_file()
    assert crypto.pe_authenticode_sha256(signed_efi.read_bytes()) == orig_auth_hash
    run_ok(["sbverify", "--cert", str(paths["certs"] / "db.crt"), str(signed_efi)], capture_output=True)

    # 04: Non-destructively detach PKCS#7 signature.
    signed_sha_before = hashlib.sha256(signed_efi.read_bytes()).hexdigest()
    run_ok([str(REPO / "extract_ms_certs.sh"), str(signed_efi)], env=env, capture_output=True)
    assert hashlib.sha256(signed_efi.read_bytes()).hexdigest() == signed_sha_before
    p7b_host = paths["certs"] / "extracted" / "ms_winboot_signature.p7b"
    p7b_esp = paths["esp"] / "ms_winboot_signature.p7b"
    assert p7b_host.is_file() and p7b_esp.is_file()
    assert p7b_host.read_bytes() == p7b_esp.read_bytes()

    # 07: Extract certificates from .p7b into ESL.
    run_ok([str(REPO / "extract_certs_to_esl.sh")], env=env, capture_output=True)
    esl_esp = paths["esp"] / "extracted_ms_db.esl"
    assert esl_esp.is_file()
    entries = crypto.parse_esl_entries(esl_esp.read_bytes())
    assert len(entries) == 1
    assert entries[0]["type"] == crypto.EFI_CERT_X509_GUID

    # 08: Co-sign with independent secondary vendor2 key.
    run_ok([str(REPO / "cosign_application.sh")], env=env, capture_output=True)
    cosigned_efi = paths["esp"] / "winboot_cosigned.efi"
    assert cosigned_efi.is_file()
    assert crypto.pe_authenticode_sha256(cosigned_efi.read_bytes()) == orig_auth_hash
    run_ok(["sbverify", "--cert", str(paths["certs"] / "db.crt"), str(cosigned_efi)], capture_output=True)
    run_ok(
        ["sbverify", "--cert", str(paths["certs"] / "secondary" / "vendor2.crt"), str(cosigned_efi)],
        capture_output=True,
    )

    # 05 on dual-signed binary must strip BOTH signatures cleanly before re-signing with db.
    res05_dual = run_ok([str(REPO / "sign_custom_winboot.sh"), str(cosigned_efi)], env=env, capture_output=True)
    assert "Signatures stripped: 2" in res05_dual.stdout
    run_ok(["sbverify", "--cert", str(paths["certs"] / "db.crt"), str(signed_efi)], capture_output=True)
    verify_v2 = run(
        ["sbverify", "--cert", str(paths["certs"] / "secondary" / "vendor2.crt"), str(signed_efi)],
        capture_output=True,
    )
    assert verify_v2.returncode != 0, "secondary co-signer must have been stripped"


def test_07_multi_cert_p7b_preserves_entire_chain(tmp_path):
    if not have_cmd("openssl"):
        pytest.skip("openssl not installed")
    crypto = _load_mod("uefi_crypto", REPO / "scripts" / "lib" / "uefi_crypto.py")
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    chain_p7b = tmp_path / "three_certs.p7b"
    run_ok(
        [
            "openssl",
            "crl2pkcs7",
            "-nocrl",
            "-certfile",
            str(paths["certs"] / "PK.crt"),
            "-certfile",
            str(paths["certs"] / "KEK.crt"),
            "-certfile",
            str(paths["certs"] / "db.crt"),
            "-outform",
            "DER",
            "-out",
            str(chain_p7b),
        ],
        capture_output=True,
    )
    run_ok([str(REPO / "extract_certs_to_esl.sh"), str(chain_p7b)], env=env, capture_output=True)
    entries = crypto.parse_esl_entries((paths["esp"] / "extracted_ms_db.esl").read_bytes())
    assert len(entries) == 3
    assert all(e["type"] == crypto.EFI_CERT_X509_GUID for e in entries)


def test_10_payload_region_corruption_and_16_detection(tmp_path):
    if not have_cmd("openssl"):
        pytest.skip("openssl not installed")
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "db.esl"), "db", "--static"],
        env=env,
        capture_output=True,
    )
    valid = paths["esp"] / "update_target_db.auth"
    bad_payload = paths["esp"] / "corrupted_payload.auth"
    run_ok(
        [str(REPO / "simulate_integrity_violation.sh"), str(valid), str(bad_payload), "--region", "payload"],
        env=env,
        capture_output=True,
    )
    v_parsed = parse_auth2(valid)
    b_parsed = parse_auth2(bad_payload)
    assert v_parsed["pkcs7"] == b_parsed["pkcs7"]
    assert v_parsed["esl"] != b_parsed["esl"]

    fail = run(
        [str(REPO / "verify_signatures.sh"), "auth", str(bad_payload), "db", str(paths["certs"] / "KEK.crt")],
        env=env,
        capture_output=True,
    )
    assert fail.returncode != 0


def test_16_verify_all_subcommands(tmp_path):
    if not have_cmd("openssl"):
        pytest.skip("openssl not installed")
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    # x509 PEM & DER
    pem_crt = paths["certs"] / "db.crt"
    der_crt = tmp_path / "db.cer"
    run_ok(["openssl", "x509", "-in", str(pem_crt), "-outform", "DER", "-out", str(der_crt)], capture_output=True)
    r_pem = run_ok([str(REPO / "verify_signatures.sh"), "x509", str(pem_crt)], env=env, capture_output=True)
    r_der = run_ok([str(REPO / "verify_signatures.sh"), "x509", str(der_crt)], env=env, capture_output=True)
    assert "SHA256 Fingerprint=" in r_pem.stdout
    assert r_pem.stdout == r_der.stdout

    # p7b
    p7b = tmp_path / "db.p7b"
    run_ok(
        ["openssl", "crl2pkcs7", "-nocrl", "-certfile", str(pem_crt), "-outform", "DER", "-out", str(p7b)],
        capture_output=True,
    )
    r_p7b = run_ok([str(REPO / "verify_signatures.sh"), "p7b", str(p7b)], env=env, capture_output=True)
    assert "BootTrust Toolkit Lab Authorized Signer" in r_p7b.stdout

    # esl (X509 and X509_SHA256)
    r_esl = run_ok(
        [str(REPO / "verify_signatures.sh"), "esl", str(paths["esp"] / "db.esl")],
        env=env,
        capture_output=True,
    )
    assert "EFI_CERT_X509" in r_esl.stdout

    run_ok([str(REPO / "hash_cert_for_nvram.sh"), str(pem_crt)], env=env, capture_output=True)
    r_esl2 = run_ok(
        [str(REPO / "verify_signatures.sh"), "esl", str(paths["esp"] / "cert_x509_sha256_dbx.esl")],
        env=env,
        capture_output=True,
    )
    assert "EFI_CERT_X509_SHA256" in r_esl2.stdout

    # cms (bare SignedData extracted from .auth + tampered content failure)
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "db.esl"), "db", "--static"],
        env=env,
        capture_output=True,
    )
    parsed = parse_auth2(paths["esp"] / "update_target_db.auth")
    bare_p7 = tmp_path / "bare.pkcs7"
    bare_p7.write_bytes(parsed["pkcs7"])
    tbs_ok = tmp_path / "tbs_ok.bin"
    tbs_bad = tmp_path / "tbs_bad.bin"
    img_guid = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
    tbs_bytes = "db".encode("utf-16le") + img_guid + bytes.fromhex("27000000") + parsed["efi_time"] + parsed["esl"]
    tbs_ok.write_bytes(tbs_bytes)
    tbs_bad.write_bytes(tbs_bytes[:-1] + bytes([tbs_bytes[-1] ^ 0xFF]))

    run_ok(
        [str(REPO / "verify_signatures.sh"), "cms", str(bare_p7), str(tbs_ok), str(paths["certs"] / "KEK.crt")],
        env=env,
        capture_output=True,
    )
    cms_fail = run(
        [str(REPO / "verify_signatures.sh"), "cms", str(bare_p7), str(tbs_bad), str(paths["certs"] / "KEK.crt")],
        env=env,
        capture_output=True,
    )
    assert cms_fail.returncode != 0

    # Strict -nointern check: verifying KEK-signed db.auth / CMS against WRONG signer (PK.crt) MUST fail.
    cms_wrong_signer = run(
        [str(REPO / "verify_signatures.sh"), "cms", str(bare_p7), str(tbs_ok), str(paths["certs"] / "PK.crt")],
        env=env,
        capture_output=True,
    )
    assert cms_wrong_signer.returncode != 0, "16 cms must reject wrong signer cert (-nointern)"
    auth_wrong_signer = run(
        [
            str(REPO / "verify_signatures.sh"),
            "auth",
            str(paths["esp"] / "update_target_db.auth"),
            "db",
            str(paths["certs"] / "PK.crt"),
        ],
        env=env,
        capture_output=True,
    )
    assert auth_wrong_signer.returncode != 0, "16 auth must reject wrong signer cert (-nointern)"

    # tcg-log (legacy SHA-1 format)
    legacy_log = tmp_path / "legacy_tcg.bin"
    sha1_dig = hashlib.sha1(b"boot-event").digest()
    legacy_log.write_bytes(struct.pack("<II20sI", 7, 0x80000001, sha1_dig, 4) + b"TEST")
    r_tcg = run_ok(
        [str(REPO / "verify_signatures.sh"), "tcg-log", str(legacy_log), "--json"],
        env=env,
        capture_output=True,
    )
    tcg_data = json.loads(r_tcg.stdout)
    assert tcg_data["format"] == "legacy-sha1"
    assert tcg_data["event_count"] == 1
    assert "7" in tcg_data["pcr_sha1"]

    # pcr7-diff on text tpm2_pcrread snapshots
    snap_a = tmp_path / "pcr_a.txt"
    snap_b = tmp_path / "pcr_b.txt"
    snap_a.write_text("sha256:\n  7 : 0x" + "11" * 32 + "\n")
    snap_b.write_text("sha256:\n  7 : 0x" + "22" * 32 + "\n")
    r_same = run_ok(
        [str(REPO / "verify_signatures.sh"), "pcr7-diff", str(snap_a), str(snap_a), "--json"],
        env=env,
        capture_output=True,
    )
    assert json.loads(r_same.stdout)["changed"] is False
    r_diff = run_ok(
        [str(REPO / "verify_signatures.sh"), "pcr7-diff", str(snap_a), str(snap_b), "--json"],
        env=env,
        capture_output=True,
    )
    diff_j = json.loads(r_diff.stdout)
    assert diff_j["changed"] is True
    assert diff_j["before_digest"] == "11" * 32
    assert diff_j["after_digest"] == "22" * 32


def test_17_enroll_ovmf_vars_options_compaction_and_errors(tmp_path):
    if not have_cmd("openssl"):
        pytest.skip("openssl not installed")
    ovmf_mod = _load_mod("ovmf_vars", REPO / "scripts" / "lib" / "ovmf_vars.py")
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    # Build a synthetic VARS store containing an unrelated active variable and a deleted record.
    custom_guid = uuid.UUID("11223344-5566-7788-99aa-bbccddeeff00")
    active_rec = ovmf_mod._serialize_record(
        {
            "name": "BootOrder",
            "guid": custom_guid,
            "state": ovmf_mod.VAR_ADDED,
            "attributes": 0x7,
            "data": b"\x01\x00\x02\x00",
        }
    )
    deleted_rec = ovmf_mod._serialize_record(
        {
            "name": "StaleDeletedVar",
            "guid": custom_guid,
            "state": 0x3D,  # VAR_IN_DELETED_TRANSITION
            "attributes": 0x7,
            "data": b"\xAA" * 32,
        }
    )
    store_size = 0xE000
    body = active_rec + deleted_rec + b"\xFF" * (store_size - 28 - len(active_rec) - len(deleted_rec))
    store_hdr = ovmf_mod.EFI_AUTHENTICATED_VARIABLE_GUID.bytes_le + struct.pack("<IBBHI", store_size, 0x5A, 0xFE, 0, 0)
    src_vars = tmp_path / "src_vars.fd"
    out_vars = tmp_path / "out_vars.fd"
    src_vars.write_bytes(b"\x00" * 0x48 + store_hdr + body)
    src_orig = src_vars.read_bytes()

    run_ok(
        [
            str(REPO / "enroll_ovmf_vars.sh"),
            "--vars",
            str(src_vars),
            "--output",
            str(out_vars),
            "--from-dir",
            str(paths["esp"]),
            "--disable-secure-boot",
            "--dynamic",
        ],
        env=env,
        capture_output=True,
    )
    # --output must not mutate --vars in place.
    assert src_vars.read_bytes() == src_orig
    all_entries = ovmf_mod.parse_ovmf_vars(out_vars.read_bytes(), include_deleted=True)
    names = {e["name"] for e in all_entries}
    assert "BootOrder" in names, "unrelated active NVRAM variable must be preserved"
    assert "StaleDeletedVar" not in names, "deleted records must be compacted"
    assert {"PK", "KEK", "db", "SecureBootEnable", "CustomMode", "certdb"} <= names

    # Verify SecureBootEnable == 0x00 due to --disable-secure-boot.
    _, _, raw_recs = ovmf_mod._parse_raw_records(out_vars.read_bytes())
    sb_enable = [r for r in raw_recs if r["name"] == "SecureBootEnable"][0]
    assert sb_enable["data"] == b"\x00"

    # Malformed ESL must be rejected cleanly.
    bad_esl = tmp_path / "bad.esl"
    bad_esl.write_bytes(b"NOT_AN_ESL")
    bad_res = run(
        [str(REPO / "enroll_ovmf_vars.sh"), "--vars", str(src_vars), "--db", str(bad_esl)],
        env=env,
        capture_output=True,
    )
    assert bad_res.returncode != 0

    # Tiny variable store must fail with capacity overflow error.
    tiny_store = ovmf_mod.EFI_AUTHENTICATED_VARIABLE_GUID.bytes_le + struct.pack("<IBBHI", 256, 0x5A, 0xFE, 0, 0) + b"\xFF" * (256 - 28)
    tiny_vars = tmp_path / "tiny_vars.fd"
    tiny_vars.write_bytes(tiny_store)
    overflow_res = run(
        [str(REPO / "enroll_ovmf_vars.sh"), "--vars", str(tiny_vars), "--from-dir", str(paths["esp"])],
        env=env,
        capture_output=True,
    )
    assert overflow_res.returncode != 0
    assert "exceed" in (overflow_res.stdout + overflow_res.stderr).lower()


def test_11_stage_auth_and_clean(tmp_path):
    if not have_cmd("xorriso", "openssl"):
        pytest.skip("xorriso or openssl not installed")
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    run_ok(
        [str(REPO / "generate_auth_update.sh"), str(paths["esp"] / "db.esl"), "db", "--static"],
        env=env,
        capture_output=True,
    )

    payload = tmp_path / "iso_tree"
    (payload / "efi" / "boot").mkdir(parents=True)
    (payload / "efi" / "microsoft" / "boot").mkdir(parents=True)
    (payload / "sources").mkdir(parents=True)
    (payload / "efi" / "boot" / "bootx64.efi").write_bytes(b"MZ-ORIG")
    (payload / "efi" / "microsoft" / "boot" / "cdboot.efi").write_bytes(b"MZ-CD")
    (payload / "sources" / "boot.wim").write_bytes(b"WIM\x00")
    vanilla = tmp_path / "vanilla.iso"
    run_ok(["xorriso", "-as", "mkisofs", "-R", "-J", "-V", "USVAUTH", "-o", str(vanilla), str(payload)], capture_output=True)

    signed = tmp_path / "signed.efi"
    signed.write_bytes(b"MZ-SIGNED-FIXTURE")
    out_iso = tmp_path / "staged.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla),
            "--signed-efi",
            str(signed),
            "--output",
            str(out_iso),
            "--stage-auth",
            "auto",
            "--all",
            "--force",
        ],
        env=env,
        capture_output=True,
    )
    ls_res = run_ok(["xorriso", "-indev", str(out_iso), "-ls", "/efi/boottrust"], capture_output=True)
    assert "update_target_db.auth" in (ls_res.stdout + ls_res.stderr)

    # --clean must remove unpacked tree and state dir.
    run_ok([str(REPO / "extract_and_patch_iso.sh"), "--clean"], env=env, capture_output=True)
    assert not paths["iso_dir"].exists()
    assert not paths["state_dir"].exists()


def test_uefi_binaries_are_valid_pe32plus_efi_applications():
    crypto = _load_mod("uefi_crypto", REPO / "scripts" / "lib" / "uefi_crypto.py")
    checked = 0
    for rel in (
        "uefi/build/SecureManagerApp.efi",
        "uefi/build/SignatureParserApp.efi",
        "uefi/build/LabShimApp.efi",
        "release/uefi/SecureManagerApp.efi",
        "release/uefi/SignatureParserApp.efi",
        "release/uefi/LabShimApp.efi",
    ):
        p = REPO / rel
        if not p.is_file():
            continue
        data = p.read_bytes()
        assert data[:2] == b"MZ", rel
        e_lfanew = struct.unpack_from("<I", data, 60)[0]
        assert data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00", rel
        machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
        assert machine == 0x8664, f"{rel}: expected AMD64 machine 0x8664, got 0x{machine:04x}"
        opt_off = e_lfanew + 24
        opt_magic = struct.unpack_from("<H", data, opt_off)[0]
        assert opt_magic == 0x20B, f"{rel}: expected PE32+ magic 0x20B, got 0x{opt_magic:04x}"
        subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
        assert subsystem == 10, f"{rel}: expected EFI_APPLICATION subsystem 10, got {subsystem}"
        digest = crypto.pe_authenticode_sha256(data)
        assert len(digest) == 32
        checked += 1
    if checked == 0:
        pytest.skip("no built .efi binaries present under uefi/build/ or release/uefi/")


def test_release_sha256sums_valid():
    sums = REPO / "release" / "SHA256SUMS.txt"
    assert sums.is_file()
    for line in sums.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        expected, relpath = line.split(None, 1)
        relpath = relpath.lstrip("*")
        target = REPO / "release" / relpath
        assert target.is_file(), f"missing release file listed in SHA256SUMS.txt: {relpath}"
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == expected, f"checksum mismatch for release/{relpath}"
