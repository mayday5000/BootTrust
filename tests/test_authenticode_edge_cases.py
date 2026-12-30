"""Tests for Authenticode & PE edge-case specimens (simulate_integrity_violation.sh --mode)."""
from __future__ import annotations

import shutil

import pytest

from helpers import REPO, isolated_env, load_script_module, run_ok

uefi_crypto = load_script_module("uefi_crypto", "uefi_crypto.py")


@pytest.mark.skipif(
    any(shutil.which(c) is None for c in ("pesign", "certutil", "pk12util", "sbverify")),
    reason="pesign / libnss3-tools / sbverify required",
)
def test_10_pe_overlay_pad_and_dual_sign_and_dbt_boundary(tmp_path):
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    sample_efi = REPO / "release" / "uefi" / "SecureManagerApp.efi"
    signed = tmp_path / "signed.efi"
    padded = tmp_path / "padded.efi"

    run_ok([str(REPO / "sign_custom_winboot.sh"), str(sample_efi)], env=env, capture_output=True)
    signed.write_bytes((paths["esp"] / "winboot_signed.efi").read_bytes())
    orig_hash = uefi_crypto.pe_authenticode_sha256(signed.read_bytes())

    # 1. CVE-2013-3900 WIN_CERTIFICATE overlay padding probe.
    run_ok(
        [
            str(REPO / "simulate_integrity_violation.sh"),
            "--mode",
            "pe-overlay-pad",
            "--pe",
            str(signed),
            "--out",
            str(padded),
            "--pad-bytes",
            "72",
        ],
        env=env,
        capture_output=True,
    )
    assert padded.stat().st_size == signed.stat().st_size + 72
    assert uefi_crypto.pe_authenticode_sha256(padded.read_bytes()) == orig_hash
    run_ok(["sbverify", "--cert", str(paths["certs"] / "db.crt"), str(padded)], capture_output=True)

    # 2. Dual-signed PE + single-signer dbx revocation packet.
    dual_dir = tmp_path / "dual"
    run_ok(
        [
            str(REPO / "simulate_integrity_violation.sh"),
            "--mode",
            "dual-sign-revoked",
            "--pe",
            str(sample_efi),
            "--out",
            str(dual_dir),
        ],
        env=env,
        capture_output=True,
    )
    assert (dual_dir / "dual_signed.efi").is_file()
    assert (dual_dir / "revoke_secondary_dbx.auth").is_file()
    run_ok(
        [
            str(REPO / "verify_signatures.sh"),
            "auth",
            str(dual_dir / "revoke_secondary_dbx.auth"),
            "dbx",
            str(paths["certs"] / "KEK.crt"),
            "--append",
        ],
        env=env,
        capture_output=True,
    )

    # 3. dbt / EFI_CERT_X509_SHA256 revocation boundary ESL.
    dbt_esl = tmp_path / "dbt_rev.esl"
    run_ok(
        [
            str(REPO / "simulate_integrity_violation.sh"),
            "--mode",
            "dbt-revocation-boundary",
            "--cert",
            str(paths["certs"] / "db.crt"),
            "--out",
            str(dbt_esl),
            "--revocation-time",
            "2026-06-15",
        ],
        env=env,
        capture_output=True,
    )
    entries = uefi_crypto.parse_esl_entries(dbt_esl.read_bytes())
    assert len(entries) == 1
    assert entries[0]["type"] == uefi_crypto.EFI_CERT_X509_SHA256_GUID
    assert len(entries[0]["data"]) == 48
