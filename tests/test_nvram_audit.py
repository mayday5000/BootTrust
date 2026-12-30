"""Unit & integration tests for NVRAM posture auditing (PKfail, CA 2011/2023, dbx, SARIF, diff)."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from helpers import REPO, isolated_env, load_script_module, run, run_ok

uefi_crypto = load_script_module("uefi_crypto", "uefi_crypto.py")


def _mk_cert(tmp_path: Path, name: str, cn: str, bits: int = 2048, md: str = "sha256") -> Path:
    key = tmp_path / f"{name}.key"
    crt = tmp_path / f"{name}.crt"
    run_ok(
        [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-newkey",
            f"rsa:{bits}",
            "-nodes",
            f"-{md}",
            "-days",
            "365",
            "-keyout",
            str(key),
            "-out",
            str(crt),
            "-subj",
            f"/CN={cn}/",
        ],
        capture_output=True,
    )
    return crt


def _to_esl(crt: Path, out: Path) -> None:
    ders = uefi_crypto.certs_to_ders(crt.read_bytes())
    out.write_bytes(uefi_crypto.build_esl_x509(ders[0]))


def test_nvram_audit_detects_pkfail_weak_crypto_ca2011_and_empty_dbx(tmp_path):
    nvram = tmp_path / "weak_nvram"
    nvram.mkdir()
    _to_esl(_mk_cert(tmp_path, "pk", "DO NOT TRUST - AMI Test PK"), nvram / "PK.esl")
    _to_esl(_mk_cert(tmp_path, "kek", "Weak Legacy KEK", bits=1024, md="sha1"), nvram / "KEK.esl")
    _to_esl(_mk_cert(tmp_path, "db", "Microsoft Corporation UEFI CA 2011"), nvram / "db.esl")
    (nvram / "SecureBoot.bin").write_bytes(b"\x01")
    (nvram / "SetupMode.bin").write_bytes(b"\x00")

    res = run_ok([str(REPO / "verify_signatures.sh"), "audit-nvram", str(nvram), "--json"], capture_output=True)
    doc = json.loads(res.stdout)
    fids = {f["id"] for f in doc["findings"]}
    assert "BTT-SB-002" in fids  # PKfail
    assert "BTT-SB-003" in fids  # RSA < 2048
    assert "BTT-SB-003B" in fids  # SHA-1 sig
    assert "BTT-SB-005" in fids  # 3rd-party UEFI CA 2011
    assert "BTT-SB-007E" in fids  # empty dbx
    assert doc["grade"] == "F"

    # SARIF v2.1.0 schema check.
    sarif_res = run_ok([str(REPO / "verify_signatures.sh"), "audit-nvram", str(nvram), "--sarif"], capture_output=True)
    sarif = json.loads(sarif_res.stdout)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(doc["findings"])


def test_nvram_audit_ref_dbx_coverage_and_diff_regression(tmp_path):
    base_dir = tmp_path / "base"
    hard_dir = tmp_path / "hard"
    base_dir.mkdir()
    hard_dir.mkdir()

    pk = _mk_cert(tmp_path, "pk", "Org Sovereign Platform Key")
    kek = _mk_cert(tmp_path, "kek", "Org Sovereign KEK")
    db = _mk_cert(tmp_path, "db", "Org Sovereign db")
    for d in (base_dir, hard_dir):
        _to_esl(pk, d / "PK.esl")
        _to_esl(kek, d / "KEK.esl")
        _to_esl(db, d / "db.esl")
        (d / "SecureBoot.bin").write_bytes(b"\x01")
        (d / "SetupMode.bin").write_bytes(b"\x00")

    h1 = hashlib.sha256(b"vuln-boot-1").digest()
    h2 = hashlib.sha256(b"vuln-boot-2").digest()
    ref_dbx = tmp_path / "ref_dbx.esl"
    ref_dbx.write_bytes(uefi_crypto.build_esl_sha256(h1) + uefi_crypto.build_esl_sha256(h2))

    # Base has only h1; hardened has both h1 and h2.
    (base_dir / "dbx.esl").write_bytes(uefi_crypto.build_esl_sha256(h1))
    (hard_dir / "dbx.esl").write_bytes(ref_dbx.read_bytes())

    r_base = run_ok(
        [str(REPO / "verify_signatures.sh"), "audit-nvram", str(base_dir), "--ref-dbx", str(ref_dbx), "--json"],
        capture_output=True,
    )
    r_hard = run_ok(
        [str(REPO / "verify_signatures.sh"), "audit-nvram", str(hard_dir), "--ref-dbx", str(ref_dbx), "--json"],
        capture_output=True,
    )
    b_json = tmp_path / "base.json"
    h_json = tmp_path / "hard.json"
    b_json.write_text(r_base.stdout)
    h_json.write_text(r_hard.stdout)

    assert json.loads(r_base.stdout)["ref_dbx_check"]["missing_count"] == 1
    assert json.loads(r_hard.stdout)["ref_dbx_check"]["missing_count"] == 0
    assert json.loads(r_hard.stdout)["score"] == 100

    # base -> hard improves (exit 0 with --fail-on-regression); hard -> base regresses (exit 1).
    run_ok(
        [str(REPO / "verify_signatures.sh"), "diff-audit", str(b_json), str(h_json), "--fail-on-regression"],
        capture_output=True,
    )
    reg = run(
        [str(REPO / "verify_signatures.sh"), "diff-audit", str(h_json), str(b_json), "--fail-on-regression"],
        capture_output=True,
    )
    assert reg.returncode == 1


def test_nvram_audit_directly_on_ovmf_vars_fd(tmp_path):
    ms_vars = Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")
    if not ms_vars.is_file():
        pytest.skip("OVMF_VARS_4M.ms.fd not installed")
    res = run_ok([str(REPO / "verify_signatures.sh"), "audit-nvram", str(ms_vars), "--json"], capture_output=True)
    doc = json.loads(res.stdout)
    assert doc["source_kind"] == "ovmf-vars"
    assert doc["databases"]["PK"]["cert_count"] >= 1
    assert doc["databases"]["db"]["cert_count"] >= 1
    if 0 < doc["databases"]["dbx"]["sha256_count"] < 200:
        assert "BTT-SB-007S" in {f["id"] for f in doc["findings"]}
