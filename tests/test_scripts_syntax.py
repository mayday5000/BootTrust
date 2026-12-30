"""Syntax, shellcheck, permissions, and safe --help contract across all shell scripts."""
from __future__ import annotations

import os
import shutil

import pytest

from helpers import REPO, isolated_env, run

SOURCED_LIBS = {
    "scripts/qemu_common.sh",
    "scripts/lib/auth2.sh",
    "scripts/lib/banner.sh",
    "scripts/lib/deps.sh",
    "scripts/lib/detect_env.sh",
}

ALL_SH = sorted(
    str(p.relative_to(REPO)).replace("\\", "/")
    for p in REPO.rglob("*.sh")
    if "tmp_" not in p.parts and "workspace" not in p.parts
)

RUNNABLE_SH = [
    rel for rel in ALL_SH
    if rel not in SOURCED_LIBS and (rel[8:] if rel.startswith("release/") else rel) not in SOURCED_LIBS
]
HELP_SCRIPTS = [rel for rel in RUNNABLE_SH if rel != "tests/efi/build_btt_authset.sh"]


def test_all_expected_scripts_discovered():
    for expected in (
        "download_windows_iso.sh",
        "setup_certs.sh",
        "run_qemu.sh",
        "generate_auth_update.sh",
        "extract_ms_certs.sh",
        "sign_custom_winboot.sh",
        "hash_cert_for_nvram.sh",
        "extract_certs_to_esl.sh",
        "cosign_application.sh",
        "sign_db_with_kek.sh",
        "simulate_integrity_violation.sh",
        "extract_and_patch_iso.sh",
        "run_patched_iso_qemu.sh",
        "patch_winpe_image.sh",
        "compile_win32_diagnostics.sh",
        "deploy_uefi_apps.sh",
        "verify_signatures.sh",
        "enroll_ovmf_vars.sh",
        "firmware_audit.sh",
        "capsule_lab.sh",
        "build_uefi.sh",
        "deploy_suite.sh",
        "check_deps.sh",
        "scripts/qemu_common.sh",
        "scripts/lib/auth2.sh",
        "scripts/lib/banner.sh",
        "scripts/lib/deps.sh",
        "scripts/lib/detect_env.sh",
        "tests/run_tests.sh",
        "tests/efi/build_btt_authset.sh",
    ):
        assert expected in ALL_SH, f"missing script: {expected}"


@pytest.mark.parametrize("rel", ALL_SH)
def test_bash_n(rel):
    path = REPO / rel
    result = run(["bash", "-n", str(path)], capture_output=True)
    assert result.returncode == 0, f"bash -n {rel} failed:\n{result.stderr}"


@pytest.mark.parametrize("rel", ALL_SH)
def test_shellcheck(rel):
    if shutil.which("shellcheck") is None:
        pytest.skip("shellcheck not installed")
    path = REPO / rel
    result = run(["shellcheck", "-x", str(path)], capture_output=True)
    assert result.returncode == 0, f"shellcheck -x {rel} failed:\n{result.stdout}{result.stderr}"


@pytest.mark.parametrize("rel", RUNNABLE_SH)
def test_runnable_scripts_executable(rel):
    if os.name == "nt":
        pytest.skip("POSIX execute bit check runs on Linux/macOS")
    path = REPO / rel
    assert os.access(path, os.X_OK), f"{rel} lacks executable (+x) bit"


@pytest.mark.parametrize("rel", HELP_SCRIPTS)
def test_help_exits_zero_and_is_side_effect_free(rel, tmp_path):
    env, paths = isolated_env(tmp_path)
    result = run([str(REPO / rel), "--help"], env=env, capture_output=True)
    text = (result.stdout or "") + (result.stderr or "")
    assert result.returncode == 0, f"{rel} --help exited {result.returncode}:\n{text}"
    assert "Usage:" in text or "usage:" in text.lower(), f"{rel} --help missing Usage:\n{text}"
    # --help must never create private keys or modify workspace state.
    assert not paths["certs"].exists(), f"{rel} --help created {paths['certs']}"


@pytest.mark.parametrize(
    "rel",
    [
        "download_windows_iso.sh",
        "generate_auth_update.sh",
        "hash_cert_for_nvram.sh",
        "verify_signatures.sh",
        "enroll_ovmf_vars.sh",
    ],
)
def test_missing_required_args_exits_nonzero(rel, tmp_path):
    env, _ = isolated_env(tmp_path)
    result = run([str(REPO / rel)], env=env, capture_output=True)
    assert result.returncode != 0, f"{rel} with no args must exit non-zero"


def test_01_refuses_overwrite_without_force(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    env, paths = isolated_env(tmp_path)
    first = run([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    assert first.returncode == 0, first.stdout + first.stderr
    pk_key_before = (paths["certs"] / "PK.key").read_bytes()

    second = run([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    assert second.returncode != 0, "setup_certs.sh must refuse to overwrite existing keys without --force"
    assert (paths["certs"] / "PK.key").read_bytes() == pk_key_before

    # Passing --help must still leave existing keys untouched.
    h = run([str(REPO / "setup_certs.sh"), "--help"], env=env, capture_output=True)
    assert h.returncode == 0
    assert (paths["certs"] / "PK.key").read_bytes() == pk_key_before


def test_12_rejects_unknown_iso_flag(tmp_path):
    env, _ = isolated_env(tmp_path)
    res = run(
        [str(REPO / "run_patched_iso_qemu.sh"), "--typo-flag.iso", "--dry-run"],
        env=env,
        capture_output=True,
    )
    assert res.returncode != 0, "unknown flag ending in .iso must be rejected"
