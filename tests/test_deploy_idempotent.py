"""Tests for unified, idempotent, auto-detecting deploy_suite.sh and check_deps.sh."""
from __future__ import annotations

import json
import subprocess

from helpers import REPO, isolated_env, run, run_ok


def test_check_deps_json_and_profiles(tmp_path):
    env, _ = isolated_env(tmp_path)
    res = run([str(REPO / "check_deps.sh"), "--profile", "core", "--json"], env=env, capture_output=True)
    assert res.returncode == 0, res.stderr
    doc = json.loads(res.stdout)
    assert doc["profile"] == "core"
    assert doc["ready"] is True
    assert doc["host"]["kernel"] in {"Linux", "Darwin"}
    assert "capabilities" in doc and "firmware" in doc and "toolchains" in doc


def test_deploy_suite_check_and_dry_run_are_read_only(tmp_path):
    env, paths = isolated_env(tmp_path)
    res = run([str(REPO / "deploy_suite.sh"), "--profile", "core", "--dry-run", "--json"], env=env, capture_output=True)
    assert res.returncode == 0, res.stderr
    doc = json.loads(res.stdout)
    assert doc["deploy"]["dry_run"] is True
    assert not paths["ws"].exists(), "dry-run must never create workspace directories"


def test_deploy_suite_offline_idempotency_and_cert_preservation(tmp_path):
    env, paths = isolated_env(tmp_path)
    cmd = [
        str(REPO / "deploy_suite.sh"),
        "--profile",
        "all",
        "--mode",
        "offline",
        "--init-certs",
    ]
    r1 = run_ok(cmd, env=env, capture_output=True)
    assert "Staging prebuilt Win32 binaries" in r1.stdout or "win32=" in r1.stdout
    assert (paths["ws"] / ".btt_env").is_file()
    assert (paths["certs"] / "PK.key").is_file()
    assert (paths["esp"] / "SecureManagerApp.efi").is_file()
    assert (paths["esp"] / "LabShimApp.efi").is_file()
    assert (paths["ws"] / "win32" / "VerifyRuntimeBoundaries.exe").is_file()

    pk_before = (paths["certs"] / "PK.key").read_bytes()
    env_before = (paths["ws"] / ".btt_env").read_text()

    # Second run MUST be strictly idempotent: preserve certs, skip builds/staging, unchanged .btt_env.
    r2 = run_ok(cmd, env=env, capture_output=True)
    assert "win32=skip-up-to-date" in r2.stdout
    assert "uefi=skip-up-to-date" in r2.stdout
    assert "certs=skip-existing" in r2.stdout
    assert "Environment profile unchanged" in r2.stdout
    assert (paths["certs"] / "PK.key").read_bytes() == pk_before
    assert (paths["ws"] / ".btt_env").read_text() == env_before


def test_detect_env_version_comparison_helper():
    script = (
        f'source "{REPO}/scripts/lib/deps.sh"\n'
        f'source "{REPO}/scripts/lib/detect_env.sh"\n'
        'btt_ver_ge 2.16.03 2.15\n'
        '! btt_ver_ge 2.14.02 2.15\n'
        'btt_ver_ge 1.9.2 1.9.2\n'
        '! btt_ver_ge 1.8.1 1.9.2\n'
    )
    res = subprocess.run(["bash", "-euo", "pipefail", "-c", script], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_deploy_suite_json_execution_and_force_certs_guard(tmp_path):
    env, paths = isolated_env(tmp_path)

    # --force-certs without --init-certs must be rejected.
    bad = run([str(REPO / "deploy_suite.sh"), "--force-certs"], env=env, capture_output=True)
    assert bad.returncode == 1

    # Real offline deploy with --json must emit valid pure JSON on stdout (logs go to stderr).
    res = run_ok(
        [str(REPO / "deploy_suite.sh"), "--profile", "all", "--mode", "offline", "--init-certs", "--verify", "--json"],
        env=env,
        capture_output=True,
    )
    doc = json.loads(res.stdout)
    assert doc["deploy"]["status"] == "completed"
    assert doc["deploy"]["env_file"] == str(paths["ws"] / ".btt_env")
    pk_first = (paths["certs"] / "PK.key").read_bytes()

    # --init-certs --force-certs explicitly rotates the keypair.
    run_ok(
        [str(REPO / "deploy_suite.sh"), "--profile", "core", "--mode", "offline", "--init-certs", "--force-certs"],
        env=env,
        capture_output=True,
    )
    assert (paths["certs"] / "PK.key").read_bytes() != pk_first


def test_check_deps_all_profiles_and_build_uefi_check_only(tmp_path):
    env, _ = isolated_env(tmp_path)
    for prof in ("core", "audit", "signing", "qemu", "iso", "edk2", "win32", "labs", "all"):
        res = run([str(REPO / "check_deps.sh"), "--profile", prof, "--json"], env=env, capture_output=True)
        assert res.returncode in (0, 2), f"unexpected rc={res.returncode} for profile {prof}: {res.stderr}"
        doc = json.loads(res.stdout)
        assert doc["profile"] == prof
    bcheck = run([str(REPO / "build_uefi.sh"), "--check-only"], env=env, capture_output=True)
    assert bcheck.returncode in (0, 2), bcheck.stderr
