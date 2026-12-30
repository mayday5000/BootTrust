"""Tests for BootTrust Toolkit unified CLI (boottrust), distro packaging, and edge cases."""
from __future__ import annotations

import json
import os
import shutil
import stat
import struct
import subprocess
import time
from pathlib import Path

import pytest

from helpers import REPO, find_ovmf, have_cmd, isolated_env, run, run_ok


def test_boottrust_cli_help_version_lab_list_and_hygiene(tmp_path):
    for cli in (REPO / "boottrust", REPO / "release" / "boottrust"):
        assert cli.is_file(), f"missing {cli}"
        if os.name != "nt":
            assert os.access(cli, os.X_OK), f"{cli} lacks +x"
        r_bn = run(["bash", "-n", str(cli)], capture_output=True)
        assert r_bn.returncode == 0, r_bn.stderr
        if shutil.which("shellcheck"):
            r_sc = run(["shellcheck", "-x", str(cli)], capture_output=True)
            assert r_sc.returncode == 0, r_sc.stdout + r_sc.stderr

    env, paths = isolated_env(tmp_path)
    r_ver = run_ok([str(REPO / "boottrust"), "--version"], env=env, capture_output=True)
    assert "BootTrust Toolkit" in r_ver.stdout

    r_help = run_ok([str(REPO / "boottrust"), "--help"], env=env, capture_output=True)
    assert "audit-nvram" in r_help.stdout and "audit-fw" in r_help.stdout and "capsule" in r_help.stdout
    assert not paths["certs"].exists()

    r_labs = run_ok([str(REPO / "boottrust"), "lab", "list"], env=env, capture_output=True)
    for lab_name in (
        "custom_key_iso_enforcement",
        "bootloader_rollback_and_dbx",
        "nvram_posture_and_pkfail_audit",
        "bootnext_and_driver_persistence",
        "shim_sbat_mok_chain",
        "option_rom_and_dma_guard",
        "authenticode_parser_differentials",
        "audit_deployed_modes_and_capsules",
        "auth2_anti_replay_and_key_rotation",
        "cross_layer_telemetry_correlation",
    ):
        assert f"boottrust lab {lab_name}" in r_labs.stdout

    r_bad = run([str(REPO / "boottrust"), "no-such-command"], env=env, capture_output=True)
    assert r_bad.returncode != 0


def test_distro_readonly_install_and_relative_cwd_paths(tmp_path):
    if not have_cmd("make", "openssl", "cert-to-efi-sig-list"):
        pytest.skip("make/openssl/cert-to-efi-sig-list required")

    pkg_dest = tmp_path / "pkg_root"
    caller_dir = tmp_path / "engagement"
    caller_dir.mkdir()

    try:
        run_ok(
            ["make", "-f", str(REPO / "packaging" / "Makefile"), f"DESTDIR={pkg_dest}", "PREFIX=/usr", "install"],
            capture_output=True,
        )
        installed_share = pkg_dest / "usr" / "share" / "boottrust-toolkit"
        installed_bin = pkg_dest / "usr" / "bin" / "boottrust"
        # Repoint symlink inside DESTDIR for local execution without chroot.
        installed_bin.unlink()
        installed_bin.symlink_to(installed_share / "boottrust")
        run_ok(
            ["make", "-f", str(REPO / "packaging" / "Makefile"), f"DESTDIR={pkg_dest}", "PREFIX=/usr", "check-layout"],
            capture_output=True,
        )

        # Lock installation directory read-only like /usr/share/boottrust-toolkit.
        for p in sorted(installed_share.rglob("*"), reverse=True):
            mode = p.stat().st_mode
            p.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
        installed_share.chmod(installed_share.stat().st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))

        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("BTT_")}
        # Running init-certs from caller_dir must auto-create ./workspace/ in caller_dir!
        run_ok([str(installed_bin), "init-certs"], cwd=caller_dir, env=clean_env, capture_output=True)
        assert (caller_dir / "workspace" / "certs" / "PK.key").is_file()
        assert (caller_dir / "workspace" / "esp" / "PK.esl").is_file()

        # Relative file path argument must resolve against caller_dir, not installed_share.
        res_aud = run_ok(
            [str(installed_bin), "audit-nvram", "./workspace/esp/PK.esl", "--json"],
            cwd=caller_dir,
            env=clean_env,
            capture_output=True,
        )
        doc = json.loads(res_aud.stdout)
        assert doc["source_kind"] == "single-file"
        assert doc["databases"]["PK"]["cert_count"] == 1
        # Single-file PK.esl audit must not emit false-positive empty-dbx or absent-PK findings.
        fids = {f["id"] for f in doc["findings"]}
        assert "BTT-SB-001" not in fids
        assert "BTT-SB-007E" not in fids

        # Relative --option-rom and ISO paths must survive run_qemu.sh / run_patched_iso_qemu.sh.
        if have_cmd("qemu-system-x86_64") and find_ovmf()[0] is not None:
            (caller_dir / "local.rom").write_bytes(b"\x55\xaa\x01" + b"\x00" * 509)
            r_q = run_ok(
                [str(installed_bin), "qemu", "--option-rom", "./local.rom", "--no-tpm", "--nographic", "--dry-run"],
                cwd=caller_dir,
                env=clean_env,
                capture_output=True,
            )
            assert "romfile=./local.rom" in r_q.stdout

            (caller_dir / "local.iso").write_bytes(b"ISO_PLACEHOLDER")
            r_iso = run_ok(
                [str(installed_bin), "qemu-iso", "./local.iso", "--no-tpm", "--nographic", "--dry-run"],
                cwd=caller_dir,
                env=clean_env,
                capture_output=True,
            )
            assert "./local.iso" in r_iso.stdout
    finally:
        # Restore write bits so pytest tmp_path cleanup succeeds.
        for p in sorted(pkg_dest.rglob("*")):
            try:
                p.chmod(p.stat().st_mode | stat.S_IWUSR)
            except OSError:
                pass
        try:
            pkg_dest.chmod(pkg_dest.stat().st_mode | stat.S_IWUSR)
        except OSError:
            pass


def test_python_auditor_edge_cases_and_malformed_inputs(tmp_path):
    lib = REPO / "scripts" / "lib"

    # 1. nvram_audit.py: missing option arg, unknown diff flag, SARIF branding.
    r1 = run(["python3", str(lib / "nvram_audit.py"), "audit", str(tmp_path), "--ref-dbx"], capture_output=True)
    assert r1.returncode != 0 and "IndexError" not in r1.stderr

    r2 = run(["python3", str(lib / "nvram_audit.py"), "diff", "a.json", "b.json", "--bogus"], capture_output=True)
    assert r2.returncode != 0 and "Unknown option" in r2.stderr

    r_sarif = run_ok(["python3", str(lib / "nvram_audit.py"), "audit", str(tmp_path), "--sarif"], capture_output=True)
    sarif = json.loads(r_sarif.stdout)
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "BootTrust Toolkit NVRAM Auditor"

    # 2. firmware_audit.py: false-positive _FVH with bad checksum/rev ignored; unknown flags rejected.
    fake_fw = tmp_path / "fake.fd"
    fake_fw.write_bytes(b"\x00" * 40 + b"_FVH" + b"\x11" * 128)
    r_fw = run_ok(["python3", str(lib / "firmware_audit.py"), "inspect", str(fake_fw), "--json"], capture_output=True)
    assert json.loads(r_fw.stdout)["volume_count"] == 0
    r_fw_bad = run(["python3", str(lib / "firmware_audit.py"), "inspect", str(fake_fw), "--bogus"], capture_output=True)
    assert r_fw_bad.returncode != 0

    # 3. capsule_builder.py: missing arg, negative version, huge emb_cnt crafted capsule, unknown inspect flag.
    r_c1 = run(["python3", str(lib / "capsule_builder.py"), "build", "--payload"], capture_output=True)
    assert r_c1.returncode != 0 and "IndexError" not in r_c1.stderr

    crafted_cap = tmp_path / "crafted.cap"
    cap_guid = bytes.fromhex("edd5cb6d2de8444cbda17194199ad92a")
    # EFI_CAPSULE_HEADER(28) + FMP header claiming emb_cnt=50000 (out-of-bounds!)
    fmp_bad = struct.pack("<IHH", 1, 50000, 1) + b"\x00" * 16
    cap_hdr = cap_guid + struct.pack("<III", 28, 0x10000, 28 + len(fmp_bad))
    crafted_cap.write_bytes(cap_hdr + fmp_bad)
    r_c2 = run(["python3", str(lib / "capsule_builder.py"), "inspect", str(crafted_cap)], capture_output=True)
    assert r_c2.returncode != 0 and "truncated FMP ItemOffsetList" in r_c2.stderr

    r_c3 = run(["python3", str(lib / "capsule_builder.py"), "inspect", str(crafted_cap), "--bogus"], capture_output=True)
    assert r_c3.returncode != 0

    # 4. pcr7_diff.py: reject out-of-range and empty --pcrs.
    r_p1 = run(["python3", str(lib / "pcr7_diff.py"), "diff", "a", "b", "--pcrs", "99"], capture_output=True)
    assert r_p1.returncode != 0
    r_p2 = run(["python3", str(lib / "pcr7_diff.py"), "diff", "a", "b", "--pcrs", ""], capture_output=True)
    assert r_p2.returncode != 0

    # 5. telemetry_correlator.py: missing windows_events.json -> NO_DATA (not GAP!), unknown flag rejected.
    empty_bundle = tmp_path / "empty_bundle"
    empty_bundle.mkdir()
    r_tc = run_ok(["python3", str(lib / "telemetry_correlator.py"), str(empty_bundle), "--json"], capture_output=True)
    sc = {row["control"]: row["status"] for row in json.loads(r_tc.stdout)["scorecard"]}
    assert sc["Windows Event Log Correlation (TPM-WMI & CodeIntegrity)"] == "NO_DATA"
    r_tc_bad = run(["python3", str(lib / "telemetry_correlator.py"), str(empty_bundle), "--bogus"], capture_output=True)
    assert r_tc_bad.returncode != 0

    # 6. ovmf_vars.py: reject unknown inspect flag & handle long --sbat-level string without OSError.
    code, vars_t = find_ovmf()
    if vars_t is not None:
        r_ov_bad = run(["python3", str(lib / "ovmf_vars.py"), str(vars_t), "--bogus"], capture_output=True)
        assert r_ov_bad.returncode != 0
        out_v = tmp_path / "long_sbat_vars.fd"
        long_sbat = "sbat,1,2024010900\n" + "".join(f"comp{i},1\n" for i in range(40))
        assert len(long_sbat) > 260
        run_ok(
            ["python3", str(lib / "ovmf_vars.py"), "enroll", "--vars", str(vars_t), "--output", str(out_v), "--sbat-level", long_sbat],
            capture_output=True,
        )
        assert out_v.is_file()

    # Non-secboot AAVMF_VARS.fd diagnostic message check.
    aavmf_vars = Path("/usr/share/AAVMF/AAVMF_VARS.fd")
    if aavmf_vars.is_file():
        r_aa = run(["python3", str(lib / "ovmf_vars.py"), str(aavmf_vars)], capture_output=True)
        if r_aa.returncode != 0:
            assert "non-authenticated" in r_aa.stderr or "EFI_AUTHENTICATED_VARIABLE_GUID" in r_aa.stderr


def test_lab09_live_auth2_anti_replay_in_ovmf():
    if not have_cmd("qemu-system-x86_64", "pesign", "certutil", "pk12util", "openssl", "cert-to-efi-sig-list", "gcc", "ld", "objcopy"):
        pytest.skip("live Lab 09 host tools not installed")
    if find_ovmf()[0] is None:
        pytest.skip("OVMF not installed")
    # Ensure gnu-efi headers exist via env or default paths
    efi_candidates = [
        os.environ.get("EFI_INC", ""),
        "/usr/include/efi",
        str(Path.home() / ".local/lib/btt-tools/root/usr/include/efi"),
        str(Path.home() / ".local/lib/usv-tools/root/usr/include/efi"),
    ]
    if not any(c and (Path(c) / "efi.h").is_file() for c in efi_candidates):
        pytest.skip("gnu-efi headers not installed")
    res = run_ok([str(REPO / "boottrust"), "lab", "09", "--live"], capture_output=True)
    assert "LIVE OVMF PROOF" in res.stdout


def test_aarch64_aavmf_live_uefi_boot(tmp_path):
    if not have_cmd("qemu-system-aarch64"):
        pytest.skip("qemu-system-aarch64 not installed")
    aavmf_code = Path("/usr/share/AAVMF/AAVMF_CODE.fd")
    aavmf_vars = Path("/usr/share/AAVMF/AAVMF_VARS.fd")
    if not (aavmf_code.is_file() and aavmf_vars.is_file()):
        pytest.skip("AAVMF ARM64 firmware not installed")

    env, paths = isolated_env(tmp_path)
    paths["esp"].mkdir(parents=True, exist_ok=True)
    slog = tmp_path / "aavmf_live.log"

    proc = subprocess.Popen(
        [
            str(REPO / "boottrust"),
            "qemu",
            "--arch",
            "aarch64",
            "--no-tpm",
            "--nographic",
            "--serial-log",
            str(slog),
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    found = False
    deadline = time.monotonic() + 45.0
    try:
        while time.monotonic() < deadline:
            if slog.is_file():
                txt = slog.read_text(encoding="utf-8", errors="replace")
                if "UEFI Interactive Shell" in txt and "FS0:" in txt:
                    found = True
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.5)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    txt = slog.read_text(encoding="utf-8", errors="replace") if slog.is_file() else ""
    assert found, f"ARM64 AAVMF did not reach UEFI Interactive Shell with FS0:.\nOutput:\n{txt[-2000:]}"


def test_no_digit_prefixed_files_and_all_35_logos_and_legend():
    # 1. Zero files or directories starting with leading digits anywhere in the toolkit.
    digit_paths = []
    for p in REPO.rglob("*"):
        rel = p.relative_to(REPO)
        if any(part in {"workspace", ".pytest_cache", "__pycache__"} for part in rel.parts):
            continue
        if p.name and p.name[0].isdigit():
            digit_paths.append(str(rel))
    assert not digit_paths, f"Found digit-prefixed paths: {digit_paths}"

    # 2. Verify all 35 curated logos exist in scripts/lib/banner.py and emit exact legend.
    expected_35 = sorted([
        51, 54, 42, 43, 44, 46, 47, 48, 49, 32, 34, 35, 37, 39, 40,
        21, 22, 25, 26, 27, 29, 11, 15, 16, 17, 18, 20, 1, 2, 3, 4, 5, 6, 7, 8,
    ])
    r_list = run_ok(["python3", str(REPO / "scripts" / "lib" / "banner.py"), "--list"], capture_output=True)
    actual = [int(x) for x in r_list.stdout.split()]
    assert actual == expected_35

    r_b = run_ok(["python3", str(REPO / "scripts" / "lib" / "banner.py"), "1", "Smoke"], capture_output=True)
    assert "BootTrust Toolkit version 1.0" in r_b.stdout
    assert "Damian Andres Ulanowicz (2026)" in r_b.stdout

    # 3. Verify all 6 Win32 tools use Banner.h with 3 random logos & legend.
    for fname in (
        "VerifyRuntimeBoundaries.cpp",
        "LowLevelBootTools.cpp",
        "AuditMeasuredBootLog.cpp",
        "ParseSmBios.cpp",
        "WinVerifyTrust.cpp",
        "DumpNtfsVolume.cpp",
    ):
        src = (REPO / "win32" / fname).read_text(encoding="utf-8")
        assert '#include "Banner.h"' in src
        assert "PrintRandomWin32Banner" in src

    # 4. Verify all 3 UEFI C apps embed the legend and assigned logo tokens.
    for rel in (
        "uefi/LabShimApp/LabShimApp.c",
        "uefi/SecureManagerApp/SecureManagerApp.c",
        "uefi/SignatureParserApp/SignatureParserApp.c",
    ):
        src = (REPO / rel).read_text(encoding="utf-8")
        assert "BootTrust Toolkit version 1.0 - Damian Andres Ulanowicz (2026)" in src

    # 5. Verify README uses BootTrust_Logo.jpg and excludes Automated Test Suite / Test Coverage.
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "assets/BootTrust_Logo.jpg" in readme
    assert (REPO / "assets" / "BootTrust_Logo.jpg").is_file()
    assert "## Automated Test Suite" not in readme
    assert "### Test Coverage" not in readme
