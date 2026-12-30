"""Tests for all 10 guided labs plus live OVMF enforcement for Lab 04 and Lab 05 (LabShimApp)."""
from __future__ import annotations

import os
import re
import select
import signal
import subprocess
import time
from pathlib import Path

import pytest

from helpers import REPO, find_ovmf, find_shell_efi, have_cmd, isolated_env, make_fat_image, run_ok

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[=>]")

LAB_SCRIPTS = sorted(
    str(p.relative_to(REPO)).replace("\\", "/")
    for p in (REPO / "labs").glob("*/run_lab.sh")
)


def _strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r", "")


def _sbsign(src: Path, dst: Path, crt: Path, key: Path) -> Path:
    run_ok(["sbsign", "--key", str(key), "--cert", str(crt), "--output", str(dst), str(src)], capture_output=True)
    return dst


def _read_until(fd: int, buf: bytearray, needle: str, timeout: float, proc: subprocess.Popen) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        clean = _strip_ansi(buf.decode("utf-8", errors="replace"))
        if needle in clean:
            return clean
        rem = max(0.05, min(0.5, deadline - time.monotonic()))
        r, _, _ = select.select([fd], [], [], rem)
        if r:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf.extend(chunk)
        elif proc.poll() is not None:
            while True:
                r2, _, _ = select.select([fd], [], [], 0.05)
                if not r2:
                    break
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
            break
    clean = _strip_ansi(buf.decode("utf-8", errors="replace"))
    assert needle in clean, f"timed out waiting for {needle!r}; tail:\n{clean[-2500:]}"
    return clean


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)


def _ovmf_live_missing() -> list[str]:
    miss = [c for c in ("qemu-system-x86_64", "sbsign", "mkfs.vfat", "mcopy", "mmd", "openssl", "cert-to-efi-sig-list") if not have_cmd(c)]
    if find_ovmf()[0] is None:
        miss.append("OVMF")
    if find_shell_efi() is None:
        miss.append("BTT_SHELL_EFI")
    return miss


@pytest.mark.parametrize("lab_rel", LAB_SCRIPTS)
def test_guided_lab_runner_succeeds(lab_rel):
    if not have_cmd("xorriso", "pesign", "certutil", "pk12util", "sbsign", "sbverify", "qemu-system-x86_64"):
        pytest.skip("full lab host tools not installed")
    res = run_ok([str(REPO / lab_rel)], capture_output=True)
    assert "PASSED" in res.stdout, res.stdout


@pytest.mark.skipif(bool(_ovmf_live_missing()), reason="missing: " + ", ".join(_ovmf_live_missing()))
def test_lab05_shim_sbat_revocation_and_allow_in_ovmf(tmp_path):
    """Live OVMF User Mode test for Lab 05: LabShimApp enforces MokList + SbatLevel."""
    shim_src = REPO / "uefi" / "build" / "LabShimApp.efi"
    if not shim_src.is_file():
        shim_src = REPO / "release" / "uefi" / "LabShimApp.efi"
    if not shim_src.is_file():
        pytest.skip("LabShimApp.efi not built")

    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    certs = paths["certs"]

    # Enroll custom PK/KEK/db + MokList + SbatLevel requiring btt.stage2 >= 2.
    run_ok(
        [
            str(REPO / "enroll_ovmf_vars.sh"),
            "--from-dir",
            str(paths["esp"]),
            "--mok-list",
            str(paths["esp"] / "db.esl"),
            "--sbat-level",
            "sbat,1,2024010900\\nbtt.stage2,2\\n",
            "--reset-vars",
        ],
        env=env,
        capture_output=True,
    )

    shell_signed = _sbsign(find_shell_efi(), tmp_path / "BOOTX64.EFI", certs / "db.crt", certs / "db.key")
    shim_signed = _sbsign(shim_src, tmp_path / "LabShimApp.efi", certs / "db.crt", certs / "db.key")

    nsh = tmp_path / "startup.nsh"
    nsh.write_text("@echo -off\necho BTT_LAB05_START\nLabShimApp.efi\necho BTT_LAB05_DONE\nreset -s\n")
    sbat_old = tmp_path / "sbat_old.txt"
    sbat_old.write_text("btt.stage2,1\n")

    fat = make_fat_image(
        tmp_path / "lab05.img",
        {
            "EFI/BOOT/BOOTX64.EFI": shell_signed,
            "startup.nsh": nsh,
            "LabShimApp.efi": shim_signed,
            "sbat_target.txt": sbat_old,
        },
        size_mb=8,
    )

    cmd = [
        str(REPO / "run_qemu.sh"),
        "--smm",
        "--nographic",
        "--no-tpm",
        "--memory",
        "512",
        "--smp",
        "1",
        "--extra-drive",
        str(fat),
        "--boot",
        "order=c",
    ]

    # Phase 1: btt.stage2,1 < SbatLevel min 2 -> BTT_LABSHIM_SBAT_REVOKED.
    proc1 = subprocess.Popen(cmd, cwd=str(REPO), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    assert proc1.stdout is not None
    try:
        out1 = _read_until(proc1.stdout.fileno(), bytearray(), "BTT_LAB05_DONE", 90, proc1)
        assert "MokList present" in out1, out1[-2000:]
        assert "BTT_LABSHIM_SBAT_REVOKED" in out1, out1[-2000:]
    finally:
        _stop(proc1)

    # Phase 2: update sbat_target.txt to btt.stage2,2 -> BTT_LABSHIM_ALLOWED.
    sbat_new = tmp_path / "sbat_new.txt"
    sbat_new.write_text("btt.stage2,2\n")
    run_ok(["mcopy", "-i", str(fat), "-D", "o", str(sbat_new), "::sbat_target.txt"], capture_output=True)

    proc2 = subprocess.Popen(cmd, cwd=str(REPO), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    assert proc2.stdout is not None
    try:
        out2 = _read_until(proc2.stdout.fileno(), bytearray(), "BTT_LAB05_DONE", 90, proc2)
        assert "BTT_LABSHIM_ALLOWED" in out2, out2[-2000:]
    finally:
        _stop(proc2)


@pytest.mark.skipif(bool(_ovmf_live_missing()), reason="missing: " + ", ".join(_ovmf_live_missing()))
def test_lab04_secure_manager_persistence_audit_in_ovmf(tmp_path):
    """Live OVMF test: SecureManagerApp Option [5] detects DriverOrder, MokList & SbatLevel."""
    sm_src = REPO / "uefi" / "build" / "SecureManagerApp.efi"
    if not sm_src.is_file():
        sm_src = REPO / "release" / "uefi" / "SecureManagerApp.efi"
    if not sm_src.is_file():
        pytest.skip("SecureManagerApp.efi not built")

    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)
    certs = paths["certs"]

    run_ok(
        [
            str(REPO / "enroll_ovmf_vars.sh"),
            "--from-dir",
            str(paths["esp"]),
            "--driver-entry",
            r"BttLabDriver::\EFI\BootTrust\LabDrv.efi",
            "--mok-list",
            str(paths["esp"] / "db.esl"),
            "--sbat-level",
            "sbat,1,2024010900\\n",
            "--reset-vars",
        ],
        env=env,
        capture_output=True,
    )

    shell_signed = _sbsign(find_shell_efi(), tmp_path / "BOOTX64.EFI", certs / "db.crt", certs / "db.key")
    sm_signed = _sbsign(sm_src, tmp_path / "SecureManagerApp.efi", certs / "db.crt", certs / "db.key")

    nsh = tmp_path / "startup.nsh"
    nsh.write_text("@echo -off\nSecureManagerApp.efi\necho BTT_LAB04_SM_DONE\nreset -s\n")
    fat = make_fat_image(
        tmp_path / "lab04.img",
        {
            "EFI/BOOT/BOOTX64.EFI": shell_signed,
            "startup.nsh": nsh,
            "SecureManagerApp.efi": sm_signed,
        },
        size_mb=8,
    )

    cmd = [
        str(REPO / "run_qemu.sh"),
        "--smm",
        "--nographic",
        "--no-tpm",
        "--memory",
        "512",
        "--smp",
        "1",
        "--extra-drive",
        str(fat),
        "--boot",
        "order=c",
    ]
    proc = subprocess.Popen(cmd, cwd=str(REPO), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    assert proc.stdin is not None and proc.stdout is not None
    buf = bytearray()
    fd = proc.stdout.fileno()
    try:
        out = _read_until(fd, buf, "Select operation:", 90, proc)
        assert "SecureBoot = 1 (ENABLED) | SetupMode = 0 (USER MODE)" in out, out[-2000:]
        proc.stdin.write(b"5")
        proc.stdin.flush()
        out = _read_until(fd, buf, "Press any key to return to main menu", 30, proc)
        assert "Driver0001" in out, out[-2000:]
        assert "BttLabDriver" in out, out[-2000:]
        assert "MokList     : present" in out, out[-2000:]
        assert "SbatLevel   : present" in out, out[-2000:]
        proc.stdin.write(b"\r")
        proc.stdin.flush()
        _read_until(fd, buf, "Select operation:", 15, proc)
        proc.stdin.write(b"q")
        proc.stdin.flush()
        _read_until(fd, buf, "BTT_LAB04_SM_DONE", 30, proc)
    finally:
        _stop(proc)
