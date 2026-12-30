"""Headless OVMF boot with swtpm, SMM, and capture of serial/debugcon/QMP (isolated)."""
from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from helpers import PROFILES, REPO, connect_qmp, have_cmd, isolated_env, run

BOOT_SECONDS = 45


def qemu_stack_ready() -> bool:
    return have_cmd("qemu-system-x86_64", "swtpm", "swtpm_setup") and (
        Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd").is_file()
        or Path("/usr/share/OVMF/OVMF_CODE.secboot.fd").is_file()
    )


pytestmark = pytest.mark.skipif(
    not qemu_stack_ready(), reason="qemu, swtpm, or OVMF secboot image not available"
)


def _pcr_nonzero(pcrread: str) -> bool:
    return any(
        token
        and not set(token.lower()) <= {"0", " "}
        and all(c in "0123456789abcdef" for c in token.lower())
        and len(token) >= 16
        for line in pcrread.splitlines()
        for token in line.replace(":", " ").split()
        if token not in {"sha1", "sha256", "sha384", "sha512"}
        and not token.endswith(")")
        and not token.endswith(":")
    )


def _direct_swtpm_pcr_read(port: int) -> bytes:
    """Send a minimal TPM2_PCR_Read(SHA-256 PCRs 0,1,2,3,4,7) directly to swtpm TCP server."""
    import socket
    import struct

    # TPML_PCR_SELECTION: count=1, hash=TPM_ALG_SHA256(0x000B), sizeofSelect=3, mask for PCRs 0,1,2,3,4,7
    pcr_mask = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 7)
    body = struct.pack(">IHB3B", 1, 0x000B, 3, pcr_mask & 0xFF, (pcr_mask >> 8) & 0xFF, (pcr_mask >> 16) & 0xFF)
    # TPM_ST_NO_SESSIONS (0x8001), commandSize, TPM_CC_PCR_Read (0x0000017E)
    cmd = struct.pack(">HII", 0x8001, 10 + len(body), 0x0000017E) + body
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(cmd)
        hdr = b""
        while len(hdr) < 10:
            chunk = sock.recv(10 - len(hdr))
            if not chunk:
                raise RuntimeError("swtpm closed connection before TPM header")
            hdr += chunk
        tag, resp_size, resp_rc = struct.unpack(">HII", hdr)
        rest = b""
        while len(rest) < resp_size - 10:
            chunk = sock.recv(resp_size - 10 - len(rest))
            if not chunk:
                break
            rest += chunk
    assert tag == 0x8001 and resp_rc == 0, f"TPM2_PCR_Read failed: tag=0x{tag:04x}, rc=0x{resp_rc:08x}"
    return hdr + rest


def test_headless_ovmf_tpm_smm_boot(tmp_path):
    env, paths = isolated_env(tmp_path)
    paths["esp"].mkdir(parents=True)
    # Place startup.nsh inside the isolated temp ESP so live workspace is never touched.
    (paths["esp"] / "startup.nsh").write_text("echo BTT_LAB_BOOT_OK\nreset -s\n")

    serial = tmp_path / "serial.log"
    debugcon = tmp_path / "ovmf_debug.log"
    qmp_path = tmp_path / "qmp.sock"
    mon_path = tmp_path / "hmp.sock"
    stdout_log = tmp_path / "qemu.stdout"
    stderr_log = tmp_path / "qemu.stderr"

    cmd = [
        str(REPO / "run_qemu.sh"),
        "--reset-vars",
        "--smm",
        "--tpm",
        "--iommu",
        "--fw-protections",
        "--smbios-profile",
        str(PROFILES / "smbios_lab.conf"),
        "--debugcon",
        str(debugcon),
        "--nographic",
        "--serial-log",
        str(serial),
        "--qmp",
        str(qmp_path),
        "--monitor",
        str(mon_path),
        "--memory",
        "1024",
        "--smp",
        "1",
    ]
    with stdout_log.open("w") as out, stderr_log.open("w") as err:
        proc = subprocess.Popen(
            cmd,
            cwd=str(REPO),
            env=env,
            stdout=out,
            stderr=err,
            start_new_session=True,
        )
    qmp = None
    try:
        qmp = connect_qmp(qmp_path, timeout=40)
        status = qmp.cmd("query-status")
        assert "return" in status, status
        runstate = status["return"].get("status")
        # Reject guest-panicked and internal-error runstates.
        assert runstate in {"running", "prelaunch", "paused", "suspended", "shutdown"}, status

        tpm = qmp.cmd("query-tpm")
        assert "return" in tpm, tpm
        models = [entry.get("model") or entry.get("type") or "" for entry in tpm.get("return", [])]
        tpm_text = str(tpm) + qmp.hmp("info tpm")
        assert "tpm-crb" in tpm_text or "crb" in "".join(models).lower() or "tpm0" in tpm_text, tpm_text

        deadline = time.time() + BOOT_SECONDS
        while time.time() < deadline and proc.poll() is None:
            if serial.exists() and "BTT_LAB_BOOT_OK" in serial.read_text(errors="replace"):
                break
            time.sleep(0.5)

        if proc.poll() is None:
            try:
                status2 = qmp.cmd("query-status")
                assert status2["return"].get("status") not in {"guest-panicked", "internal-error"}, status2
                qmp.cmd("quit")
            except (BrokenPipeError, ConnectionError, OSError):
                # Guest already exited via `reset -s` in startup.nsh and closed QMP.
                pass
        qmp.close()
        qmp = None
        proc.wait(timeout=20)
    finally:
        if qmp is not None:
            try:
                qmp.cmd("quit")
            except Exception:
                pass
            qmp.close()
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=10)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    pass

    serial_txt = serial.read_text(errors="replace") if serial.exists() else ""
    debug_txt = debugcon.read_bytes().decode("utf-8", "replace") if debugcon.exists() else ""

    # Assert guest-emitted boot markers strictly from serial_txt + debug_txt (NEVER host_out).
    boot_markers = ("BTT_LAB_BOOT_OK", "UEFI Interactive Shell", "TianoCore", "EDK II", "BdsDxe", "DxeMain", "SecMain")
    guest_output = serial_txt + "\n" + debug_txt
    assert any(m.lower() in guest_output.lower() for m in boot_markers), (
        f"no guest OVMF/UEFI boot evidence in serial or debugcon\n"
        f"serial:\n{serial_txt[-2000:]}\ndebugcon bytes: {len(debug_txt)}"
    )

    leftover = run(["pgrep", "-a", "swtpm"], capture_output=True)
    remaining = leftover.stdout or ""
    lab_left = [line for line in remaining.splitlines() if str(paths["tpm"]) in line]
    assert not lab_left, f"swtpm still running after 02 exit:\n{remaining}"

    if not have_cmd("tpm2_pcrread"):
        pytest.skip("tpm2-tools not installed; skipped PCR confirmation")
    tpm_dir = paths["tpm"] / "shell"
    assert (tpm_dir / "tpm2-00.permall").is_file(), "swtpm state was not authored"
    sock_port = 23211
    swtpm = subprocess.Popen(
        [
            "swtpm",
            "socket",
            "--tpm2",
            "--tpmstate",
            f"dir={tpm_dir}",
            "--server",
            f"type=tcp,port={sock_port}",
            "--ctrl",
            f"type=tcp,port={sock_port + 1}",
            "--flags",
            "not-need-init,startup-clear",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.4)
        pcr = run(
            ["tpm2_pcrread", "sha256:0,1,2,3,4,7", "-T", f"swtpm:port={sock_port}"],
            capture_output=True,
        )
        if pcr.returncode != 0 and "Could not load tcti" in (pcr.stderr or ""):
            # Older tpm2-tss (< 3.0, e.g. Ubuntu 20.04) lacks libtss2-tcti-swtpm;
            # verify swtpm directly with a raw TPM2_PCR_Read wire command instead.
            resp = _direct_swtpm_pcr_read(sock_port)
            assert len(resp) >= 10 + 4 + 32, f"unexpected short TPM2_PCR_Read response: {len(resp)} bytes"
        else:
            assert pcr.returncode == 0, (pcr.stdout or "") + (pcr.stderr or "")
            assert "sha256" in (pcr.stdout or "").lower(), pcr.stdout
    finally:
        swtpm.terminate()
        try:
            swtpm.wait(timeout=5)
        except subprocess.TimeoutExpired:
            swtpm.kill()


def test_sev_tdx_absent_or_skip(tmp_path):
    if Path("/dev/sev").exists() or Path("/dev/sev-guest").exists():
        pytest.skip("SEV device present; no tested SEV object line is emitted")
    if Path("/dev/tdx-guest").exists() or Path("/dev/tdx_guest").exists():
        pytest.skip("TDX device present; no tested TDX object line is emitted")
    env, _ = isolated_env(tmp_path)
    result = run(
        [str(REPO / "run_qemu.sh"), "--dry-run", "--sev", "--tdx"],
        env=env,
        capture_output=True,
    )
    text = (result.stdout or "") + (result.stderr or "")
    assert result.returncode == 0, text
    assert "sev" in text.lower() and "skipped" in text.lower()
    assert "tdx" in text.lower()
