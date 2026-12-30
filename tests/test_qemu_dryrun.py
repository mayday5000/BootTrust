"""Dry-run QEMU command shape, read-only invariant, guest isolation, and OVMF mismatch abort."""
from __future__ import annotations

from pathlib import Path

import pytest

from helpers import PROFILES, REPO, have_cmd, isolated_env, run, run_ok


def qemu_ready() -> bool:
    return have_cmd("qemu-system-x86_64") and any(
        (p / "OVMF_CODE_4M.secboot.fd").is_file()
        or (p / "OVMF_CODE_4M.fd").is_file()
        or (p / "OVMF_CODE.fd").is_file()
        for p in (
            Path("/usr/share/OVMF"),
            Path("/usr/share/edk2/ovmf"),
            Path("/usr/share/qemu"),
        )
    )


pytestmark = pytest.mark.skipif(not qemu_ready(), reason="qemu-system-x86_64 or OVMF images missing")


def combined(result) -> str:
    return ((result.stdout or "") + (result.stderr or "")).replace("\\,", ",")


def test_02_default_dry_run_is_readonly_and_isolates_esp(tmp_path):
    env, paths = isolated_env(tmp_path)
    result = run_ok([str(REPO / "run_qemu.sh"), "--dry-run"], env=env, capture_output=True)
    text = combined(result)
    assert "OVMF_CODE" in text
    assert "smm=on" in text
    assert "q35" in text
    assert "--dry-run: not launching" in text
    # Must mount ONLY workspace/esp, never workspace root (private key isolation).
    assert f"fat:rw:{paths['esp']}" in text
    # --dry-run must be strictly read-only: no staged files created.
    assert not paths["ovmf"].exists(), "--dry-run must not create workspace/ovmf"
    assert not paths["ws"].exists(), "--dry-run must not create workspace directories"


def test_02_refuses_private_key_in_guest_esp(tmp_path):
    env, paths = isolated_env(tmp_path)
    paths["esp"].mkdir(parents=True)
    (paths["esp"] / "leaked.key").write_text("dummy-private-key")
    res = run([str(REPO / "run_qemu.sh"), "--dry-run"], env=env, capture_output=True)
    text = combined(res)
    assert res.returncode != 0, text
    assert "SECURITY ABORT" in text


def test_02_flag_combo_shape_loopback_gdb_and_nested_preserves_memory(tmp_path):
    env, _ = isolated_env(tmp_path)
    serial = tmp_path / "serial.log"
    qmp = tmp_path / "qmp.sock"
    mon = tmp_path / "hmp.sock"
    debug = tmp_path / "ovmf_debug.log"
    result = run_ok(
        [
            str(REPO / "run_qemu.sh"),
            "--dry-run",
            "--memory",
            "3072",
            "--smp",
            "2",
            "--nested",
            "--smm",
            "--tpm",
            "--iommu",
            "--fw-protections",
            "--fw-cfg",
            "name=opt/org.tianocore/test,string=yes",
            "--smbios-profile",
            str(PROFILES / "smbios_lab.conf"),
            "--debugcon",
            str(debug),
            "--nographic",
            "--serial-log",
            str(serial),
            "--qmp",
            str(qmp),
            "--monitor",
            str(mon),
            "--gdb-port",
            "19999",
            "--sev",
            "--tdx",
        ],
        env=env,
        capture_output=True,
    )
    text = combined(result)
    assert "-machine" in text and "q35" in text and "smm=on" in text
    # Earlier --memory / --smp must NOT be clobbered by --nested.
    assert "-m 3072" in text, text
    assert "-smp 2" in text, text
    # --nographic must NOT emit -vga std.
    assert "-vga std" not in text, text
    # GDB must bind strictly to loopback 127.0.0.1, never 0.0.0.0 (tcp::port).
    assert "tcp:127.0.0.1:19999" in text, text
    assert "tcp::19999" not in text, text
    assert "PcdSetNxForStack" in text
    assert "EnableLegacyLoader" in text
    assert "opt/org.tianocore/test" in text
    assert "isa-debugcon.iobase=0x402" in text
    assert "sev-guest" not in text
    assert "tdx-guest" not in text


def test_02_no_tpm_no_smm_shape(tmp_path):
    env, _ = isolated_env(tmp_path)
    result = run_ok(
        [str(REPO / "run_qemu.sh"), "--dry-run", "--no-tpm", "--no-smm"],
        env=env,
        capture_output=True,
    )
    text = combined(result)
    assert "tpm-crb" not in text and "tpm-tis" not in text
    assert "smm=on" not in text
    assert "cfi.pflash01" not in text


def test_02_default_is_empty_keys_and_ms_keys_switches_template(tmp_path):
    env, _ = isolated_env(tmp_path)
    default_out = combined(run_ok([str(REPO / "run_qemu.sh"), "--dry-run"], env=env, capture_output=True))
    assert "OVMF_VARS_4M.ms.fd" not in default_out and "OVMF_VARS.ms.fd" not in default_out

    ms_out = combined(run_ok([str(REPO / "run_qemu.sh"), "--dry-run", "--ms-keys"], env=env, capture_output=True))
    if any((p / "OVMF_VARS_4M.ms.fd").is_file() or (p / "OVMF_VARS.ms.fd").is_file() for p in (Path("/usr/share/OVMF"),)):
        assert ".ms.fd" in ms_out


def test_02_code_and_vars_mismatch_aborts_without_reset(tmp_path):
    env, paths = isolated_env(tmp_path)
    paths["ovmf"].mkdir(parents=True)
    (paths["ovmf"] / "CODE.fd").write_bytes(b"code")
    (paths["ovmf"] / "VARS.fd").write_bytes(b"vars")
    (paths["ovmf"] / "stamp").write_text(
        "CODE_SRC=/fake\n"
        "CODE_SHA256=" + "ab" * 32 + "\n"
        "VARS_SRC=/fake\n"
        "VARS_SHA256=" + "cd" * 32 + "\n"
        "FAMILY=4M\n"
    )
    bad = run([str(REPO / "run_qemu.sh"), "--dry-run"], env=env, capture_output=True)
    text = combined(bad)
    assert bad.returncode != 0, text
    assert "CODE source changed" in text or "Refusing to mix" in text

    # Passing --reset-vars with --dry-run succeeds without modifying stamp.
    ok = run_ok([str(REPO / "run_qemu.sh"), "--dry-run", "--reset-vars"], env=env, capture_output=True)
    assert "ab" * 32 in (paths["ovmf"] / "stamp").read_text()
    assert "--dry-run: not launching" in combined(ok)


def test_12_dry_run_uses_ahci_disk_by_default(tmp_path):
    env, paths = isolated_env(tmp_path)
    result = run_ok(
        [
            str(REPO / "run_patched_iso_qemu.sh"),
            str(tmp_path / "missing.iso"),
            "--dry-run",
            "--no-nested",
            "--nographic",
        ],
        env=env,
        capture_output=True,
    )
    text = combined(result)
    assert "missing.iso" in text
    assert "ide-hd,drive=bttdisk" in text, text
    assert "if=virtio" not in text, text
    assert str(paths["images"]) in text
    assert "hv-passthrough" not in text
    assert "hv-relaxed" not in text
