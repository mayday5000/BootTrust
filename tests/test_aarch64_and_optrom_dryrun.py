"""Read-only --dry-run tests for --option-rom and --arch aarch64 QEMU extensions."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from helpers import REPO, isolated_env, run_ok


def test_qemu_option_rom_dry_run(tmp_path):
    if shutil.which("qemu-system-x86_64") is None:
        pytest.skip("qemu-system-x86_64 not installed")
    env, _ = isolated_env(tmp_path)
    rom = tmp_path / "dummy.rom"
    rom.write_bytes(b"\x55\xaa\x01" + b"\x00" * 509)
    res = run_ok(
        [str(REPO / "run_qemu.sh"), "--option-rom", str(rom), "--no-tpm", "--nographic", "--dry-run"],
        env=env,
        capture_output=True,
    )
    assert f"romfile={rom}" in res.stdout
    assert "option-rom" in res.stdout
    assert "-net none" not in res.stdout


def test_qemu_aarch64_dry_run(tmp_path):
    if shutil.which("qemu-system-aarch64") is None:
        pytest.skip("qemu-system-aarch64 not installed")
    aavmf_candidates = [
        Path("/usr/share/AAVMF/AAVMF_CODE.fd"),
        Path("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"),
        Path("/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw"),
    ]
    if not any(p.is_file() for p in aavmf_candidates):
        pytest.skip("AAVMF / QEMU_EFI ARM64 firmware not installed")
    env, _ = isolated_env(tmp_path)
    res = run_ok(
        [str(REPO / "run_qemu.sh"), "--arch", "aarch64", "--no-tpm", "--nographic", "--dry-run"],
        env=env,
        capture_output=True,
    )
    assert "qemu-system-aarch64" in res.stdout
    assert "-machine virt" in res.stdout
    assert "cortex-a57" in res.stdout
    # printf '%q ' escapes commas in dry-run output as '\,'
    norm = res.stdout.replace("\\,", ",")
    assert "virtio-blk-device,drive=bttesp" in norm

    res_gui = run_ok(
        [str(REPO / "run_qemu.sh"), "--arch", "aarch64", "--no-tpm", "--dry-run"],
        env=env,
        capture_output=True,
    )
    assert "-device virtio-gpu-pci" in res_gui.stdout
    assert "-vga std" not in res_gui.stdout

    res12 = run_ok(
        [str(REPO / "run_patched_iso_qemu.sh"), "--arch", "aarch64", "--no-tpm", "--dry-run"],
        env=env,
        capture_output=True,
    )
    norm12 = res12.stdout.replace("\\,", ",")
    assert "virtio-blk-device,drive=bttdisk" in norm12
    assert "scsi-cd,drive=bttcd0" in norm12
    assert "-device virtio-gpu-pci" in norm12
    assert "-vga std" not in norm12
