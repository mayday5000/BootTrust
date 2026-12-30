"""Windows-style El Torito catalog and live OVMF boot of a rebuilt fixture ISO (isolated)."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
from pathlib import Path

import pytest

from helpers import REPO, find_shell_efi, have_cmd, isolated_env, make_fat_image, run, run_ok, wait_for_serial_marker

SHELL_EFI = find_shell_efi() or Path("/usr/share/efi-shell-x64/shellx64.efi")


def _el_torito_report(iso: Path) -> str:
    result = run_ok(["xorriso", "-indev", str(iso), "-report_el_torito", "plain"], capture_output=True)
    return (result.stdout or "") + (result.stderr or "")


def _build_tree(tmp_path: Path, *, with_efisys: bool) -> Path:
    payload = tmp_path / "iso_tree"
    (payload / "efi" / "boot").mkdir(parents=True)
    (payload / "efi" / "microsoft" / "boot").mkdir(parents=True)
    (payload / "boot").mkdir(parents=True)
    (payload / "sources").mkdir(parents=True)
    (payload / "efi" / "boot" / "bootx64.efi").write_bytes(b"MZ-ORIGINAL-BOOTX64" + b"\x00" * 64)
    (payload / "efi" / "microsoft" / "boot" / "cdboot.efi").write_bytes(b"MZ-ORIGINAL-CDBOOT" + b"\x00" * 64)
    (payload / "sources" / "boot.wim").write_bytes(b"WIM\x00placeholder")
    (payload / "boot" / "etfsboot.com").write_bytes(b"ETFSBOOT" + b"\x00" * (4096 - 8))
    if with_efisys:
        (payload / "efi" / "microsoft" / "boot" / "efisys.bin").write_bytes(
            b"EFISYS-PROMPT" + b"\x00" * (64 * 1024 - 13)
        )
        (payload / "efi" / "microsoft" / "boot" / "efisys_noprompt.bin").write_bytes(
            b"EFISYS-NOPROMPT" + b"\x00" * (64 * 1024 - 15)
        )
    return payload


def _vanilla_iso(tmp_path: Path, tree: Path) -> Path:
    vanilla = tmp_path / "vanilla.iso"
    run_ok(
        ["xorriso", "-as", "mkisofs", "-R", "-J", "-V", "USVFAKE", "-o", str(vanilla), str(tree)],
        capture_output=True,
    )
    return vanilla


def test_el_torito_catalog_has_bios_and_uefi(tmp_path):
    if not have_cmd("xorriso"):
        pytest.skip("xorriso not installed")
    env, _ = isolated_env(tmp_path)
    tree = _build_tree(tmp_path, with_efisys=True)
    vanilla = _vanilla_iso(tmp_path, tree)
    signed = tmp_path / "signed.efi"
    signed.write_bytes(b"MZ-SIGNED-EFI-FIXTURE" + b"\x00" * 64)
    out_iso = tmp_path / "windows_patched.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla),
            "--signed-efi",
            str(signed),
            "--output",
            str(out_iso),
            "--all",
            "--force",
        ],
        env=env,
        capture_output=True,
    )
    report = _el_torito_report(out_iso)
    assert "/boot/etfsboot.com" in report, report
    assert "/efi/microsoft/boot/efisys_noprompt.bin" in report, report
    assert "BIOS" in report and "UEFI" in report, report


def test_el_torito_prompt_and_leading_slash_path(tmp_path):
    if not have_cmd("xorriso"):
        pytest.skip("xorriso not installed")
    env, _ = isolated_env(tmp_path)
    tree = _build_tree(tmp_path, with_efisys=True)
    vanilla = _vanilla_iso(tmp_path, tree)
    signed = tmp_path / "signed.efi"
    signed.write_bytes(b"MZ-SIGNED-EFI" + b"\x00" * 32)
    out_iso = tmp_path / "prompt.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla),
            "--signed-efi",
            str(signed),
            "--output",
            str(out_iso),
            "--all",
            "--force",
            "--efi-eltorito",
            "/efi/microsoft/boot/efisys.bin",
        ],
        env=env,
        capture_output=True,
    )
    report = _el_torito_report(out_iso)
    assert "/efi/microsoft/boot/efisys.bin" in report, report
    assert "efisys_noprompt.bin" not in report


def test_el_torito_generates_sized_esp_when_efisys_missing(tmp_path):
    if not have_cmd("xorriso", "mcopy", "mkfs.vfat"):
        pytest.skip("xorriso/mtools/dosfstools not installed")
    env, _ = isolated_env(tmp_path)
    tree = _build_tree(tmp_path, with_efisys=False)
    vanilla = _vanilla_iso(tmp_path, tree)
    signed = tmp_path / "signed.efi"
    # Test a >2 MiB bootloader (matching Windows 11 bootx64.efi) to verify dynamic ESP sizing.
    signed.write_bytes(b"MZ-LARGE-BOOTX64" + b"\x00" * (2 * 1024 * 1024 + 512 * 1024))
    out_iso = tmp_path / "generated.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla),
            "--signed-efi",
            str(signed),
            "--output",
            str(out_iso),
            "--all",
            "--force",
        ],
        env=env,
        capture_output=True,
    )
    report = _el_torito_report(out_iso)
    assert "/efi/microsoft/boot/efisys_lab.bin" in report, report
    assert "/boot/etfsboot.com" in report, report


def test_ovmf_boots_rebuilt_iso_efi_entry(tmp_path):
    if not have_cmd("xorriso", "qemu-system-x86_64", "mcopy", "mkfs.vfat"):
        pytest.skip("qemu/xorriso/mtools not installed")
    secboot = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
    vars_empty = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
    shell_efi = find_shell_efi()
    if not secboot.is_file() or not vars_empty.is_file() or shell_efi is None:
        pytest.skip("OVMF 4M secboot/empty VARS or shellx64.efi not installed")

    env, _ = isolated_env(tmp_path)
    tree = _build_tree(tmp_path, with_efisys=False)
    nsh = tmp_path / "startup.nsh"
    nsh.write_text("@echo -off\necho BTT_ISO_BOOT_OK\nreset -s\n")
    esp = tmp_path / "efisys_noprompt.bin"
    make_fat_image(esp, {"EFI/BOOT/BOOTX64.EFI": shell_efi, "startup.nsh": nsh}, size_mb=4)
    shutil.copy(esp, tree / "efi" / "microsoft" / "boot" / "efisys_noprompt.bin")
    vanilla = _vanilla_iso(tmp_path, tree)
    out_iso = tmp_path / "windows_patched.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla),
            "--signed-efi",
            str(shell_efi),
            "--output",
            str(out_iso),
            "--all",
            "--force",
            "--efi-eltorito",
            "noprompt",
        ],
        env=env,
        capture_output=True,
    )
    serial = tmp_path / "serial.log"
    debugcon = tmp_path / "debugcon.log"
    qmp = tmp_path / "qmp.sock"
    disk = tmp_path / "empty.qcow2"
    cmd = [
        str(REPO / "run_patched_iso_qemu.sh"),
        str(out_iso),
        "--disk",
        str(disk),
        "--memory",
        "512",
        "--smp",
        "1",
        "--empty-keys",
        "--reset-vars",
        "--no-tpm",
        "--no-nested",
        "--nographic",
        "--serial-log",
        str(serial),
        "--debugcon",
        str(debugcon),
        "--qmp",
        str(qmp),
        "--boot",
        "order=d",
    ]
    with (tmp_path / "qemu.out").open("w") as out, (tmp_path / "qemu.err").open("w") as err:
        proc = subprocess.Popen(cmd, cwd=str(REPO), env=env, stdout=out, stderr=err, start_new_session=True)
    try:
        text = wait_for_serial_marker(serial, "BTT_ISO_BOOT_OK", timeout=120, proc=proc)
        assert "BTT_ISO_BOOT_OK" in text
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=10)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    pass


def _capture_synthetic_wim(dest: Path, payload_bytes: int, *, src: Path) -> Path:
    if src.exists():
        shutil.rmtree(src)
    src.mkdir(parents=True)
    with (src / "payload.bin").open("wb") as fh:
        fh.write(b"USVWIM")
        remaining = max(0, payload_bytes - 6)
        chunk = b"\x00" * (1024 * 1024)
        while remaining:
            n = min(remaining, len(chunk))
            fh.write(chunk[:n])
            remaining -= n
    dest.parent.mkdir(parents=True, exist_ok=True)
    run_ok(["wimlib-imagex", "capture", str(src), str(dest), "synthetic", "--compress=none"], capture_output=True)
    return dest


def _iso_source_names(iso: Path) -> set[str]:
    result = run(["xorriso", "-indev", str(iso), "-ls", "/sources"], capture_output=True)
    text = ((result.stdout or "") + (result.stderr or "")).lower()
    names = set()
    for raw in text.replace("'", " ").split():
        name = Path(raw.split(";")[0]).name.lower()
        if name.startswith("install"):
            names.add(name)
    return names


def _iso_has_udf(iso: Path) -> bool:
    data = iso.read_bytes()[: 128 * 2048]
    return b"NSR02" in data or b"NSR03" in data or b"BEA01" in data


def _udf_encoder_name() -> str | None:
    if have_cmd("xorriso"):
        res = run(["xorriso", "-as", "mkisofs", "-help"], capture_output=True)
        if "-udf" in ((res.stdout or "") + (res.stderr or "")).lower():
            return "xorriso"
    for cmd in ("genisoimage", "mkisofs"):
        if have_cmd(cmd):
            res = run([cmd, "-help"], capture_output=True)
            blob = ((res.stdout or "") + (res.stderr or "")).lower()
            if "-udf" in blob and ("-e " in blob or "-eltorito-platform" in blob or "efi" in blob):
                return cmd
    return None


def test_split_install_wim_lowered_threshold(tmp_path):
    if not have_cmd("xorriso", "wimlib-imagex"):
        pytest.skip("xorriso or wimlib-imagex not installed")
    env, paths = isolated_env(tmp_path)
    tree = _build_tree(tmp_path, with_efisys=True)
    wim = tree / "sources" / "install.wim"
    _capture_synthetic_wim(wim, 2 * 1024 * 1024 + 512 * 1024, src=tmp_path / "wim_src")
    threshold = 1024 * 1024
    vanilla = _vanilla_iso(tmp_path, tree)
    signed = tmp_path / "signed.efi"
    signed.write_bytes(b"MZ-SIGNED-EFI-FIXTURE" + b"\x00" * 64)
    out_iso = tmp_path / "windows_patched.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla),
            "--signed-efi",
            str(signed),
            "--output",
            str(out_iso),
            "--all",
            "--force",
            "--split-wim",
            "--iso9660-max-file",
            str(threshold),
        ],
        env=env,
        capture_output=True,
    )
    sources = paths["iso_dir"] / "sources"
    assert not (sources / "install.wim").exists()
    assert list(sources.glob("install*.swm"))
    names = _iso_source_names(out_iso)
    assert "install.swm" in names and "install.wim" not in names


def test_udf_install_wim_lowered_threshold(tmp_path):
    if not have_cmd("xorriso", "wimlib-imagex"):
        pytest.skip("xorriso or wimlib-imagex not installed")
    if not _udf_encoder_name():
        pytest.skip("no UDF+EFI-capable xorriso/genisoimage/mkisofs installed")
    env, paths = isolated_env(tmp_path)
    tree = _build_tree(tmp_path, with_efisys=True)
    wim = tree / "sources" / "install.wim"
    _capture_synthetic_wim(wim, 2 * 1024 * 1024 + 512 * 1024, src=tmp_path / "wim_src")
    threshold = 1024 * 1024
    vanilla = _vanilla_iso(tmp_path, tree)
    signed = tmp_path / "signed.efi"
    signed.write_bytes(b"MZ-SIGNED-EFI-FIXTURE" + b"\x00" * 64)
    out_iso = tmp_path / "windows_patched.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(vanilla),
            "--signed-efi",
            str(signed),
            "--output",
            str(out_iso),
            "--all",
            "--force",
            "--iso9660-max-file",
            str(threshold),
        ],
        env=env,
        capture_output=True,
    )
    assert (paths["iso_dir"] / "sources" / "install.wim").is_file()
    assert _iso_has_udf(out_iso)
    # Also verify El Torito UEFI bootability on the UDF ISO.
    report = _el_torito_report(out_iso)
    assert "UEFI" in report and "efisys_noprompt.bin" in report, report
