"""Idempotent ISO extract/patch/rebuild and WinPE injection (fully isolated in tmp_path)."""
from __future__ import annotations

import pytest

from helpers import REPO, have_cmd, isolated_env, run, run_ok


@pytest.fixture
def iso_workspace(tmp_path):
    if not have_cmd("xorriso"):
        pytest.skip("xorriso not installed")
    env, paths = isolated_env(tmp_path)
    vanilla = tmp_path / "vanilla.iso"
    signed = tmp_path / "signed.efi"
    signed.write_bytes(b"MZ-SIGNED-EFI-FIXTURE" + b"\x00" * 64)
    payload = tmp_path / "iso_tree"
    (payload / "efi" / "boot").mkdir(parents=True)
    (payload / "efi" / "microsoft" / "boot").mkdir(parents=True)
    (payload / "sources").mkdir(parents=True)
    (payload / "efi" / "boot" / "bootx64.efi").write_bytes(b"MZ-ORIGINAL-BOOTX64")
    (payload / "efi" / "microsoft" / "boot" / "cdboot.efi").write_bytes(b"MZ-ORIGINAL-CDBOOT")
    boot_wim = payload / "sources" / "boot.wim"
    if have_cmd("wimlib-imagex"):
        img1 = tmp_path / "wim1"
        img2 = tmp_path / "wim2"
        (img1 / "Windows" / "System32").mkdir(parents=True)
        (img2 / "Windows" / "System32").mkdir(parents=True)
        (img1 / "Windows" / "System32" / "setup.exe").write_text("setup-index1")
        (img2 / "Windows" / "System32" / "setup.exe").write_text("setup-index2")
        run_ok(["wimlib-imagex", "capture", str(img1), str(boot_wim), "Windows PE 1"], capture_output=True)
        run_ok(["wimlib-imagex", "append", str(img2), str(boot_wim), "Windows PE 2"], capture_output=True)
    else:
        boot_wim.write_bytes(b"WIM\x00placeholder")
    run_ok(
        ["xorriso", "-as", "mkisofs", "-R", "-J", "-V", "USVFAKE", "-o", str(vanilla), str(payload)],
        capture_output=True,
    )
    return {"env": env, "paths": paths, "iso": vanilla, "signed": signed, "has_wim": have_cmd("wimlib-imagex")}


def test_11_all_and_idempotent_patch(iso_workspace, tmp_path):
    env, paths = iso_workspace["env"], iso_workspace["paths"]
    out_iso = tmp_path / "windows_patched.iso"
    cmd = [
        str(REPO / "extract_and_patch_iso.sh"),
        "--iso",
        str(iso_workspace["iso"]),
        "--signed-efi",
        str(iso_workspace["signed"]),
        "--output",
        str(out_iso),
        "--all",
    ]
    run_ok(cmd, env=env, capture_output=True)
    assert out_iso.exists() and out_iso.stat().st_size > 0
    assert (paths["iso_dir"] / ".stamp_extract").is_file()
    assert (paths["iso_dir"] / ".stamp_patch_iso").is_file()
    assert (paths["iso_dir"] / "autounattend.xml").is_file()
    assert (paths["iso_dir"] / "efi" / "boot" / "bootx64.efi").read_bytes() == iso_workspace["signed"].read_bytes()
    assert (paths["state_dir"] / "boot.wim.orig").is_file()

    second = run_ok(cmd, env=env, capture_output=True)
    assert "skipped" in ((second.stdout or "") + (second.stderr or "")).lower()


def test_11_extract_refuses_over_winpe_stamp(iso_workspace, tmp_path):
    env, paths = iso_workspace["env"], iso_workspace["paths"]
    out_iso = tmp_path / "windows_patched.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(iso_workspace["iso"]),
            "--signed-efi",
            str(iso_workspace["signed"]),
            "--output",
            str(out_iso),
            "--extract",
            "--patch",
        ],
        env=env,
        capture_output=True,
    )
    (paths["iso_dir"] / ".stamp_winpe").write_text("fake-winpe-stamp\n")
    refused = run(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(iso_workspace["iso"]),
            "--signed-efi",
            str(iso_workspace["signed"]),
            "--output",
            str(out_iso),
            "--extract",
        ],
        env=env,
        capture_output=True,
    )
    assert refused.returncode != 0
    text = (refused.stdout or "") + (refused.stderr or "")
    assert "stamp_winpe" in text or "--force" in text


def test_13_inject_idempotent_isolated(iso_workspace, tmp_path):
    if not iso_workspace["has_wim"]:
        pytest.skip("wimlib-imagex not installed")
    env, paths = iso_workspace["env"], iso_workspace["paths"]
    out_iso = tmp_path / "windows_patched.iso"
    run_ok(
        [
            str(REPO / "extract_and_patch_iso.sh"),
            "--iso",
            str(iso_workspace["iso"]),
            "--signed-efi",
            str(iso_workspace["signed"]),
            "--output",
            str(out_iso),
            "--extract",
            "--patch",
        ],
        env=env,
        capture_output=True,
    )
    paths["win32"].mkdir(parents=True)
    paths["esp"].mkdir(parents=True)
    # Write fixture stubs ONLY inside isolated tmp_path, NEVER touching REPO/workspace.
    (paths["win32"] / "VerifyRuntimeBoundaries.exe").write_bytes(b"MZ-VRB")
    (paths["win32"] / "AuditMeasuredBootLog.exe").write_bytes(b"MZ-AMB")
    (paths["esp"] / "SignatureParserApp.efi").write_bytes(b"MZ-SPA")
    (paths["esp"] / "SecureManagerApp.efi").write_bytes(b"MZ-SMA")

    run_ok([str(REPO / "patch_winpe_image.sh")], env=env, capture_output=True)
    assert (paths["iso_dir"] / ".stamp_winpe").is_file()
    second = run_ok([str(REPO / "patch_winpe_image.sh")], env=env, capture_output=True)
    assert "skipped" in ((second.stdout or "") + (second.stderr or "")).lower()

    mount = tmp_path / "peek"
    mount.mkdir()
    run_ok(
        ["wimlib-imagex", "mount", str(paths["iso_dir"] / "sources" / "boot.wim"), "2", str(mount)],
        capture_output=True,
    )
    try:
        sys32 = mount / "Windows" / "System32"
        assert (sys32 / "VerifyRuntimeBoundaries.exe").is_file()
        assert (sys32 / "winpeshl.ini").is_file()
        assert (paths["iso_dir"] / "SignatureParserApp.efi").is_file()
        assert (paths["iso_dir"] / "SecureManagerApp.efi").is_file()
    finally:
        run(["wimlib-imagex", "unmount", str(mount)], capture_output=True)
