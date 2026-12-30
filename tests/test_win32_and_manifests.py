"""Manifest validation (autounattend.xml, winpeshl.ini, EDK2 .inf) and Win32 compile checks."""
from __future__ import annotations

import shutil
import xml.etree.ElementTree as ET

import pytest

from helpers import REPO, isolated_env, run, run_ok


def test_autounattend_xml_namespaces_and_structure():
    xml_path = REPO / "autounattend.xml"
    text = xml_path.read_text(encoding="utf-8")
    assert 'xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"' in text
    assert 'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"' in text
    assert 'LsaCfgFlags' in text
    assert "http://microsoft.com" not in text
    assert "http://w3.org\"" not in text

    root = ET.fromstring(text)
    assert root.tag.endswith("unattend")


def test_winpeshl_ini_uses_semicolon_comments_only():
    ini_path = REPO / "winpeshl.ini"
    lines = ini_path.read_text(encoding="utf-8").splitlines()
    assert "[LaunchApps]" in lines
    for line in lines:
        stripped = line.strip()
        assert not stripped.startswith("#"), f"invalid '#' comment in winpeshl.ini: {line!r}"
    assert any("VerifyRuntimeBoundaries.exe" in ln for ln in lines)
    assert any("AuditMeasuredBootLog.exe" in ln for ln in lines)
    assert any("setup.exe" in ln for ln in lines)


def test_uefi_infs_declare_loaded_image_and_pkcs7_guids():
    for rel in (
        "uefi/SecureManagerApp/SecureManagerApp.inf",
        "uefi/SignatureParserApp/SignatureParserApp.inf",
    ):
        txt = (REPO / rel).read_text(encoding="utf-8")
        assert "gEfiLoadedImageProtocolGuid" in txt, rel
        assert "gEfiSimpleFileSystemProtocolGuid" in txt, rel
        assert "gEfiCertPkcs7Guid" in txt, rel


def test_win32_cross_compile_with_mingw(tmp_path):
    if shutil.which("x86_64-w64-mingw32-g++") is None:
        pytest.skip("x86_64-w64-mingw32-g++ not installed")
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "compile_win32_diagnostics.sh")], env=env, capture_output=True)
    for exe in (
        "VerifyRuntimeBoundaries.exe",
        "AuditMeasuredBootLog.exe",
        "LowLevelBootTools.exe",
        "ParseSmBios.exe",
        "WinVerifyTrust.exe",
        "DumpNtfsVolume.exe",
    ):
        assert (paths["win32"] / exe).is_file(), f"missing built executable: {exe}"
