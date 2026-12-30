"""Tests verifying Win32 JSON/audit features and warning-free cross-compilation."""
from __future__ import annotations

import shutil

import pytest

from helpers import REPO, isolated_env, run_ok


def test_win32_sources_expose_json_and_redteam_audit_flags():
    assert (REPO / "win32" / "JsonOutput.h").is_file()
    vrb = (REPO / "win32" / "VerifyRuntimeBoundaries.cpp").read_text(encoding="utf-8")
    for token in ("--json", "VulnerableDriverBlocklistEnable", "EnableCertPaddingCheck", "kDmarTableId", "OSValidationProfile"):
        assert token in vrb, f"missing {token} in VerifyRuntimeBoundaries.cpp"

    lbt = (REPO / "win32" / "LowLevelBootTools.cpp").read_text(encoding="utf-8")
    for token in ("--json", "--audit-boot-vars", "--scan-esp", "--audit-bcd", "MokList", "SbatLevel", "DriverOrder", "16000049"):
        assert token in lbt, f"missing {token} in LowLevelBootTools.cpp"

    for fname in ("AuditMeasuredBootLog.cpp", "ParseSmBios.cpp", "WinVerifyTrust.cpp", "DumpNtfsVolume.cpp"):
        txt = (REPO / "win32" / fname).read_text(encoding="utf-8")
        assert "--json" in txt, f"missing --json in {fname}"


@pytest.mark.skipif(shutil.which("x86_64-w64-mingw32-g++") is None, reason="MinGW-w64 cross-compiler not installed")
def test_14_compiles_win32_tools_with_zero_warnings(tmp_path):
    env, paths = isolated_env(tmp_path)
    res = run_ok([str(REPO / "compile_win32_diagnostics.sh")], env=env, capture_output=True)
    assert "warning:" not in res.stderr.lower(), res.stderr
    for exe in (
        "VerifyRuntimeBoundaries.exe",
        "AuditMeasuredBootLog.exe",
        "LowLevelBootTools.exe",
        "ParseSmBios.exe",
        "WinVerifyTrust.exe",
        "DumpNtfsVolume.exe",
    ):
        p = paths["ws"] / "win32" / exe
        assert p.is_file() and p.read_bytes()[:2] == b"MZ"
