"""Tests for firmware_audit.sh, capsule_lab.sh, multi-PCR diff, and telemetry correlation."""
from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from helpers import REPO, isolated_env, run, run_ok


def test_18_firmware_audit_inspect_and_diff_real_ovmf(tmp_path):
    fw = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
    if not fw.is_file():
        pytest.skip("OVMF_CODE_4M.secboot.fd not installed")
    res = run_ok([str(REPO / "firmware_audit.sh"), "inspect", str(fw), "--json"], capture_output=True)
    doc = json.loads(res.stdout)
    assert doc["volume_count"] >= 1
    assert doc["total_ffs_files"] >= 1

    # Diff identical vs modified copy.
    diff_same = run_ok([str(REPO / "firmware_audit.sh"), "diff", str(fw), str(fw), "--json"], capture_output=True)
    assert json.loads(diff_same.stdout)["identical"] is True


def test_19_capsule_build_inspect_verify_rollback_and_tamper(tmp_path):
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    payload = tmp_path / "fw_payload.bin"
    payload.write_bytes(b"BTT_FMP_LAB_PAYLOAD_V5")
    cap = tmp_path / "update_v5.cap"

    run_ok(
        [
            str(REPO / "capsule_lab.sh"),
            "build",
            "--payload",
            str(payload),
            "--cert",
            str(paths["certs"] / "PK.crt"),
            "--key",
            str(paths["certs"] / "PK.key"),
            "--version",
            "5",
            "--out",
            str(cap),
        ],
        capture_output=True,
    )

    insp = json.loads(run_ok([str(REPO / "capsule_lab.sh"), "inspect", str(cap), "--json"], capture_output=True).stdout)
    assert insp["monotonic_count"] == 5
    assert insp["payload_bytes_len"] == len(payload.read_bytes())

    # Valid verification at min-version 5 passes.
    v_ok = run_ok(
        [str(REPO / "capsule_lab.sh"), "verify", str(cap), "--cert", str(paths["certs"] / "PK.crt"), "--min-version", "5", "--json"],
        capture_output=True,
    )
    assert json.loads(v_ok.stdout)["accepted"] is True

    # Anti-rollback rejection when min-version 6 > 5.
    v_rb = run(
        [str(REPO / "capsule_lab.sh"), "verify", str(cap), "--cert", str(paths["certs"] / "PK.crt"), "--min-version", "6", "--json"],
        capture_output=True,
    )
    assert v_rb.returncode == 1
    rb_doc = json.loads(v_rb.stdout)
    assert rb_doc["signature_valid"] is True and rb_doc["anti_rollback_ok"] is False

    # Wrong signer rejected.
    v_wrong = run(
        [str(REPO / "capsule_lab.sh"), "verify", str(cap), "--cert", str(paths["certs"] / "db.crt"), "--min-version", "1", "--json"],
        capture_output=True,
    )
    assert v_wrong.returncode == 1
    assert json.loads(v_wrong.stdout)["signature_valid"] is False

    # Payload tamper rejected.
    bad = tmp_path / "tampered.cap"
    raw = bytearray(cap.read_bytes())
    raw[-1] ^= 0xFF
    bad.write_bytes(bytes(raw))
    v_tamper = run(
        [str(REPO / "capsule_lab.sh"), "verify", str(bad), "--cert", str(paths["certs"] / "PK.crt"), "--min-version", "1"],
        capture_output=True,
    )
    assert v_tamper.returncode == 1


def test_multi_pcr_diff_and_telemetry_correlator(tmp_path):
    env, paths = isolated_env(tmp_path)
    run_ok([str(REPO / "setup_certs.sh")], env=env, capture_output=True)

    # Multi-PCR diff across PCR 2 and PCR 7.
    p1 = tmp_path / "p1.txt"
    p2 = tmp_path / "p2.txt"
    p1.write_text("sha256:\n  2 : 0x" + "aa" * 32 + "\n  7 : 0x" + "bb" * 32 + "\n")
    p2.write_text("sha256:\n  2 : 0x" + "cc" * 32 + "\n  7 : 0x" + "bb" * 32 + "\n")
    diff_res = run_ok(
        [str(REPO / "verify_signatures.sh"), "pcr7-diff", str(p1), str(p2), "--pcrs", "2,7", "--json"],
        capture_output=True,
    )
    dd = json.loads(diff_res.stdout)
    assert dd["pcr7_changed"] is False
    assert dd["any_pcr_changed"] is True
    assert dd["pcr_deltas"]["2"]["changed"] is True
    assert dd["pcr_deltas"]["7"]["changed"] is False

    # Synthetic telemetry bundle correlation.
    bundle = tmp_path / "bundle"
    (bundle / "nvram").mkdir(parents=True)
    for fn in ("PK.esl", "KEK.esl", "db.esl"):
        (bundle / "nvram" / fn).write_bytes((paths["esp"] / fn).read_bytes())
    (bundle / "verify_runtime.json").write_text(
        json.dumps(
            {
                "vbs": {"hvci_enabled": True},
                "wdac": {"vulnerable_driver_blocklist_enabled": False},
                "cert_padding_check": {"enabled": False},
            }
        )
    )
    (bundle / "boot_vars.json").write_text(json.dumps({"boot_next": 1, "driver_order": [{"var": "Driver0001"}]}))
    (bundle / "windows_events.json").write_text(json.dumps([{"Id": 1033}, {"Id": 3077}]))

    # Minimal legacy TCG log with PCR 7 config + authority events.
    ev1 = struct.pack("<II20sI", 7, 0x80000001, b"\x01" * 20, 0)
    ev2 = struct.pack("<II20sI", 7, 0x800000E0, b"\x02" * 20, 0)
    (bundle / "tcg_log.bin").write_bytes(ev1 + ev2)

    corr = run_ok([str(REPO / "verify_signatures.sh"), "correlate-telemetry", str(bundle), "--json"], capture_output=True)
    cd = json.loads(corr.stdout)
    controls = {row["control"]: row for row in cd["scorecard"]}
    assert controls["TPM 2.0 Measured Boot Log (PCR 2/4/7)"]["status"] == "DETECTED"
    assert controls["Windows Event Log Correlation (TPM-WMI & CodeIntegrity)"]["status"] == "DETECTED"
    assert controls["OS Runtime Boundaries (VBS/HVCI/WDAC/PaddingCheck)"]["status"] == "GAP"
    assert "CVE_2013_3900_PADDING_UNHARDENED" in controls["OS Runtime Boundaries (VBS/HVCI/WDAC/PaddingCheck)"]["evidence"]
    assert controls["UEFI Boot Variables & ESP Integrity"]["status"] == "DETECTED"
