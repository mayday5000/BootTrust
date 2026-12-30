#!/usr/bin/env python3
"""Correlate Firmware NVRAM Audits, TCG Event Logs, Win32 Posture JSON, and Windows Event Logs.

Answers the core purple-team question for an assessment or lab run:
  "Which boot-chain / Secure Boot / VBS controls are ENFORCED, which changes
   generated DETECTED telemetry, and where are visibility GAPS?"
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent


def _load_sibling(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPT_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_json_if_exists(path: Path) -> Any:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8-sig"))
    return None


def correlate_bundle(bundle_dir: Path) -> dict[str, Any]:
    if not bundle_dir.is_dir():
        raise FileNotFoundError(f"Telemetry bundle directory not found: {bundle_dir}")

    nvram_mod = _load_sibling("nvram_audit", "nvram_audit.py")
    pcr_mod = _load_sibling("pcr7_diff", "pcr7_diff.py")

    # 1. NVRAM audit (from nvram/ subdir or OVMF_VARS.fd).
    nvram_report: dict[str, Any] | None = None
    for cand in (bundle_dir / "nvram", bundle_dir / "OVMF_VARS.fd", bundle_dir / "VARS.fd"):
        if cand.exists():
            nvram_report = nvram_mod.audit_nvram(cand)
            break

    # 2. TCG Measured Boot event log.
    tcg_report: dict[str, Any] | None = None
    for cand in (bundle_dir / "tcg_log.bin", bundle_dir / "measured_boot.log"):
        if cand.is_file():
            tcg_report = pcr_mod.parse_tcg_log(cand.read_bytes())
            break

    # 3. Optional Win32 JSON outputs + Windows Event Log export.
    runtime_json = _load_json_if_exists(bundle_dir / "verify_runtime.json")
    boot_vars_json = _load_json_if_exists(bundle_dir / "boot_vars.json")
    esp_scan_json = _load_json_if_exists(bundle_dir / "esp_scan.json")
    win_events_raw = _load_json_if_exists(bundle_dir / "windows_events.json")
    if win_events_raw is None:
        win_events: list[dict[str, Any]] = []
    elif isinstance(win_events_raw, dict):
        win_events = [win_events_raw]
    elif isinstance(win_events_raw, list):
        win_events = win_events_raw
    else:
        win_events = []

    event_ids = {int(ev.get("Id", ev.get("id", -1))) for ev in win_events if isinstance(ev, dict)}

    scorecard: list[dict[str, Any]] = []

    # Check A: Secure Boot + PK/db/dbx posture.
    if nvram_report is not None:
        crit_high = [f for f in nvram_report["findings"] if f["severity"] in ("critical", "high")]
        scorecard.append(
            {
                "control": "UEFI Secure Boot NVRAM Posture",
                "status": "ENFORCED" if not crit_high else "GAP",
                "detail": f"Score {nvram_report['score']}/100 (Grade {nvram_report['grade']}), {len(crit_high)} critical/high finding(s).",
                "evidence": [f["id"] for f in crit_high],
            }
        )
    else:
        scorecard.append(
            {
                "control": "UEFI Secure Boot NVRAM Posture",
                "status": "NO_DATA",
                "detail": "No nvram/ directory or VARS.fd found in bundle.",
                "evidence": [],
            }
        )

    # Check B: TCG Measured Boot PCR 7 + PCR 4 + PCR 2 evidence.
    if tcg_report is not None:
        pcr7_cfg = [e for e in tcg_report["events"] if e["pcr"] == 7 and e["event_type"] == pcr_mod.EV_EFI_VARIABLE_DRIVER_CONFIG]
        pcr7_auth = [e for e in tcg_report["events"] if e["pcr"] == 7 and e["event_type"] == pcr_mod.EV_EFI_VARIABLE_AUTHORITY]
        pcr4_apps = [e for e in tcg_report["events"] if e["pcr"] == 4 and e["event_type"] == pcr_mod.EV_EFI_BOOT_SERVICES_APPLICATION]
        pcr_drvs = [e for e in tcg_report["events"] if e["event_type"] == pcr_mod.EV_EFI_BOOT_SERVICES_DRIVER]
        scorecard.append(
            {
                "control": "TPM 2.0 Measured Boot Log (PCR 2/4/7)",
                "status": "DETECTED" if (pcr7_cfg and (pcr7_auth or pcr4_apps)) else "GAP",
                "detail": (
                    f"{tcg_report['event_count']} events ({tcg_report['format']}): "
                    f"PCR7 config={len(pcr7_cfg)}, authority={len(pcr7_auth)}, "
                    f"PCR4 apps={len(pcr4_apps)}, UEFI drivers={len(pcr_drvs)}."
                ),
                "evidence": list(tcg_report["pcr_sha256"].keys()),
            }
        )
    else:
        scorecard.append(
            {
                "control": "TPM 2.0 Measured Boot Log (PCR 2/4/7)",
                "status": "NO_DATA",
                "detail": "No tcg_log.bin found in bundle.",
                "evidence": [],
            }
        )

    # Check C: Windows Event Log telemetry (TPM-WMI 1033/1795/1796, CodeIntegrity 3076/3077/3089).
    tpm_wmi_ids = sorted(event_ids & {1033, 1795, 1796, 1799})
    ci_ids = sorted(event_ids & {3076, 3077, 3089, 3099})
    scorecard.append(
        {
            "control": "Windows Event Log Correlation (TPM-WMI & CodeIntegrity)",
            "status": "DETECTED" if (tpm_wmi_ids or ci_ids) else ("NO_DATA" if win_events_raw is None else "GAP"),
            "detail": (
                "No windows_events.json found in bundle."
                if win_events_raw is None
                else f"TPM-WMI IDs observed={tpm_wmi_ids or 'none'}; CodeIntegrity IDs observed={ci_ids or 'none'}."
            ),
            "evidence": [f"EventID:{i}" for i in (tpm_wmi_ids + ci_ids)],
        }
    )

    # Check D: OS VBS / HVCI / WDAC / PaddingCheck runtime boundaries (if verify_runtime.json present).
    if isinstance(runtime_json, dict):
        vbs_obj = runtime_json.get("vbs", {}) if isinstance(runtime_json.get("vbs"), dict) else {}
        sb_obj = runtime_json.get("secure_boot", {}) if isinstance(runtime_json.get("secure_boot"), dict) else {}
        hvci = bool(runtime_json.get("hvci_enabled") or vbs_obj.get("hvci_enabled"))
        pad = runtime_json.get("cert_padding_check", {}).get("enabled")
        byovd = runtime_json.get("wdac", {}).get("vulnerable_driver_blocklist_enabled")
        testsigning = bool(vbs_obj.get("testsigning"))
        gaps = []
        if not hvci:
            gaps.append("HVCI_DISABLED")
        if testsigning:
            gaps.append("TESTSIGNING_ENABLED")
        if pad is False:
            gaps.append("CVE_2013_3900_PADDING_UNHARDENED")
        if byovd is False:
            gaps.append("BYOVD_BLOCKLIST_DISABLED")
        if sb_obj.get("unsigned_pk_rejected") is False:
            gaps.append("UNSIGNED_PK_ACCEPTED")
        if (
            nvram_report is not None
            and sb_obj.get("secure_boot") == 1
            and any(f["id"] in ("BTT-SB-001", "BTT-SB-001B", "BTT-SB-002") for f in nvram_report["findings"])
        ):
            gaps.append("CROSS_LAYER_SECUREBOOT_DRIFT")
        scorecard.append(
            {
                "control": "OS Runtime Boundaries (VBS/HVCI/WDAC/PaddingCheck)",
                "status": "ENFORCED" if not gaps else "GAP",
                "detail": "All queried OS kernel integrity controls active." if not gaps else f"Gaps: {', '.join(gaps)}",
                "evidence": gaps,
            }
        )

    # Check E: Boot variables & ESP scan (if present).
    if isinstance(boot_vars_json, dict) or isinstance(esp_scan_json, dict):
        anomalies: list[str] = []
        if isinstance(boot_vars_json, dict):
            if boot_vars_json.get("boot_next") is not None:
                anomalies.append(f"BootNext=0x{int(boot_vars_json['boot_next']):04X}")
            if boot_vars_json.get("driver_order"):
                anomalies.append(f"DriverOrder({len(boot_vars_json['driver_order'])})")
        if isinstance(esp_scan_json, dict):
            unsigned = [f.get("path", "?") for f in esp_scan_json.get("files", []) if not f.get("verified", True)]
            if unsigned:
                anomalies.append(f"UnsignedESP({len(unsigned)})")
        scorecard.append(
            {
                "control": "UEFI Boot Variables & ESP Integrity",
                "status": "ENFORCED" if not anomalies else "DETECTED",
                "detail": "No suspicious BootNext/DriverOrder/unsigned ESP artifacts." if not anomalies else "; ".join(anomalies),
                "evidence": anomalies,
            }
        )

    return {
        "bundle": str(bundle_dir),
        "scorecard": scorecard,
        "nvram_summary": {
            "score": nvram_report["score"],
            "grade": nvram_report["grade"],
            "finding_count": len(nvram_report["findings"]),
        }
        if nvram_report
        else None,
        "tcg_summary": {
            "format": tcg_report["format"],
            "event_count": tcg_report["event_count"],
            "pcr7_sha256": tcg_report["pcr_sha256"].get("7", ""),
        }
        if tcg_report
        else None,
        "windows_event_count": len(win_events),
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print("Usage: telemetry_correlator.py <bundle_dir> [--json]")
        return 0 if (len(argv) >= 2 and argv[1] in {"-h", "--help"}) else 1

    as_json = False
    pos: list[str] = []
    for a in argv[1:]:
        if a == "--json":
            as_json = True
        elif a.startswith("-"):
            print(f"[-] telemetry_correlator.py: Unknown option: {a}", file=sys.stderr)
            return 1
        else:
            pos.append(a)
    if len(pos) != 1:
        print("[-] telemetry_correlator.py requires exactly one <bundle_dir>.", file=sys.stderr)
        return 1
    try:
        res = correlate_bundle(Path(pos[0]))
        if as_json:
            print(json.dumps(res, indent=2))
            return 0
        print("=========================================================================")
        print("[+] BootTrust Toolkit: Purple-Team Telemetry Correlation Report")
        print("    BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)")
        print("=========================================================================")
        print(f"[*] Bundle: {res['bundle']}")
        for row in res["scorecard"]:
            print(f"  [{row['status']:<8}] {row['control']}")
            print(f"             {row['detail']}")
        return 0
    except Exception as exc:
        print(f"[-] telemetry_correlator.py: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
