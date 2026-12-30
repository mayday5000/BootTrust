# Lab 10 — Cross-Layer Firmware-to-Windows Telemetry Correlation & Regression Gating

## Objective

Correlate multi-layer evidence across UEFI NVRAM dumps, TPM 2.0 crypto-agile Measured Boot logs (`PCR 0, 2, 4, 7, 11`), Windows runtime isolation JSON (`VerifyRuntimeBoundaries.exe`, `LowLevelBootTools.exe`), and Windows Event Logs (`TPM-WMI`, `CodeIntegrity/Operational`) to expose cross-layer security drift and verify remediation via CI regression gates.

**MITRE ATT&CK:** `T1542.003` (Bootkit), `T1562.001` (Impair Defenses), `T1553.006` (Code Signing Policy Modification)

## Why This Matters

- **Single-Layer Blind Spots:** An OS query reporting `SecureBoot=1` hides compromised firmware trust anchors (`PKfail` test keys or empty `dbx`). Conversely, clean firmware NVRAM does not guarantee Windows HVCI, WDAC/BYOVD blocklists, or `EnableCertPaddingCheck` (`CVE-2013-3900`) are active.
- **Unified Purple-Team Scorecard:** `boottrust correlate` ingests bundles produced by `scripts/collect_windows_telemetry.ps1` (or offline host captures) and flags firmware, TCG measured boot, Windows Event Log, OS runtime, and ESP/BootNext anomalies in one JSON/text report.

## Step-by-Step Walkthrough

```bash
boottrust lab 10
```

## Success Criteria

1. On the compromised bundle, `verify_signatures.sh correlate-telemetry --json` detects `PKfail` + empty `dbx`, `CROSS_LAYER_SECUREBOOT_DRIFT`, `HVCI_DISABLED`, `CVE_2013_3900_PADDING_UNHARDENED`, `BYOVD_BLOCKLIST_DISABLED`, rogue `BootNext`/`DriverOrder`, unsigned ESP fallback binary, and `EventID:1796` / `EventID:3077`.
2. `verify_signatures.sh pcr7-diff --pcrs 0,2,4,7,11 --json` detects `PCR 4` and `PCR 7` divergence between clean and tampered Measured Boot logs.
3. On the remediated bundle, every control flips to `ENFORCED` / `DETECTED` and `verify_signatures.sh diff-audit --fail-on-regression` proves the regression gate passes on hardening and fails (exit `1`) on regression.
