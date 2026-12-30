# Lab 03 — NVRAM Posture, PKfail & `dbx` Coverage Audit

- **MITRE ATT&CK**: `T1542.001` (System Firmware), `T1553.006` (Code Signing Policy Modification)
- **Objective**: Simulate a vulnerable endpoint NVRAM state (PKfail `"DO NOT TRUST"` test PK, weak RSA-1024 KEK, exposed `Microsoft Corporation UEFI CA 2011` in `db`, and empty `dbx`), run `verify_signatures.sh audit-nvram` (JSON + SARIF v2.1.0), then remediate and prove posture improvement via `diff-audit`.

## Automated Runner
```bash
./labs/nvram_posture_and_pkfail_audit/run_lab.sh
```
