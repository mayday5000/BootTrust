# Lab 08 — UEFI 2.7+ Modes, Static Firmware Volume Audit & FMP Capsule Anti-Rollback

- **MITRE ATT&CK**: `T1542.001` (System Firmware), `T1562.001` (Impair Defenses)
- **Objective**: Combine three firmware-layer validation tracks:
  1. Stage UEFI 2.7+ `AuditMode` / `DeployedMode` variables into `OVMF_VARS.fd` (`enroll_ovmf_vars.sh`) and audit mode flags (`verify_signatures.sh audit-nvram`).
  2. Statically audit `OVMF_CODE*.fd` firmware volumes (`_FVH` / FFS DXE drivers) and diff firmware images (`firmware_audit.sh`).
  3. Build, verify, tamper-test, and anti-rollback-test signed UEFI FMP capsules (`capsule_lab.sh`).

## Automated Runner
```bash
./labs/audit_deployed_modes_and_capsules/run_lab.sh
```
