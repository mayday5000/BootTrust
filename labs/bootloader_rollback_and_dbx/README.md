# Lab 02 — Signed Bootloader Rollback & `dbx` Append Remediation

- **MITRE ATT&CK**: `T1542.003` (Bootkit — BlackLotus / CVE-2022-21894 pattern)
- **Objective**: Demonstrate why `SecureBoot=1` alone does **not** stop a downgrade to an older, validly signed vulnerable bootloader (`v1_vuln.efi`) until its Authenticode SHA-256 hash is appended to `dbx` (`0x67`), and observe the PCR 7 / PCR 4 measurement diff.

## Detection & Telemetry
- Before `dbx` revocation: `verify_signatures.sh audit-nvram` flags `BTT-SB-007E` (empty `dbx`).
- After `generate_auth_update.sh v1_vuln.efi dbx --append --static`: `verify_signatures.sh auth ... --append` verifies the KEK-signed `dbx` packet and `audit-nvram` confirms `dbx` contains `v1`'s exact PE/COFF Authenticode SHA-256 digest.

## Automated Runner
```bash
./labs/bootloader_rollback_and_dbx/run_lab.sh [--live]
```
