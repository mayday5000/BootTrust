# Lab 07 — Authenticode & PE Parser Differentials (`CVE-2013-3900`, Dual-Sign, `dbt`)

- **MITRE ATT&CK**: `T1553.002` (Code Signing), `T1553.006` (Code Signing Policy Modification)
- **Objective**: Generate and inspect three real-world Authenticode edge-case specimens via `simulate_integrity_violation.sh --mode`:
  1. **`pe-overlay-pad` (`CVE-2013-3900`)**: appends trailing bytes inside `WIN_CERTIFICATE` while keeping the PE/COFF Authenticode SHA-256 digest 100% unchanged — proving why `EnableCertPaddingCheck=1` (audited by `VerifyRuntimeBoundaries.exe`) matters.
  2. **`dual-sign-revoked`**: co-signs a PE with two independent signers (`cosign_application.sh`) and generates a `dbx` revocation packet for the secondary signer.
  3. **`dbt-revocation-boundary`**: builds an `EFI_CERT_X509_SHA256` `dbx` ESL carrying a specific `TimeOfRevocation` for RFC 3161 `dbt` boundary validation.

## Automated Runner
```bash
./labs/authenticode_parser_differentials/run_lab.sh
```
