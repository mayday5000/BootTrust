# Lab 01 — Custom-Key ISO Secure Boot Enforcement

- **MITRE ATT&CK**: `T1542.003` (Bootkit), `T1553.006` (Code Signing Policy Modification)
- **Objective**: Prove end-to-end that an OVMF VM locked to custom lab `PK`/`KEK`/`db` keys (`SecureBoot=1`, `SetupMode=0`) rejects an untrusted foreign-signed ISO with `Security Violation`, while accepting an ISO re-signed via `sign_custom_winboot.sh` and rebuilt via `extract_and_patch_iso.sh`.

## Manual Walkthrough
1. Initialize lab PKI (`./setup_certs.sh`).
2. Strip the vendor/foreign signature and sign with lab `db` (`./sign_custom_winboot.sh <bootx64.efi>`).
3. Rebuild the ISO (`./extract_and_patch_iso.sh --iso <in.iso> --signed-efi <signed.efi> --output <out.iso> --efi-eltorito noprompt --all --force`).
4. Enroll custom lab keys offline (`./enroll_ovmf_vars.sh --from-dir workspace/esp --reset-vars`).
5. Boot the original ISO via `run_patched_iso_qemu.sh` (blocked: `Security Violation`), then boot the re-signed ISO (boots cleanly under `SecureBoot=1`).

## Automated Runner
```bash
./labs/custom_key_iso_enforcement/run_lab.sh [--live]
```
Pass `--live` (requires `BTT_SHELL_EFI` and `swtpm`/`qemu-system-x86_64`) to execute the live negative + positive OVMF QEMU boot test.
