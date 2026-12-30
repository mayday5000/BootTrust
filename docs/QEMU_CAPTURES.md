# BootTrust Toolkit — Captured Live QEMU Outputs

Real, unedited (ANSI-stripped) QEMU virtualization transcripts captured from live x86_64 OVMF (`4M secboot` + SMM + `swtpm` TPM 2.0) and ARM64 `AAVMF` (`virt` + `cortex-a57`) lab runs.

| Capture File | Architecture / Firmware | Demonstrated Capability |
| :--- | :--- | :--- |
| [ovmf_secure_manager_and_signature_parser.txt](qemu_captures/ovmf_secure_manager_and_signature_parser.txt) | x86_64 OVMF 4M (`smm=on`, KVM + VBS flags) | Live `SecureManagerApp.efi` status summary + Option `[5]` persistence/Shim audit decoding `Driver0001` (`"BttLabDriver"`), `BootOrder`, `MokList`, and `SbatLevel`. |
| [ovmf_custom_key_iso_enforcement.txt](qemu_captures/ovmf_custom_key_iso_enforcement.txt) | x86_64 OVMF 4M (`SecureBoot=1`) | Custom-Key ISO Enforcement (`--live`): foreign-signed El Torito ISO blocked by OVMF (`Security Violation`), custom-signed ISO boots cleanly under `SecureBoot=1`. |
| [ovmf_dbx_rollback_revocation.txt](qemu_captures/ovmf_dbx_rollback_revocation.txt) | x86_64 OVMF 4M (`SecureBoot=1`) | Bootloader Rollback & `dbx` Remediation (`--live`): `v1_vuln.efi` revoked via KEK-signed `dbx` Append (`0x67`) while `v2_patched.efi` signed by the same `db` CA continues to boot. |
| [ovmf_shim_sbat_mok_enforcement.txt](qemu_captures/ovmf_shim_sbat_mok_enforcement.txt) | x86_64 OVMF 4M + `swtpm` TPM 2.0 (`tpm-crb`) | Shim + MOK + SBAT (`--live`): `LabShimApp.efi` revoking `btt.stage2,1` (`BTT_LABSHIM_SBAT_REVOKED`) and allowing `btt.stage2,2` (`BTT_LABSHIM_ALLOWED`) against enrolled `MokList` + `SbatLevel`. |
| [ovmf_auth2_anti_replay_and_rotation.txt](qemu_captures/ovmf_auth2_anti_replay_and_rotation.txt) | x86_64 OVMF 4M (`SecureBoot=1`) | Auth2 Anti-Replay & Rotation (`--live`): `BttAuthSet.efi` proving `db` Replace (`T1`, `0x0`), `db` Append Rotation (`T2`, `0x0`), stale replay rejection (`T0 < T1`, `0x800000000000001a`), and PKCS#7 tamper rejection (`0x800000000000001a`). |
| [aarch64_aavmf_uefi_boot.txt](qemu_captures/aarch64_aavmf_uefi_boot.txt) | ARM64 `qemu-system-aarch64` + `AAVMF` (`virt`, `cortex-a57`) | Live ARM64 UEFI boot mounting guest `FS0:` via `virtio-blk-device` into `UEFI Interactive Shell v2.2 (EDK II, UEFI v2.70)`. |
| [ovmf_signature_parser_capsule_and_auth.txt](qemu_captures/ovmf_signature_parser_capsule_and_auth.txt) | x86_64 OVMF 4M (`smm=on`) | Live `SignatureParserApp.efi` rendering the 3-gate Secure Boot Image Loader diagram, listing `.esl`/`.auth`/`.cap` artifacts on `FS0:`, and parsing `PK.esl` (`EFI_CERT_X509`). |
