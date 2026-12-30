# Pre-Built EDK2 UEFI Applications (`release/uefi/`)

This directory ships the three native x64 **RELEASE** UEFI Shell applications compiled against TianoCore EDK2 (`edk2-stable202508`, `GCC5`, `X64`, `RELEASE`) and verified live in QEMU + OVMF (`SecureBoot=0` Setup Mode and `db`-signed `SecureBoot=1` User Mode):

- **`SecureManagerApp.efi`** — Interactive UEFI Secure Boot manager (Setup Mode `.esl` enrollment, User Mode Replace `0x27` & Append `0x67` `.auth` updates, `dbx` blacklist manager, Option `[5]` `BootOrder`/`BootNext`/`DriverOrder`/`MokList`/`SbatLevel` audit, and Option `[6]` UEFI 2.7+ `AuditMode`/`DeployedMode` state transitions).
- **`SignatureParserApp.efi`** — Interactive `.auth`, `.esl` (`EFI_CERT_X509`, `EFI_CERT_SHA256`, `EFI_CERT_X509_SHA256`), `.cer`/`.crt`, and `.p7b` binary parser preceded by the 3-gate Image Loader diagram.
- **`LabShimApp.efi`** — Self-contained UEFI Shim simulator for Lab 05 enforcing `MokList` enrollment and `SbatLevel` generation revocation (`SHIM_LOCK_GUID`).

## Staging & Rebuilding

```bash
# Stage prebuilt binaries into workspace/esp/ (or run ./deploy_suite.sh --mode offline):
cp release/uefi/*.efi workspace/esp/

# Optional: rebuild from source with EDK2:
EDK2_ROOT=/path/to/edk2 BUILD_TARGET=RELEASE ./deploy_suite.sh --uefi-only
```
