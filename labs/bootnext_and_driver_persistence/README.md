# Lab 04 — `BootNext` & `Driver####` UEFI Persistence Staging and Detection

- **MITRE ATT&CK**: `T1542.001` (System Firmware), `T1542.003` (Bootkit)
- **Objective**: Stage a UEFI `Driver0001` (`DriverOrder`) and one-shot `BootNext` (`0x0001`) into an isolated `OVMF_VARS.fd` flash store via `enroll_ovmf_vars.sh`, inspect the authored `EFI_LOAD_OPTION` entries via `verify_signatures.sh vars-timestamps --all`, and validate TCG/Windows detection expectations (`EV_EFI_VARIABLE_BOOT`, `EV_EFI_BOOT_SERVICES_DRIVER`, `LowLevelBootTools.exe --audit-boot-vars`).

## Automated Runner
```bash
./labs/bootnext_and_driver_persistence/run_lab.sh
```
