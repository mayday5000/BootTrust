# Lab 06 — PCI Option ROM Attachment, Intel VT-d IOMMU & PCR 2 Measurement

- **MITRE ATT&CK**: `T1542.001` (System Firmware), `T1200` (Hardware Additions / DMA)
- **Objective**: Attach a PCI Option ROM (`--option-rom`) and Intel VT-d (`--iommu`) to the QEMU/OVMF lab, verify the exact QEMU device & ACPI `DMAR` configuration, and inspect how Option ROM execution impacts TPM PCR 2 (`EV_EFI_BOOT_SERVICES_DRIVER`) and Windows Kernel DMA Protection (`VerifyRuntimeBoundaries.exe --json`).

## Automated Runner
```bash
./labs/option_rom_and_dma_guard/run_lab.sh
```
