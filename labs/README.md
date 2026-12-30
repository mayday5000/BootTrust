# BootTrust Toolkit — Guided Purple-Team Labs

Each lab under `labs/` pairs a step-by-step `README.md` with an isolated, reproducible `run_lab.sh` runner that operates exclusively inside temporary directories (`BTT_WORKSPACE`) so your active `./workspace/` is never modified.

All labs can be listed or executed through the unified `boottrust` CLI (`boottrust lab list`, `boottrust lab <name>`) or directly via `./labs/<lab>/run_lab.sh`.

| Lab | MITRE ATT&CK | Command |
| :--- | :--- | :--- |
| [Custom-Key ISO Enforcement](custom_key_iso_enforcement/README.md) | `T1542.003`, `T1553.006` | `boottrust lab custom_key_iso_enforcement [--live]` |
| [Bootloader Rollback & `dbx` Remediation](bootloader_rollback_and_dbx/README.md) | `T1542.003` | `boottrust lab bootloader_rollback_and_dbx [--live]` |
| [NVRAM Posture & PKfail Audit](nvram_posture_and_pkfail_audit/README.md) | `T1542.001`, `T1553.006` | `boottrust lab nvram_posture_and_pkfail_audit` |
| [`BootNext` & `Driver####` Persistence](bootnext_and_driver_persistence/README.md) | `T1542.001`, `T1542.003` | `boottrust lab bootnext_and_driver_persistence` |
| [3rd-Party CA / Shim + MOK + SBAT](shim_sbat_mok_chain/README.md) | `T1542.003`, `T1553.006` | `boottrust lab shim_sbat_mok_chain [--live]` |
| [PCI Option ROM & DMA Guard](option_rom_and_dma_guard/README.md) | `T1542.001`, `T1200` | `boottrust lab option_rom_and_dma_guard` |
| [Authenticode Parser Differentials](authenticode_parser_differentials/README.md) | `T1553.002`, `T1553.006` | `boottrust lab authenticode_parser_differentials` |
| [UEFI 2.7+ Modes, Firmware Audit & Capsules](audit_deployed_modes_and_capsules/README.md) | `T1542.001`, `T1562.001` | `boottrust lab audit_deployed_modes_and_capsules` |
| [Auth2 Anti-Replay, Key Rotation & Tamper Forensics](auth2_anti_replay_and_key_rotation/README.md) | `T1542.001`, `T1562.001` | `boottrust lab auth2_anti_replay_and_key_rotation [--live]` |
| [Cross-Layer Telemetry Correlation & Regression Gating](cross_layer_telemetry_correlation/README.md) | `T1542.003`, `T1562.001` | `boottrust lab cross_layer_telemetry_correlation` |
