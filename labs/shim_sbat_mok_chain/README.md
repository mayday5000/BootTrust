# Lab 05 — 3rd-Party CA / Shim + MOK + SBAT Trust Chain

- **MITRE ATT&CK**: `T1542.003` (Bootkit), `T1553.006` (Code Signing Policy Modification)
- **Objective**: Model the real-world Linux / 3rd-party UEFI CA trust chain (`db` → signed `LabShimApp.efi` → `MokList` + `SbatLevel` → second-stage component) offline in QEMU/OVMF without external distro binaries.
- **What You Prove**:
  1. When `SbatLevel` requires `btt.stage2,2`, a vulnerable stage-2 component claiming `btt.stage2,1` is blocked (`BTT_LABSHIM_SBAT_REVOKED`) even though `LabShimApp.efi` itself is validly signed by `db`.
  2. Updating stage-2 to `btt.stage2,2` passes both `MokList` and `SbatLevel` (`BTT_LABSHIM_ALLOWED`).

## Automated Runner
```bash
./labs/shim_sbat_mok_chain/run_lab.sh [--live]
```
