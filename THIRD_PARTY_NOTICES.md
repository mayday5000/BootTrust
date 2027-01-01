# Third-Party Notices

BootTrust Toolkit is licensed under the [GNU General Public License v3.0](LICENSE). Copyright (c) 2026 Damian Andres Ulanowicz.

Some parts of this repository come from, or are built against, third-party work under its own terms. Those terms apply to those parts.

## Microsoft WinVerifyTrust sample

`win32/WinVerifyTrust.cpp` is derived from the Microsoft documentation sample "Example C Program: Verifying the Signature of a PE File". The original Microsoft copyright notice is retained in the file:

```
Copyright (C) Microsoft. All rights reserved.
```

Microsoft publishes its documentation code samples under the MIT License. Modifications made in this repository are licensed under the [GNU General Public License v3.0](LICENSE).

## EDK II (TianoCore)

The UEFI applications in `uefi/` are built inside an EDK II tree (`MdeModulePkg`) and include EDK II headers and libraries. `build_uefi.sh` clones EDK II from https://github.com/tianocore/edk2 at build time. EDK II is not distributed in this repository. It is licensed under the BSD-2-Clause-Patent license:

```
SPDX-License-Identifier: BSD-2-Clause-Patent
```

See https://github.com/tianocore/edk2/blob/master/License.txt. Any binary built against EDK II libraries carries that license for the EDK II parts.

## External tools invoked, not distributed

The scripts and test suite invoke these host tools. None of them is bundled in this repository, and each retains its own license:

| Tool | Used for | License |
|---|---|---|
| QEMU | Virtual machine (`qemu-system-x86_64`, `qemu-img`) | GPL-2.0 |
| OVMF (EDK II) | UEFI firmware for QEMU | BSD-2-Clause-Patent |
| swtpm | TPM 2.0 emulator (`swtpm`, `swtpm_setup`) | BSD-3-Clause |
| libtpms | TPM library used by swtpm | BSD-3-Clause |
| tpm2-tools | Host PCR / TPM inspection in tests (`tpm2_pcrread`) | BSD-3-Clause |
| OpenSSL | Keys, X.509 certificates, CMS signing & verification | Apache-2.0 (3.x) |
| efitools | Optional `cert-to-efi-sig-list` and test control `sign-efi-sig-list` | GPL-2.0 |
| sbsigntools (Debian: `sbsigntool`) | `sbattach`, `sbsign`, `sbverify` | GPL-3.0 |
| pesign & NSS (`libnss3-tools` / `nss-tools`) | PE signing & co-signing (`pesign`, `certutil`, `pk12util`) | GPL-2.0 / MPL-2.0 |
| xorriso | Primary ISO extract and El Torito rebuild (`xorriso -as mkisofs`) | GPL-3.0 |
| genisoimage / mkisofs (`cdrkit` / `cdrtools`) | Optional fallback UDF + EFI El Torito builder for >4 GiB `install.wim` when `xorriso` lacks `-udf` | GPL-2.0 / CDDL |
| dosfstools | `mkfs.vfat` for generated FAT ESP El Torito images | GPL-3.0 |
| mtools | `mmd`, `mcopy`, `mdir` for FAT ESP image population | GPL-3.0 |
| wimlib (`wimtools` / `wimlib-utils`) | `boot.wim` WinPE injection and `install.wim` splitting | GPL-3.0 / LGPL-3.0 |
| gnu-efi | Building `tests/efi/BttAuthSet.efi` and `BttHello.efi` test helpers | BSD-3-Clause / GPL-2.0+ |
| MinGW-w64 | Linux cross-compilation of Win32 tools (`x86_64-w64-mingw32-g++`) | ZPL-2.1 / public domain runtime |
| pytest (`python3-pytest`) | Automated test runner | MIT |
| ShellCheck | Optional shell static analysis in tests | GPL-3.0 |

`extract_and_patch_iso.sh` prefers `xorriso -as mkisofs`, and falls back to `genisoimage` or `mkisofs` (only when both `-udf` and EFI `-e` are supported) for >4 GiB `install.wim` images if the host `xorriso` lacks `-udf`; otherwise it splits `install.wim` with `wimlib-imagex`. Authenticated `.auth` variable updates are built with OpenSSL CMS (`scripts/lib/auth2.sh`); `sign-efi-sig-list` is used only as an independent control in `tests/test_auth_enroll_ovmf.py`.

## Windows media and Microsoft certificates

Windows evaluation ISOs, `bootmgfw.efi`, and Microsoft certificate chains extracted by the scripts belong to Microsoft and are subject to Microsoft's license terms. They are lab state, not part of this repository, and `.gitignore` keeps them out of commits.
