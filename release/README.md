# BootTrust Toolkit — Release Bundle

*BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)*

This `release/` directory is a self-contained runnable distribution containing:

- **`boottrust`** — Unified distro-ready CLI dispatcher exposing clean subcommands (`boottrust audit-nvram`, `boottrust audit-fw`, `boottrust capsule`, `boottrust qemu`, `boottrust init-certs`, etc.) directly over the host scripts.
- **`win32/*.exe`** — All six x64 Release Win32 diagnostic executables compiled on Windows with MSVC (`/std:c++17 /EHsc /MT /O2 /W3`, statically linked CRT — zero Visual C++ Redistributable DLL dependencies; safe for stock Windows 10/11 and minimal WinPE). To rebuild these MSVC `.exe` binaries on Windows with the latest `win32/*.cpp` updates (randomized 3-logo startup banners via `win32/Banner.h`, `--json`, `--audit-boot-vars`, `--scan-esp`, `--audit-bcd`, WDAC/BYOVD/CVE-2013-3900/DMAR, and BitLocker hex output), run `..\build_win32.ps1` on Windows with MSVC (Linux users can also cross-compile into `workspace/win32/` via `../compile_win32_diagnostics.sh`).
- **`uefi/*.efi`** — All three native x64 Release EDK2 UEFI Shell applications (`SecureManagerApp.efi`, `SignatureParserApp.efi`, `LabShimApp.efi`) compiled against TianoCore EDK2 (`edk2-stable202508`, `GCC5`, `RELEASE`) with colorized UEFI logos & toolkit legend, verified live inside QEMU + OVMF.
- **Host automation & zero-dependency offline CLI auditors (`*.sh`, `scripts/`, `profiles/`, `autounattend.xml`, `winpeshl.ini`)** — Ready to run directly from `release/` on Linux without compiling either the Win32 or UEFI tools (`patch_winpe_image.sh` automatically falls back to `win32/*.exe` and `uefi/*.efi` when `workspace/` is empty).
- **`SHA256SUMS.txt`** — SHA-256 checksums for every compiled binary, library, profile, and script in `release/`.

## Quick Verification

### On Windows (Elevated Administrator Console)
```cmd
cd release\win32
VerifyRuntimeBoundaries.exe --probe
VerifyRuntimeBoundaries.exe
AuditMeasuredBootLog.exe --dump C:\temp\tcg_log.bin
LowLevelBootTools.exe --extract-all-keys .\nvram
ParseSmBios.exe --parse-smbios
WinVerifyTrust.exe C:\Windows\System32\kernel32.dll
DumpNtfsVolume.exe --volume \\.\C: --bytes 256
```

### On Linux (Run Directly from `release/`)
```bash
cd release
sha256sum -c SHA256SUMS.txt
./boottrust check-deps
./boottrust audit-nvram /usr/share/OVMF/OVMF_VARS_4M.ms.fd
./boottrust audit-fw inspect /usr/share/OVMF/OVMF_CODE_4M.secboot.fd
./boottrust init-certs
cp uefi/*.efi workspace/esp/
./boottrust enroll-vars --from-dir workspace/esp --reset-vars
./boottrust qemu
```

## License

GNU General Public License v3.0 — Copyright (c) 2026 Damian Andres Ulanowicz. See `../LICENSE` and `../THIRD_PARTY_NOTICES.md`.
