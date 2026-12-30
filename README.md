# BootTrust Toolkit

![BootTrust Toolkit](assets/BootTrust_Logo.jpg)

**Full-stack chain of trust:** Connects UEFI PKI, TPM 2.0 measured boot, and Windows VBS/HVCI in one reproducible security research lab.

BootTrust Toolkit is an end-to-end research laboratory and auditing toolkit for probing firmware-to-OS trust boundaries, Secure Boot enforcement, and Windows virtualization security. It pairs custom EDK2 UEFI Shell applications and Win32 runtime diagnostics with offline firmware auditors and a pre-wired QEMU/OVMF (`x86_64` & `AAVMF` ARM64) virtualization lab featuring `swtpm` TPM 2.0, SMM, Intel VT-d IOMMU, and Hyper-V/VBS CPU enlightenments.

Designed for both standalone assessments and controlled experimentation, it delivers SARIF/JSON reporting, offline NVRAM/FV/TCG analyzers, and pre-built binaries alongside a reproducible QEMU lab.

### Built for Security Researchers & Red/Purple Teams

Whether you are hunting for firmware persistence, testing Authenticode parser differentials, or validating platform hardening, the toolkit provides safe, deterministic primitives to explore and audit every link in the boot chain:

- **Offensive & Red-Team Primitives:**
  - **Persistence & Boot Hijacking:** Stage and detect rogue `BootNext` and `Driver####`/`DriverOrder` entries, evaluate Shim `MokList`/`SbatLevel` bypass boundaries, and test unsigned NVRAM write rejections against live firmware.
  - **Parser Differentials & Tampering:** Generate `CVE-2013-3900` `WIN_CERTIFICATE` overlay padding specimens, dual-signed PE revocation edge cases, `EFI_CERT_X509_SHA256` revocation-time boundaries, and corrupted Auth2 packets.
  - **Option ROM & Capsule Testing:** Inject custom PCI Option ROMs into QEMU with IOMMU enabled and test signed UEFI FMP capsule anti-rollback (`MonotonicCount`) and strict CMS verification.
- **Secure Boot PKI & NVRAM Posture:**
  - Craft and verify `EFI_VARIABLE_AUTHENTICATION_2` (`.auth`) updates (Replace `0x27` and Append `0x67`), replay physical motherboard NVRAM keys into QEMU, and audit firmware stores for `PKfail` test keys, weak RSA/SHA-1 cryptography, CA 2011-to-2023 migration gaps, and missing `dbx` revocations (`--json` / `--sarif`).
- **Measured Boot & OS Runtime Isolation:**
  - Diff multi-PCR TPM 2.0 event logs (`PCR 0, 2, 4, 7, 11`), inspect offline `_FVH`/FFS firmware volumes, and verify Windows VBS / VTL 1, HVCI (`W^X`), Credential Guard (`lsaiso.exe`), WDAC/BYOVD blocklists, ACPI `DMAR`, and BitLocker bindings—correlating firmware, WinPE, and live Windows telemetry in a single bundle.

### Zero-Dependency CLI Auditors

1. **No Virtual Machine or Heavy Build Stack Needed:**  
   You do not need to install EDK2, compile C++ code, or spin up QEMU/KVM just to audit a target. An analyst can copy an `OVMF_VARS.fd`, an SPI flash dump (`firmware.bin`), or a Windows telemetry bundle onto a standard Linux machine and immediately run `boottrust audit-nvram`, `boottrust audit-fw`, or `boottrust capsule` (or invoke `verify_signatures.sh`, `firmware_audit.sh`, and `capsule_lab.sh` directly).
2. **Uses Only Standard Built-in Tools (No `pip install` or External Packages):**  
   Python analyzers rely solely on the Python standard library (`struct`, `hashlib`, `json`, `uuid`) and standard system binaries (`openssl`, `bash`, `xxd`), while Win32 diagnostics are statically linked (`/MT`) with zero DLL dependencies. There are no fragile `requirements.txt` dependency trees or missing runtime libraries.

> **Research & Authorization Notice:** Use this lab exclusively inside isolated virtual environments or on hardware you are explicitly authorized to assess. Never enroll test `PK`/`KEK` keys or clear NVRAM databases on production machines—losing a production Platform Key (`PK`) private key is permanent without physical hardware reflashing.

---

## Unified CLI & Distro-Ready Packaging (`boottrust`)

BootTrust Toolkit ships clean, descriptive standalone scripts alongside a single, symlink-safe top-level CLI dispatcher (**`boottrust`**) engineered for standard Linux distribution packages (Debian, Kali Linux, BlackArch). Every CLI tool, script, UEFI application, and Win32 utility displays a curated ASCII/Unicode banner with the `BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)` legend (automatically suppressed under `--json`, `--sarif`, or `BTT_NO_BANNER=1`).

### CLI UX Comparison

| Standalone Script | Distro-Ready CLI Dispatcher (`boottrust`) | Purpose |
| :--- | :--- | :--- |
| `./setup_certs.sh` | `boottrust init-certs` | Generate host-only `PK`/`KEK`/`db` keys and public `.esl` files |
| `./run_qemu.sh --ms-keys` | `boottrust qemu --ms-keys` | Boot QEMU + OVMF/AAVMF UEFI Shell with TPM 2.0 & SMM |
| `./generate_auth_update.sh ...` | `boottrust sign-auth ...` | Build signed `EFI_VARIABLE_AUTHENTICATION_2` (`.auth`) updates |
| `./simulate_integrity_violation.sh ...` | `boottrust tamper ...` | Generate Auth2 corruptions, `CVE-2013-3900` padding, dual-sign & `dbt` cases |
| `./verify_signatures.sh audit-nvram ...` | `boottrust audit-nvram ...` | Offline NVRAM posture & `PKfail` / `dbx` auditor (`--json` / `--sarif`) |
| `./verify_signatures.sh pcr7-diff ...` | `boottrust pcr-diff ...` | Multi-PCR (`0,2,4,7,11`) TPM 2.0 Measured Boot diff |
| `./verify_signatures.sh correlate-telemetry ...` | `boottrust correlate ...` | Correlate NVRAM, TCG log, Win32 JSON & Windows Event Logs |
| `./enroll_ovmf_vars.sh ...` | `boottrust enroll-vars ...` | Offline EDK2/OVMF NVRAM writer (ESLs, `BootNext`, `Driver####`, MOK/SBAT) |
| `./firmware_audit.sh inspect ...` | `boottrust audit-fw inspect ...` | Static UEFI Firmware Volume (`_FVH`/FFS) inspector & diff |
| `./capsule_lab.sh verify ...` | `boottrust capsule verify ...` | UEFI FMP capsule builder, inspector, verifier & anti-rollback |
| `./labs/custom_key_iso_enforcement/run_lab.sh` | `boottrust lab custom_key_iso_enforcement [--live]` | Run guided purple-team exercises (`boottrust lab list`) |

### Distro Installation (`packaging/Makefile`)

`packaging/Makefile` installs read-only toolkit files under `$(PREFIX)/share/boottrust-toolkit/`, exposes a single clean binary symlink at `$(PREFIX)/bin/boottrust`, and installs Bash/Zsh tab-completion (`packaging/completions/`) and `boottrust(1)` (`packaging/boottrust.1`). When installed read-only, `boottrust` automatically preserves your current working directory for relative file paths and defaults `BTT_WORKSPACE` to `$PWD/workspace`:

```bash
# Install into /usr/local (or pass DESTDIR=... PREFIX=/usr for Debian/Kali/BlackArch packaging)
sudo make -f packaging/Makefile PREFIX=/usr/local install
make -f packaging/Makefile PREFIX=/usr/local check-layout

# Run from any engagement directory with relative paths and tab-completion
cd ~/assessment
boottrust audit-nvram ./OVMF_VARS.fd --json
boottrust audit-fw inspect ./firmware_dump.bin --json
boottrust lab list
```

---

## Architecture & Execution Phases

The toolkit separates platform verification across three distinct stages of the boot and runtime lifecycle:

![BootTrust Toolkit execution environments](assets/execution-phases.jpg)

1. **Pre-Boot Firmware (UEFI / OVMF / AAVMF)**  
   Executes native EDK2 `.efi` tools (`SecureManagerApp.efi`, `SignatureParserApp.efi`, `LabShimApp.efi`) directly from `FS0:` before any OS bootloader runs. This phase inspects Secure Boot state, enrolls or revokes keys, enforces fail-closed `MokList`/`SbatLevel` policies, inspects UEFI capsules, and audits boot/driver NVRAM variables. *(Full X.509/ASN.1 signature validation runs on the host via `boottrust verify` / `verify_signatures.sh`.)*
2. **Offline Windows Preinstallation Environment (WinPE)**  
   Injects Win32 diagnostic tools and a custom `winpeshl.ini` into `sources/boot.wim` (index 2). Elevated firmware and TPM 2.0 attestation checks run cleanly before `setup.exe` alters disk partitions.
3. **Live Windows OS & Host Correlation**  
   Audits runtime UEFI variable protections alongside Windows VBS / VTL 1, HVCI, Credential Guard (`lsaiso.exe`), WDAC/BYOVD blocklists, `EnableCertPaddingCheck`, ACPI `DMAR`, BitLocker PCR bindings, and live TCG Measured Boot logs. Results export as structured `--json` or `--sarif` reports for host-side correlation.

### Isolated Workspace Layout

All scripts respect the `BTT_WORKSPACE` environment variable (defaulting to `./workspace` when running in-tree, or `$PWD/workspace` for read-only system installs) and strictly isolate private host keys from files exposed to the guest VM. Generated directories (`workspace/`, `win32/build/`, `uefi/build/`, `tmp_iso_*`, `tmp_wim_mount/`, and downloaded ISOs) are excluded via `.gitignore`.

| Directory / File | Visibility | Purpose & Contents |
| :--- | :--- | :--- |
| `workspace/certs/` | **Host-only** (`0700`, keys `0600`) | Private keys (`PK.key`, `KEK.key`, `db.key`), public `.crt` files, `secondary/`, and `extracted/` |
| `workspace/ovmf/` | **Host-only** | Staged firmware `CODE.fd`, mutable `VARS.fd`, and SHA-256 `stamp` |
| `workspace/tpm/` | **Host-only** | Persistent `swtpm` TPM 2.0 state (`shell/` and `windows/`) |
| `workspace/logs/` | **Host-only** | Firmware and TPM debug logs (`ovmf_debug.log`, `swtpm_setup_*.log`) |
| `workspace/images/` | **Host-only** | Patched installation media (`windows_patched.iso`) and virtual disks (`.qcow2`) |
| `workspace/win32/` | **Host-only** | Compiled Win32 `.exe` binaries staged for WinPE injection |
| `workspace/.btt_env` | **Host-only** | Auto-generated environment profile created by `deploy_suite.sh` |
| `workspace/esp/` | **Guest-visible (`FS0:`)** | Public artifacts only: `*.esl`, `*.auth`, `*.efi`, `cert_fingerprint.bin`, `ms_winboot_signature.p7b` |

> **Safety Guardrail:** `boottrust qemu` (`run_qemu.sh`) mounts **only** `workspace/esp/` as the guest EFI System Partition (`FS0:` via QEMU `vvfat`). It aborts immediately if any `*.key`, `*.p12`, or `*.pfx` file is detected inside `workspace/esp/` or if the directory nears QEMU's ~400 MiB `vvfat` limit.

### Host Requirements

- **Hardware Virtualization:** Testing Windows VBS and HVCI inside QEMU requires Intel VT-x/VT-d or AMD SVM with Linux nested virtualization enabled (`/sys/module/kvm_intel/parameters/nested` or `kvm_amd` set to `Y` or `1`). On hosts without KVM, firmware and Secure Boot labs automatically fall back to QEMU TCG software emulation (`-cpu max`).
- **User Privileges:** Offline auditing, host PKI generation, payload signing, QEMU/OVMF/AAVMF, `swtpm`, and automated tests run without root privileges as long as `/dev/kvm` is accessible. Elevated privileges are only required when mounting raw ISOs, using FUSE `wimlib-imagex mountrw`, or making live Windows `SeSystemEnvironmentPrivilege` and raw-volume calls.

---

## Technical Background

### Bootloader & Startup Internals

On UEFI/GPT systems, Windows boots through a strict, sequential chain of trust:

![Windows UEFI boot chain of custody](assets/boot-chain.jpg)

1. **Firmware Initialization:** UEFI reads `BootOrder`, `BootNext`, `Boot####`, and `DriverOrder`/`Driver####` from NVRAM to locate early UEFI drivers and the target boot device.
2. **Windows Boot Manager (`bootmgfw.efi`):** Firmware loads `EFI\Microsoft\Boot\bootmgfw.efi` from the EFI System Partition (or `efi/boot/bootx64.efi` and `efi/microsoft/boot/cdboot.efi` on installation media).
3. **Boot Configuration Data (BCD):** Boot Manager parses the BCD registry hive (`Objects\*`). When `SecureBoot == 1`, it enforces integrity policies by ignoring unsigned boot drivers and insecure debug flags.
4. **Windows OS Loader (`winload.efi`):** Validates and loads boot-start drivers before transferring execution control to the Windows kernel (`ntoskrnl.exe`).

![Boot Manager security policy enforcement](assets/boot-manager-policy.jpg)

![EFI System Partition layout and access paths](assets/esp.jpg)

> **Safe Offline Testing:** The `--modify-timeout` flag edits a sibling copy of an offline BCD hive (`Objects\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\Elements\25000004`, 8-byte `REG_BINARY`) and never touches live system firmware.

### Secure Boot Databases, Signature Lists & Auth2 Packets

![Secure Boot Databases](assets/secure-boot-databases.jpg)

| Variable | UEFI Namespace GUID | Security Role |
| :--- | :--- | :--- |
| `PK` | `EFI_GLOBAL_VARIABLE` (`8BE4DF61-...`) | Platform Key root of trust. Enrolling `PK` transitions firmware from Setup Mode into User Mode. |
| `KEK` | `EFI_GLOBAL_VARIABLE` (`8BE4DF61-...`) | Key Exchange Key. Authorizes updates to `db`, `dbx`, and `dbt`. |
| `db` | `EFI_IMAGE_SECURITY_DATABASE_GUID` (`D719B2CB-...`) | Authorized Signature Database. Stores allowed signers (`EFI_CERT_X509`) and PE/COFF Authenticode hashes (`EFI_CERT_SHA256`). |
| `dbx` | `EFI_IMAGE_SECURITY_DATABASE_GUID` (`D719B2CB-...`) | Forbidden Signature Database. Blocks revoked PE/COFF hashes (`EFI_CERT_SHA256`), full certificates (`EFI_CERT_X509`), or `TBSCertificate` hashes paired with `TimeOfRevocation` (`EFI_CERT_X509_SHA256`). |
| `dbt` | `EFI_IMAGE_SECURITY_DATABASE_GUID` (`D719B2CB-...`) | Authorized TimeStamp Database (UEFI Spec §32.6.1). Stores trusted RFC 3161 Time Stamping Authority (TSA) X.509 certificates. |

![Signature Lists, Keys, and What Each Tool Is Reading](assets/signature-lists-keys.jpg)

#### How `.esl` and `.auth` Payloads Are Structured

- **Signature Lists (`.esl`):** An unsigned chain of `EFI_SIGNATURE_LIST` structures. Each starts with a 28-byte header (`SignatureType`, `SignatureListSize`, `SignatureHeaderSize`, `SignatureSize`), followed by entries prefixed with a 16-byte `SignatureOwner` GUID.
- **Authenticated Updates (`.auth`):** Wraps an `.esl` payload inside an `EFI_VARIABLE_AUTHENTICATION_2` envelope containing three sequential components:
  1. **Timestamp:** A 16-byte `EFI_TIME` structure (`--static` defaults to `2026-10-04 23:30:00 UTC`, or use `--dynamic [offset]`).
  2. **Detached Signature:** A `WIN_CERTIFICATE_UEFI_GUID` (`wRevision = 0x0200`, `wCertificateType = 0x0EF1`, `EFI_CERT_TYPE_PKCS7_GUID`) carrying bare detached DER `SignedData`.
  3. **Payload:** The raw `EFI_SIGNATURE_LIST` bytes.

![Authenticated packets and Auth2 structure](assets/authenticated-packets.jpg)

#### Signing Coverage & Write Modes

The PKCS#7 signature signs the concatenation of `VariableName (UTF-16LE, no NUL) || VendorGuid || Attributes (UINT32 LE) || EFI_TIME || ESL`:

- **Replace Mode (`0x27`, default):** Overwrites the entire variable. Requires a strictly newer `EFI_TIME` (`>`) than the internal firmware anti-replay timestamp (`AUTHENTICATED_VARIABLE_HEADER.TimeStamp`).
- **Append Mode (`0x67`, `--append`):** Sets `EFI_VARIABLE_APPEND_WRITE` (`0x40`) for `KEK`, `db`, or `dbx` (disallowed on `PK`). Preserves existing entries and accepts equal or newer (`>=`) timestamps.
- **Inspecting Anti-Replay Timestamps:** Standard UEFI runtime calls (`gRT->GetVariable()`) hide internal `AUTHENTICATED_VARIABLE_HEADER.TimeStamp` values. To inspect them directly, run `boottrust vars-timestamps workspace/ovmf/VARS.fd` on the host.

### Enrollment Order & Replaying Physical Keys

![Secure Boot enrollment order](assets/enrollment-order.jpg)

Always enroll **`db` first**, **`KEK` second**, and **`PK` last**—enrolling `PK` immediately locks firmware into User Mode (`SetupMode == 0`). Even while in Setup Mode, EDK2 `AuthVariableLib` requires an `EFI_VARIABLE_AUTHENTICATION_2` header:

- `SecureManagerApp.efi` Option `[1]` automatically wraps raw `.esl` payloads (`KEK`, `db`, `dbx`) in an empty-CertData Auth2 header.
- Enrolling `PK` requires a self-signed `.auth` packet via Option `[2]`.

#### Replaying Physical Motherboard Keys in QEMU

![Deploying physical motherboard keys into QEMU](assets/physical-keys-to-qemu.jpg)

Export a physical host's trust anchors using `LowLevelBootTools.exe --extract-all-keys .\nvram`, then choose one of two workflows:

- **Full Offline OEM Clone (No `PK.key` Required):** Run `boottrust enroll-vars --from-dir workspace/esp/oem_nvram --reset-vars` to inject `PK`, `KEK`, `db`, `dbx`, `dbt`, `SecureBootEnable=1`, and `CustomMode=0` directly into `workspace/ovmf/VARS.fd`.
- **In-Guest Setup Mode Enrollment:** Enroll OEM `KEK.esl`, `db.esl`, and `dbx.esl` using `SecureManagerApp.efi` Option `[1]`, then lock User Mode with a self-signed lab `PK.auth` via Option `[2]`.

### Image Loader Gates, Signing & Patched Media

![Image Loader Gates, Signing, and the Patched Media](assets/image-loader-gates-pipeline.jpg)

Per UEFI Spec §32.5.3, firmware evaluates `dbx` revocations strictly before `db` approvals across three sequential gates:

1. **Gate 1 — `dbx` Authenticode Hash:** Rejects any binary whose PE/COFF Authenticode SHA-256 hash appears in `dbx`, even if validly re-signed.
2. **Gate 2 — `dbx` Signer / TBS Hash:** Rejects any binary signed by a certificate revoked in `dbx` (`EFI_CERT_X509` or `EFI_CERT_X509_SHA256`).
3. **Gate 3 — `db` Allowlist:** Permits execution only if the binary's hash or a valid signer certificate matches an entry in `db`.

#### Windows Installation Media Patching Workflow

![Media, WinPE, and the order of the long path](assets/media-winpe-long-path.jpg)

1. **Extract & Stage:** Run `boottrust patch-iso --extract --patch` to back up a clean `tmp_iso_state/boot.wim.orig`, replace `bootx64.efi`/`cdboot.efi`, and inject `autounattend.xml` plus optional `--stage-auth` packets under `efi/boottrust/`.
2. **Inject WinPE Diagnostics (Optional):** Run `boottrust patch-winpe` to restore `boot.wim.orig`, inject Win32 diagnostic tools and `winpeshl.ini` into `boot.wim` index 2, and stage the `.efi` apps onto the ISO root.
3. **Rebuild ISO:** Run `boottrust patch-iso --rebuild` (automatically handles `install.wim` files larger than 4 GiB via UDF or `wimlib-imagex split`).
4. **Boot in QEMU:** Launch the patched image with `boottrust qemu-iso` (provisions a 64 GiB AHCI virtual disk by default).

![Windows Preinstallation Environment diagnostic injection](assets/winpe.jpg)

### Measured Boot & TPM 2.0

![Measured Boot and TPM](assets/measured-boot-tpm.jpg)

Each pre-OS stage hashes code and configuration data into TPM 2.0 Platform Configuration Registers (PCRs) and records an entry in the TCG event log:

- **PCR 0:** Core Root of Trust for Measurement (CRTM), firmware code, and early platform configuration.
- **PCR 2:** Extended PCI Option ROM code (`EV_EFI_BOOT_SERVICES_DRIVER`).
- **PCR 4:** Windows Boot Manager (`bootmgfw.efi`), OS Loader (`winload.efi`), and EFI applications (`EV_EFI_BOOT_SERVICES_APPLICATION`).
- **PCR 7:** Active Secure Boot policy (`EV_EFI_VARIABLE_DRIVER_CONFIG` = `0x80000001` covering `SecureBoot`, `PK`, `KEK`, `db`, `dbx`) and image signing authorities (`EV_EFI_VARIABLE_AUTHORITY` = `0x800000E0`). *Note: Rejected `SetVariable()` `.auth` writes do not extend PCR 7.*
- **PCR 11:** BitLocker and Virtualization-Based Security (VBS) boot measurements.

### QEMU, OVMF & Mutable NVRAM

![QEMU, OVMF, and the Mutable NVRAM Store](assets/qemu-ovmf-nvram.jpg)

The lab stages a matched `CODE` and `VARS` firmware pair (preferring 4 MiB builds, falling back to 2 MiB—never mixing sizes) under:

- `workspace/ovmf/CODE.fd` — Read-only pflash unit 0 (UEFI firmware executable code).
- `workspace/ovmf/VARS.fd` — Mutable pflash unit 1 (persistent NVRAM variable store), protected by a SHA-256 `stamp`.

Private signing keys remain isolated inside host-only `workspace/certs/`.

### Firmware Variable Enforcement vs. VBS, HVCI & Credential Guard

![Virtual Trust Levels](assets/vtl-architecture.jpg)

The toolkit explicitly separates and audits two distinct hardware/software trust boundaries:

1. **UEFI Authenticated Variable Enforcement (Firmware / SMM / `AuthVariableLib`):**  
   Raw, unsigned writes to `PK` via `SetFirmwareEnvironmentVariableW` are blocked directly by firmware SMM/variable services—even when Windows VBS is disabled.

![UEFI firmware variable protection independent of VBS](assets/nvram-vtl-isolation.jpg)

2. **Windows VBS / VTL 1, HVCI & Credential Guard (Hyper-V / EPT):**  
   When enabled, the Hyper-V hypervisor uses Second Level Address Translation (Extended Page Tables / EPT) to isolate `securekernel.exe`, kernel-mode Write-XOR-Execute (W^X) code integrity (HVCI), and LSA secrets (`lsaiso.exe`) inside Virtual Trust Level 1 (VTL 1).

![Credential Guard isolation of LSA secrets](assets/credential-guard.jpg)

![Hyper-V extended page table address translation](assets/ept-translation.jpg)

![HVCI write-xor-execute page policy](assets/hvci-wx.jpg)

> **Runtime Audit Scope:** Because HVCI W^X enforces page permissions on kernel-mode allocations, `VerifyRuntimeBoundaries.exe` performs non-destructive runtime checks rather than triggering live EPT faults. It queries live VBS/HVCI kernel flags, tests `OpenProcess(PROCESS_VM_READ)` isolation against `lsaiso.exe`, and audits WDAC/BYOVD blocklists, `EnableCertPaddingCheck`, ACPI `DMAR`, and BitLocker PCR policies.

![VerifyRuntimeBoundaries two-layer security audit](assets/vbs.jpg)

![What the Win32 Tools Are Actually Touching](assets/win32-tools-touching.jpg)

---

## Captured Live QEMU Outputs

Full, real QEMU virtualization transcripts (x86_64 OVMF 4M `secboot` + SMM + `swtpm` TPM 2.0, plus ARM64 `AAVMF` `virt`) are stored under [`docs/qemu_captures/`](docs/QEMU_CAPTURES.md). Selected live excerpts:

### Live OVMF `SecureManagerApp.efi` Option `[5]` Persistence & Shim Audit
*Full log: [`ovmf_secure_manager_and_signature_parser.txt`](docs/qemu_captures/ovmf_secure_manager_and_signature_parser.txt)*
```text
[+] BootTrust Toolkit SecureManagerApp
[*] SecureBoot = 0 (DISABLED) | SetupMode = 0 (USER MODE)
  PK   : 885 bytes, 1 list(s), 1 entry(ies)  (Platform Key)
  KEK  : 895 bytes, 1 list(s), 1 entry(ies)  (Key Exchange Key)
  db   : 895 bytes, 1 list(s), 1 entry(ies)  (Authorized Signature DB)

=== UEFI Boot / Driver / Shim Persistence Variable Audit ===
  [*] BootNext    : not set
  [*] BootOrder   : 4 entry(ies): 0000 0002 0003 0004
  [!] DriverOrder : 1 entry(ies): Driver0001
      -> Driver0001 : "BttLabDriver" (92 bytes)
  [*] MokList     : present (895 bytes)
  [*] SbatLevel   : present (32 bytes)
```

### Live OVMF + `swtpm` TPM 2.0 `LabShimApp.efi` SBAT Enforcement
*Full log: [`ovmf_shim_sbat_mok_enforcement.txt`](docs/qemu_captures/ovmf_shim_sbat_mok_enforcement.txt)*
```text
=== CASE 1 (REVOKED) (sbat_target.txt: btt.stage2,1) ===
[+] BootTrust Toolkit LabShimApp (3rd-Party CA / MOK / SBAT Enforcement)
[+] MokList present (895 bytes)
[+] SbatLevel policy loaded (32 bytes)
[*] Stage2 SBAT: target_gen=1 (found=1), policy_min_gen=2 (enforced=1)
[!] SBAT REVOCATION: btt.stage2 gen 1 < required 2 -> BTT_LABSHIM_SBAT_REVOKED

=== CASE 2 (ALLOWED) (sbat_target.txt: btt.stage2,2) ===
[+] BootTrust Toolkit LabShimApp (3rd-Party CA / MOK / SBAT Enforcement)
[+] MokList present (895 bytes)
[+] SbatLevel policy loaded (32 bytes)
[*] Stage2 SBAT: target_gen=2 (found=1), policy_min_gen=2 (enforced=1)
[+] SBAT + MokList checks passed -> BTT_LABSHIM_ALLOWED
```

### Live OVMF Auth2 Key Rotation, Anti-Replay & Tamper Rejection (Lab 09)
*Full log: [`ovmf_auth2_anti_replay_and_rotation.txt`](docs/qemu_captures/ovmf_auth2_anti_replay_and_rotation.txt)*
```text
BTT_AUTHSET_START
BTT_DUMP SecureBoot size=1 0x00000000 data=01
BTT_STATUS SET db db_t1.auth 0x00000000
BTT_STATUS APPEND db db_t2.auth 0x00000000
BTT_STATUS SET db db_t0.auth 0x800000000000001a
BTT_STATUS APPEND db db_bad.auth 0x800000000000001a
BTT_AUTHSET_DONE
[+] LIVE OVMF PROOF: T1 Replace=OK, T2 Append Rotation=OK, T0 Stale Replay=EFI_SECURITY_VIOLATION, Tampered PKCS#7=EFI_SECURITY_VIOLATION!
```

### Live ARM64 `qemu-system-aarch64` + `AAVMF` UEFI Shell Boot
*Full log: [`aarch64_aavmf_uefi_boot.txt`](docs/qemu_captures/aarch64_aavmf_uefi_boot.txt)*
```text
arch             aarch64    qemu-system-aarch64
firmware         on         /usr/share/AAVMF/AAVMF_CODE.fd + AAVMF_VARS.fd (4M)
kvm              off        aarch64 TCG cross-emulation

UEFI Interactive Shell v2.2
EDK II
UEFI v2.70 (EDK II, 0x00010000)
Mapping table
      FS0: Alias(s):HD0b:;BLK1:
          VenHw(837DCA9E-E874-4D82-B29A-23FE0E23D1E2,003E000A00000000)/HD(1,MBR,0xBE1AFDFA,0x3F,0xFBFC1)
```

---

## Toolset Reference

Every runnable shell script (and `boottrust`) supports `-h` / `--help` (exiting `0` with zero side effects), preserves caller working directories for relative file arguments, and returns a non-zero exit code on missing arguments or unrecognized flags.

### Host Automation, Auditing & Build Scripts

#### `boottrust` (Unified CLI Dispatcher)
Symlink-safe entrypoint wrapping all workflow scripts, offline auditors, and labs. Run `boottrust --help` or `boottrust --version`.

#### `deploy_suite.sh` (`boottrust deploy`)
Unified, idempotent, multi-platform environment deployer. Detects OS and package manager (`apt`, `dnf`, `pacman`, `zypper`, `brew`), privilege tier (`system`, rootless `userspace`, or `offline`), tool version quirks (`nasm >= 2.15`, `efitools`), build libraries (`gnu-efi`, `uuid.h`), firmware images (`OVMF`, `AAVMF`, `Shell.efi`), and virtualization capabilities (`KVM`, nested virtualization, `FUSE`). Tracks source SHA-256 stamps to skip redundant builds, verifies `release/SHA256SUMS.txt` before offline staging, preserves existing certificates unless `--init-certs --force-certs` is explicitly passed, emits clean stdout JSON under `--json`, and generates `workspace/.btt_env`.
```bash
boottrust deploy --check                          # Read-only environment readiness probe
boottrust deploy --dry-run --json                 # Machine-readable discovery and execution plan
boottrust deploy --mode offline --verify          # Verify and stage release/ binaries without network access
boottrust deploy --install --init-certs --verify  # Opt-in system package installation + full lab staging
boottrust deploy --uefi-only                      # Build EDK2 UEFI applications only (delegates to deploy_uefi_apps.sh)
```

#### `check_deps.sh` (`boottrust check-deps`)
Read-only dependency, version, library, and firmware validator across targeted workflow profiles (`core`, `audit`, `signing`, `qemu`, `aarch64`, `iso`, `edk2`, `win32`, `labs`, `all`). Guaranteed never to invoke `sudo`.
```bash
boottrust check-deps
boottrust check-deps --profile audit
boottrust check-deps --profile aarch64 --json
```

#### `download_windows_iso.sh` (`boottrust download-iso`)
Downloads a vanilla Windows 10 or Windows 11 evaluation ISO via `curl -fSL` from a direct HTTPS `--url`, automatically rejecting placeholder links and HTML landing pages.
```bash
boottrust download-iso --win11 --url https://your-mirror.example/Win11_Eval.iso
```

#### `setup_certs.sh` (`boottrust init-certs`)
Generates host-only RSA-2048 `PK`, `KEK`, and `db` keypairs inside `workspace/certs/` (`0600`) and packages their public `.esl` files into `workspace/esp/`. Refuses to overwrite existing keys unless `--force` is specified.
```bash
boottrust init-certs
boottrust init-certs --force
```

#### `run_qemu.sh` (`boottrust qemu`)
Launches QEMU with OVMF (or ARM64 `virt` + `AAVMF` with native `virtio-blk-device`/`virtio-gpu-pci` via `--arch aarch64`), mutable NVRAM, `swtpm` TPM 2.0, SMM, clean signal forwarding/cleanup on `SIGTERM`/`SIGINT`, and **only** `workspace/esp/` mounted as `FS0:`. Defaults to Setup Mode (`--empty-keys`) and includes a strictly read-only `--dry-run` option.
- **Platform & Security:** `--ms-keys`, `--reset-vars`, `--no-tpm`, `--tpm-tis`, `--no-smm`, `--vbs auto|on|off`, `--nested`, `--iommu`, `--fw-protections`
- **Hardware & Firmware:** `--arch x86_64|aarch64`, `--option-rom <file.rom>`, `--fw-cfg`, `--smbios-profile`, `--acpitable`, `--boot`, `--extra-drive`
- **Debugging & Consoles:** `--debugcon`, `--gdb` (bound strictly to `127.0.0.1`), `--nographic`, `--serial-log`, `--qmp`, `--monitor`
```bash
boottrust qemu
boottrust qemu --ms-keys --reset-vars
boottrust qemu --option-rom lab.rom --iommu --dry-run
boottrust qemu --arch aarch64 --nographic --dry-run
```

#### `generate_auth_update.sh` (`boottrust sign-auth`)
Builds signed `EFI_VARIABLE_AUTHENTICATION_2` (`.auth`) update packets for `PK`, `KEK`, `db`, or `dbx` from `.esl` blobs, PE/COFF binaries (Authenticode SHA-256), X.509 certificates (`EFI_CERT_X509` or `--cert-hash` `EFI_CERT_X509_SHA256` for `dbx`), or raw 32-byte digests. Supports Replace (`0x27`) or `--append` (`0x67`) modes with `--static` or `--dynamic [offset]` timestamps.
```bash
boottrust sign-auth workspace/esp/PK.esl PK --static
boottrust sign-auth workspace/esp/winboot.efi dbx --append --dynamic
boottrust sign-auth workspace/certs/db.crt dbx --cert-hash --append --static
```

#### `extract_ms_certs.sh` (`boottrust extract-sig`)
Non-destructively extracts the embedded Authenticode PKCS#7 certificate table (`ms_winboot_signature.p7b`) from a signed bootloader using `sbattach --detach`.
```bash
boottrust extract-sig workspace/esp/winboot.efi
```

#### `sign_custom_winboot.sh` (`boottrust sign-pe`)
Copies a target bootloader, cleanly strips all existing signatures (supporting unsigned, single-signed, and dual-signed PEs), and signs the copy with the lab `db` key via `pesign` into `workspace/esp/winboot_signed.efi`.
```bash
boottrust sign-pe workspace/esp/winboot.efi
```

#### `hash_cert_for_nvram.sh` (`boottrust hash`)
Computes UEFI-compliant 32-byte SHA-256 digests:
- **Binaries (`.efi`, `.exe`, `.dll`):** PE/COFF Authenticode SHA-256 hash.
- **Certificates (PEM/DER):** `SHA-256(TBSCertificate)` alongside a `dbx`-ready `EFI_CERT_X509_SHA256` `.esl` file.
- **Signature Lists (`.esl`):** Header-aware individual entry hashes.
```bash
boottrust hash workspace/esp/winboot.efi
boottrust hash workspace/certs/db.crt
```

#### `extract_certs_to_esl.sh` (`boottrust extract-esl`)
Unwraps a detached `.p7b` signature container, splits every X.509 certificate in the chain, and packages them into `extracted_ms_db.crt` and `extracted_ms_db.esl`.
```bash
boottrust extract-esl workspace/certs/extracted/ms_winboot_signature.p7b
```

#### `cosign_application.sh` (`boottrust cosign`)
Appends a second independent Authenticode signature (`workspace/certs/secondary/vendor2.{crt,key}`) to an already-signed `.efi` binary using `pesign -s`, preserving the primary signature.
```bash
boottrust cosign workspace/esp/winboot_signed.efi workspace/esp/winboot_cosigned.efi
```

#### `sign_db_with_kek.sh` (`boottrust sign-db`)
Wraps an existing `.esl` file inside a KEK-signed `.auth` envelope targeting `db` or `dbx` (`--append`, `--static` / `--dynamic [offset]`, `--out PATH`).
```bash
boottrust sign-db workspace/esp/db.esl db --append
```

#### `simulate_integrity_violation.sh` (`boottrust tamper`)
Generates deterministic tampering and Authenticode parser-differential test cases:
- **Corrupted Auth2 (`--region pkcs7|payload`, default):** Clones a valid `.auth` file and flips 4 bytes in either the PKCS#7 signature or the `.esl` payload.
- **Overlay Padding (`--mode pe-overlay-pad`):** Appends aligned padding inside `WIN_CERTIFICATE` without altering the PE Authenticode SHA-256 digest (`CVE-2013-3900` differential probe).
- **Co-Signed Revocation (`--mode dual-sign-revoked`):** Produces a dual-signed PE alongside a KEK-signed `dbx` revocation packet targeting the secondary signer (`vendor2.crt`).
- **Timestamp Boundary (`--mode dbt-revocation-boundary`):** Builds an `EFI_CERT_X509_SHA256` `dbx` `.esl` with a custom `TimeOfRevocation`.
```bash
boottrust tamper workspace/esp/update_target_db.auth workspace/esp/bad.auth --region pkcs7
boottrust tamper --mode pe-overlay-pad --pe signed.efi --out padded.efi --pad-bytes 64
boottrust tamper --mode dual-sign-revoked --pe app.efi --out ./dual_case
boottrust tamper --mode dbt-revocation-boundary --cert workspace/certs/db.crt --out dbt_rev.esl --revocation-time 2026-06-15
```

#### `extract_and_patch_iso.sh` (`boottrust patch-iso`)
Idempotently unpacks a Windows ISO (`chmod -R u+w`), patches the UEFI bootloader, `autounattend.xml`, and optional `--stage-auth` `.auth` packets (`efi/boottrust/`), and rebuilds an El Torito UEFI (+ optional BIOS) ISO at `workspace/images/windows_patched.iso`. Supports `--extract`, `--patch`, `--rebuild`, `--all`, `--clean`, `--force`, `--efi-eltorito`, `--split-wim`, and `--iso9660-max-file`.
```bash
boottrust patch-iso --extract --patch --stage-auth auto
boottrust patch-iso --rebuild
```

#### `run_patched_iso_qemu.sh` (`boottrust qemu-iso`)
Boots the patched Windows ISO using a persistent 64 GiB AHCI (`ide-hd`) qcow2 virtual disk (`workspace/images/windows_virtual_disk.qcow2`), or `virtio-blk-device` + `virtio-scsi-device` CD-ROM + `virtio-gpu-pci` under `--arch aarch64`. Inherits all `scripts/qemu_common.sh` flags, including `--virtio-disk`, `--virtio-iso`, `--option-rom`, `--arch`, and `--dry-run`.
```bash
boottrust qemu-iso workspace/images/windows_patched.iso --memory 4096 --smp 4
```

#### `patch_winpe_image.sh` (`boottrust patch-winpe`)
Restores a clean `boot.wim.orig`, mounts `sources/boot.wim` (index 2) via `wimlib-imagex`, injects `VerifyRuntimeBoundaries.exe`, `AuditMeasuredBootLog.exe`, and `winpeshl.ini` (falling back to `release/win32/` if `workspace/win32/` is empty), and stages `SecureManagerApp.efi`, `SignatureParserApp.efi`, and `LabShimApp.efi` onto the ISO root.
```bash
boottrust patch-winpe tmp_iso_extract
```

#### `compile_win32_diagnostics.sh` (`boottrust build-win32`) & `build_win32.ps1`
Compiles all six Win32 C++17 diagnostic utilities into `workspace/win32/`:
- **Linux Cross-Compile (`compile_win32_diagnostics.sh`):** Uses `x86_64-w64-mingw32-g++ -std=c++17 -O2 -static -Wall -Wextra -municode`.
- **Native Windows (`build_win32.ps1`):** Builds with MSVC (`/std:c++17 /EHsc /MT /O2 /W3`) or MinGW `g++.exe`.
```bash
boottrust build-win32                      # Linux cross-compile
```
```powershell
.\build_win32.ps1 -CheckOnly               # Windows MSVC / MinGW probe
.\build_win32.ps1                          # Windows compile -> win32\build\ & workspace\win32\
```

#### `deploy_uefi_apps.sh` (`boottrust build-uefi`) & `build_uefi.sh`
Compiles all three EDK2 UEFI applications (`SecureManagerApp.efi`, `SignatureParserApp.efi`, `LabShimApp.efi`) into `uefi/build/` and `workspace/esp/` by registering them under an explicit `[Components]` block in `MdeModulePkg.dsc`. `build_uefi.sh` also checks dependencies (`--check-only`, opt-in `--install-deps`), clones EDK2 if missing, and builds `BaseTools`.
```bash
./build_uefi.sh --check-only
EDK2_ROOT=$HOME/src/edk2 BUILD_TARGET=RELEASE boottrust build-uefi
```

#### `verify_signatures.sh` (`boottrust verify` / `audit-nvram` / `diff-audit` / `tcg-log` / `pcr-diff` / `vars-timestamps` / `correlate`)
Host-side cryptographic verifier (enforcing strict `-nointern` signer matching in `auth` and `cms`), NVRAM posture auditor, multi-PCR TCG log analyzer, and cross-layer purple-team telemetry correlator:
```bash
boottrust verify p7b          workspace/certs/extracted/ms_winboot_signature.p7b
boottrust verify x509         workspace/certs/db.crt
boottrust verify esl          workspace/esp/db.esl
boottrust verify cms          sig.pkcs7 tbs.bin workspace/certs/KEK.crt
boottrust verify auth         workspace/esp/update_target_db.auth db workspace/certs/KEK.crt --append
boottrust vars-timestamps     workspace/ovmf/VARS.fd [--all] [--json]
boottrust tcg-log             tcg_log.bin [--json]
boottrust pcr-diff            before.bin after.bin [--pcrs 0,2,4,7,11] [--json]
boottrust audit-nvram         nvram_or_VARS.fd [--ref-dbx dbxupdate.bin] [--json|--sarif]
boottrust diff-audit          baseline.json current.json [--json] [--fail-on-regression]
boottrust correlate           ./btt_telemetry_bundle [--json]
```
- **About `audit-nvram`:** Analyzes an NVRAM dump directory (`.esl` or `.auth`), single ESL/Auth file, or `OVMF_VARS.fd` flash store directly, assigns a security posture score (`0–100`, Grade `A–F`), and flags `PKfail` test keys (`DO NOT TRUST` / test CNs), RSA keys under 2048 bits, SHA-1 signatures, expired certificates, 3rd-party `Microsoft Corporation UEFI CA 2011` exposure, incomplete CA 2023 transitions, relaxed `AuditMode`/`CustomMode` states, empty or stale production `dbx` stores (`< 200` revocations alongside Microsoft CAs), and missing `dbx` revocations against `--ref-dbx` or `profiles/dbx_cve_catalog.json`.

#### `enroll_ovmf_vars.sh` (`boottrust enroll-vars`)
Offline EDK2/OVMF NVRAM writer (`scripts/lib/ovmf_vars.py`). Injects validated `.esl` files (`PK`, `KEK`, `db`, `dbx`, `dbt`) without requiring OEM `PK.key`, supports `--static` and `--dynamic` timestamps, and optionally configures UEFI 2.7+ modes (`--audit-mode`, `--deployed-mode`), boot/driver persistence entries (`--boot-next`, `--driver-entry "Desc::\EFI\path\drv.efi"`), and Shim policies (`--mok-list`, `--sbat-level`).
```bash
boottrust enroll-vars --from-dir workspace/esp --reset-vars
boottrust enroll-vars --from-dir workspace/esp --boot-next 0x0001 --driver-entry 'LabDrv::\EFI\lab\drv.efi' --reset-vars
boottrust enroll-vars --from-dir workspace/esp --mok-list workspace/esp/db.esl --sbat-level 'sbat,1,2024010900\nbtt.stage2,2\n' --reset-vars
```

#### `firmware_audit.sh` (`boottrust audit-fw`)
Offline static UEFI Firmware Volume (`_FVH` / FFS) auditor (`scripts/lib/firmware_audit.py`) with UEFI PI Spec header-checksum and Revision 2 validation. Enumerates firmware volumes, FFS drivers/modules, and embedded variable stores, and compares two firmware images (`OVMF_CODE.fd`, `AAVMF_CODE.fd`, or authorized SPI dumps).
```bash
boottrust audit-fw inspect /usr/share/OVMF/OVMF_CODE_4M.secboot.fd [--json]
boottrust audit-fw diff    before.fd after.fd [--json]
```

#### `capsule_lab.sh` (`boottrust capsule`)
UEFI Firmware Management Protocol (FMP) signed capsule builder, inspector, strict CMS verifier (`-nointern`), and `MonotonicCount` anti-rollback tester (`scripts/lib/capsule_builder.py`).
```bash
boottrust capsule build   --payload fw.bin --cert PK.crt --key PK.key --version 2 --out cap_v2.bin
boottrust capsule inspect cap_v2.bin [--json]
boottrust capsule verify  cap_v2.bin --cert PK.crt --min-version 2 [--json]
```

#### `scripts/collect_windows_telemetry.ps1`
Read-only elevated PowerShell collector that runs the Win32 diagnostics in `--json` mode, dumps live NVRAM databases and raw `tcg_log.bin`, and exports `Microsoft-Windows-TPM-WMI` (IDs `1033, 1795, 1796, 1799`), `CodeIntegrity/Operational` (`3076, 3077, 3089, 3099`), and BitLocker event logs into a bundle ready for `boottrust correlate`.
```powershell
.\scripts\collect_windows_telemetry.ps1 -OutDir C:\temp\btt_bundle
```

---

### Native UEFI / EDK2 Applications (`uefi/`)

#### `SecureManagerApp.efi` (`uefi/SecureManagerApp/`)
Interactive UEFI Shell Secure Boot manager executed from `FS0:`. Displays current `SecureBoot`, `SetupMode`, and UEFI 2.7+ `AuditMode`/`DeployedMode` states alongside enrolled entry counts for `PK`, `KEK`, `db`, `dbx`, and `dbt`:
- **`[1]` Setup Mode `.esl` Enrollment:** Enrolls `KEK`, `db`, or `dbx` payloads using an automatic empty-CertData Auth2 header.
- **`[2]` Signed `.auth` Updates:** Applies authenticated updates to `PK`, `KEK`, `db`, or `dbx` in Replace (`0x27`) or Append (`0x67`) mode.
- **`[3]` Setup Mode `dbx` Blacklist:** Adds DER certificates or 32-byte Authenticode SHA-256 hashes directly to `dbx`.
- **`[4]` Setup Mode Database Wipe:** Clears enrolled databases with per-variable status reporting.
- **`[5]` Persistence & Shim Audit:** Inspects `BootOrder`, `BootNext`, `DriverOrder` (decoding `Driver####` UTF-16LE descriptions), `MokList`, and `SbatLevel`.
- **`[6]` UEFI 2.7+ State Transitions:** Tests transitions between `AuditMode` and `DeployedMode`.

#### `SignatureParserApp.efi` (`uefi/SignatureParserApp/`)
Renders the three-gate Image Loader evaluation diagram and interactively parses `.auth`, `.esl` (`EFI_CERT_X509`, `EFI_CERT_SHA256`, `EFI_CERT_X509_SHA256`), `.cer`/`.crt`, `.p7b`, and UEFI FMP `.cap` files on `FS0:` (including `efi\boottrust\`).

![Image Loader Gates](assets/image-loader-gates-flowchart.jpg)

#### `LabShimApp.efi` (`uefi/LabShimApp/`)
Self-contained UEFI Shim simulator that reads `MokList` and dynamically allocates `SbatLevel` (up to 64 KiB) under `SHIM_LOCK_GUID` (`605dab50-...`) to evaluate second-stage SBAT component generations offline in OVMF with fail-closed policy enforcement and UTF-16LE/ASCII metadata support (`BTT_LABSHIM_SBAT_REVOKED`, `BTT_LABSHIM_MOK_MISSING`, or `BTT_LABSHIM_ALLOWED`).

---

### Native Win32 Diagnostic Tools (`win32/`)

All Win32 utilities support `--help` (`-h`, `/?`, exit `0`), `--probe` (detects firmware type and TPM 2.0/1.2 presence), and `--json` (structured output via `win32/JsonOutput.h`).

#### `VerifyRuntimeBoundaries.exe`
Audits three independent security layers without conflating firmware and OS protections:
1. **UEFI Secure Boot:** Checks `SecureBoot`, `SetupMode`, `AuditMode`, and `DeployedMode`, reads `db`, verifies unsigned `PK` write rejection, and optionally contrasts vendor-variable behavior (`--test-unauth-var`).
2. **Windows VBS / VTL 1, HVCI & Credential Guard:** Queries `NtQuerySystemInformation` (classes `165` & `103`) and `DeviceGuard` policies, and runs a live `OpenProcess(PROCESS_VM_READ)` isolation test against `lsaiso.exe`.
3. **Defense-in-Depth Posture:** Audits WDAC policies (`SiPolicy.p7b` / `.cip`), the BYOVD blocklist (`VulnerableDriverBlocklistEnable`), `EnableCertPaddingCheck` (`CVE-2013-3900`), ACPI `DMAR` / Kernel DMA Protection, and BitLocker FVE PCR bindings.
```cmd
VerifyRuntimeBoundaries.exe
VerifyRuntimeBoundaries.exe --test-unauth-var --json
```

#### `LowLevelBootTools.exe`
Elevated inspector for the EFI System Partition (`\\?\GLOBALROOT\SystemPartition\`), PE headers + `WinVerifyTrust`, detached `.p7b` extraction, offline BCD hives (`offreg.dll`), Secure Boot NVRAM variables (`PK`, `KEK`, `db`, `dbx`, `dbt`), `.esl` parsing, and boot-persistence surfaces:
```cmd
LowLevelBootTools.exe --extract-all-keys .\nvram --json
LowLevelBootTools.exe --audit-boot-vars --json
LowLevelBootTools.exe --scan-esp --json
LowLevelBootTools.exe --audit-bcd .\BCD --json
LowLevelBootTools.exe --parse-boot-file --json
LowLevelBootTools.exe --modify-timeout 5 .\BCD
```

#### `AuditMeasuredBootLog.exe`
Reads the live TBS TCG event log (or an offline capture via `--file`), optionally exports the raw binary log (`--dump <out.bin>`), and decodes TPM 2.0 crypto-agile (`Spec ID Event03` / `TCG_PCR_EVENT2`) and legacy SHA-1 (`TCG_PCR_EVENT`) entries across PCRs `0, 4, 7, 11` (or `--all`).
```cmd
AuditMeasuredBootLog.exe --dump C:\temp\tcg_log.bin --json
AuditMeasuredBootLog.exe --file C:\temp\tcg_log.bin --all
```

#### `ParseSmBios.exe`
Bounds-checked SMBIOS table decoder supporting Type `0` (BIOS), Type `1` (System + DMTF 2.6+ mixed-endian UUID), Type `2` (Baseboard), and Type `3` (Chassis).
```cmd
ParseSmBios.exe --parse-smbios --json
```

#### `WinVerifyTrust.exe`
Standalone PE Authenticode signature verifier returning exit code `0` if and only if validation returns `ERROR_SUCCESS` (`1` otherwise).
```cmd
WinVerifyTrust.exe C:\Windows\System32\kernel32.dll --json
```

#### `DumpNtfsVolume.exe`
Opens a raw NTFS volume (e.g., `\\.\C:`), queries `FSCTL_GET_NTFS_VOLUME_DATA`, performs a sector-aligned read of `$MFT` record 0, and validates its `FILE` (`46 49 4C 45`) signature.
```cmd
DumpNtfsVolume.exe --volume \\.\C: --bytes 256 --json
```

---

### Configuration Manifests & Reference Profiles

- **`autounattend.xml`:** Unattended Windows Setup answer file configuring setup-only hardware-floor overrides (`LabConfig`) alongside post-install `DeviceGuard` VBS/HVCI and `LsaCfgFlags=2` (Credential Guard without UEFI lock).
- **`winpeshl.ini`:** WinPE shell configuration (`;` comments) that executes `VerifyRuntimeBoundaries.exe` and `AuditMeasuredBootLog.exe` before `setup.exe` starts.
- **`MdeModulePkg.dsc`:** Reference EDK2 `[Components]` block registering all three UEFI Shell applications.
- **`profiles/smbios_lab.conf`:** Sample `-smbios` configuration profile consumed by `boottrust qemu --smbios-profile`.
- **`profiles/dbx_cve_catalog.json`:** Offline posture catalog (`PKfail` subject patterns, Microsoft 2011/2023 CA identifiers, and pluggable CVE `dbx` hash indicators) used by `boottrust audit-nvram`.

---

## Guided Purple-Team Labs

Before starting a lab, verify host readiness and stage the workspace idempotently:
```bash
boottrust deploy --check
boottrust deploy --verify
```

All ten labs under [`labs/`](labs/README.md) include a step-by-step `README.md` and an isolated `run_lab.sh` runner that executes inside temporary directories so your active `workspace/` remains untouched:

| Lab | MITRE ATT&CK | Scenario & Validation | Runner Command |
| :--- | :--- | :--- | :--- |
| [Custom-Key ISO Enforcement](labs/custom_key_iso_enforcement/README.md) | `T1542.003`, `T1553.006` | Builds a foreign-signed El Torito ISO, re-signs it with lab `db` (`sign_custom_winboot.sh` + `extract_and_patch_iso.sh`), enrolls custom `PK`/`KEK`/`db` (`enroll_ovmf_vars.sh`), and (`--live`) proves OVMF blocks the foreign ISO (`Security Violation`) while booting the custom-signed ISO under `SecureBoot=1`. | `boottrust lab custom_key_iso_enforcement [--live]` |
| [Bootloader Rollback & `dbx` Remediation](labs/bootloader_rollback_and_dbx/README.md) | `T1542.003` | Signs `v1_vuln.efi` and `v2_patched.efi` with the same `db` key, appends `v1`'s Authenticode SHA-256 to `dbx` (`generate_auth_update.sh --append`), checks `diff-audit`, and (`--live`) proves OVMF blocks `v1` while allowing `v2`. | `boottrust lab bootloader_rollback_and_dbx [--live]` |
| [NVRAM Posture & PKfail Audit](labs/nvram_posture_and_pkfail_audit/README.md) | `T1542.001`, `T1553.006` | Constructs a vulnerable NVRAM image (`DO NOT TRUST` test PK, RSA-1024/SHA-1 KEK, exposed CA 2011, empty `dbx`), exports JSON & SARIF v2.1.0 findings, and compares against a hardened baseline via `diff-audit --fail-on-regression`. | `boottrust lab nvram_posture_and_pkfail_audit` |
| [`BootNext` & `Driver####` Persistence](labs/bootnext_and_driver_persistence/README.md) | `T1542.001`, `T1542.003` | Stages `BootNext` (`0x0001`) and `Driver0001`/`DriverOrder` (`EFI_LOAD_OPTION`) into `OVMF_VARS.fd` (`enroll_ovmf_vars.sh`), then verifies detection via `boottrust vars-timestamps --all --json` and `SecureManagerApp.efi` Option `[5]`. | `boottrust lab bootnext_and_driver_persistence` |
| [3rd-Party CA / Shim + MOK + SBAT](labs/shim_sbat_mok_chain/README.md) | `T1542.003`, `T1553.006` | Enrolls `MokList` + `SbatLevel` (`btt.stage2,2`), signs `LabShimApp.efi`, and (`--live`) verifies OVMF revokes `btt.stage2,1` (`BTT_LABSHIM_SBAT_REVOKED`) while permitting `btt.stage2,2` (`BTT_LABSHIM_ALLOWED`). | `boottrust lab shim_sbat_mok_chain [--live]` |
| [PCI Option ROM & DMA Guard](labs/option_rom_and_dma_guard/README.md) | `T1542.001`, `T1200` | Generates a 512-byte PCI Option ROM specimen, validates `boottrust qemu --option-rom --iommu --dry-run`, and demonstrates multi-PCR (`--pcrs 2,7`) Option ROM measurement diffing. | `boottrust lab option_rom_and_dma_guard` |
| [Authenticode Parser Differentials](labs/authenticode_parser_differentials/README.md) | `T1553.002`, `T1553.006` | Generates and validates `CVE-2013-3900` `WIN_CERTIFICATE` overlay padding, dual-signed PE + secondary-signer `dbx` revocation, and `EFI_CERT_X509_SHA256` `TimeOfRevocation` boundary test cases via `boottrust tamper`. | `boottrust lab authenticode_parser_differentials` |
| [UEFI 2.7+ Modes, Firmware Audit & Capsules](labs/audit_deployed_modes_and_capsules/README.md) | `T1542.001`, `T1562.001` | Exercises `AuditMode`/`DeployedMode` staging (`enroll_ovmf_vars.sh` + `audit-nvram`), static `_FVH`/FFS firmware auditing (`firmware_audit.sh`), and UEFI FMP capsule signing, tamper rejection, and `MonotonicCount` anti-rollback (`capsule_lab.sh`). | `boottrust lab audit_deployed_modes_and_capsules` |
| [Auth2 Anti-Replay, Key Rotation & Tamper Forensics](labs/auth2_anti_replay_and_key_rotation/README.md) | `T1542.001`, `T1562.001` | Crafts `T1` Replace, `T2` Append rotation, stale `T0 < T1` replay, and PKCS#7/payload tamper packets, validates strict `-nointern` rejection and hidden NVRAM timestamps, and (`--live`) proves OVMF enforces anti-replay (`EFI_SECURITY_VIOLATION`). | `boottrust lab auth2_anti_replay_and_key_rotation [--live]` |
| [Cross-Layer Telemetry Correlation & Regression Gating](labs/cross_layer_telemetry_correlation/README.md) | `T1542.003`, `T1562.001` | Correlates NVRAM dumps, multi-PCR (`0,2,4,7,11`) TCG logs, Win32 runtime JSON, `BootNext`/ESP scans, and Windows Event Logs to detect `CROSS_LAYER_SECUREBOOT_DRIFT` and verify CI `diff-audit --fail-on-regression` gates. | `boottrust lab cross_layer_telemetry_correlation` |

---

## Pre-Built Release Bundle (`release/`)

The `release/` directory ships a self-contained runnable bundle so you can evaluate the toolkit without compiling UEFI or Win32 binaries from source:

- **`release/boottrust`:** Unified distro-ready CLI dispatcher ready to run directly from `release/`.
- **`release/win32/*.exe`:** All six x64 Release Win32 diagnostic tools compiled on Windows with MSVC (`/O2 /MT` static CRT—zero external Visual C++ Redistributable DLL dependencies for WinPE). To rebuild after editing `win32/*.cpp`, run `.\build_win32.ps1` on Windows and copy `win32\build\*.exe` into `release\win32\`.
- **`release/uefi/*.efi`:** All three x64 Release EDK2 UEFI applications (`SecureManagerApp.efi`, `SignatureParserApp.efi`, `LabShimApp.efi`) built against TianoCore EDK2 (`GCC5`, `RELEASE`) and verified live in QEMU + OVMF.
- **`release/*.sh`, `release/scripts/`, `release/profiles/`, `release/autounattend.xml`, `release/winpeshl.ini`:** Complete host scripts, Python libraries, reference catalogs, and Windows manifests ready to run directly from `release/` (`patch_winpe_image.sh` automatically falls back to `release/win32/*.exe` and `release/uefi/*.efi` when `workspace/` is empty).
- **`release/SHA256SUMS.txt`:** SHA-256 checksum manifest for every binary, library, profile, and script in `release/`. Verify integrity with:
  ```bash
  (cd release && sha256sum -c SHA256SUMS.txt)
  ```

---

## License

This project is licensed under the [MIT License](LICENSE).

Copyright (c) 2026 **Damian Andres Ulanowicz**.

Third-party components and host tools retain their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
