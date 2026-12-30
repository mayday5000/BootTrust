# Diagram sources (Mermaid)

Text sources for the visual diagrams in this suite. Paste any block into a Mermaid renderer (GitHub, mermaid.live, VS Code Mermaid preview) to regenerate the diagrams.

## 01-boot-chain

```mermaid
flowchart LR
    FW[UEFI Firmware] --> BM[Windows Boot Manager<br/>bootmgfw.efi]
    BM --> BCD[Boot Configuration Data<br/>BCD]
    BCD --> OL[Windows OS Loader<br/>winload.efi]
    OL --> NT[ntoskrnl.exe]
    BM -.-> ESP[EFI System Partition<br/>FAT32]
```

## 02-execution-phases

```mermaid
flowchart TB
    subgraph Host
        S[Host scripts<br/>certs host-only, esp/ public]
    end
    subgraph QEMU
        O[OVMF shell<br/>FS0: = workspace/esp/]
        A[SecureManagerApp.efi<br/>SignatureParserApp.efi]
    end
    subgraph WinPE
        W[WinPE cmd.exe<br/>VerifyRuntimeBoundaries<br/>AuditMeasuredBootLog]
    end
    subgraph Windows
        D[Full Windows<br/>Secure Boot + TPM 2.0 + VBS/HVCI]
    end
    S --> O --> A
    S --> W --> D
```

## 03-enrollment-order

```mermaid
flowchart LR
    SM[Setup Mode<br/>empty-Auth2 .esl for db/KEK]
    DB[1 Enroll db]
    KEK[2 Enroll KEK]
    PK[3 Enroll PK<br/>self-signed .auth]
    UM[User Mode<br/>signed .auth required]
    SM --> DB --> KEK --> PK --> UM
```

## 04-vtl-architecture

```mermaid
flowchart TB
    subgraph VTL0[VTL 0 — Normal Windows]
        U[user mode]
        K[ntoskrnl.exe]
    end
    subgraph VTL1[VTL 1 — Secure Kernel]
        SK[securekernel.exe]
        CI[HVCI Code Integrity]
        CG[Credential Guard]
    end
    HV[Hyper-V / EPT]
    VTL0 -->|VMCALL| VTL1
    HV --- VTL0
    HV --- VTL1
```

## 05-physical-keys-to-qemu

```mermaid
flowchart LR
    H[Physical Windows host]
    E[LowLevelBootTools.exe<br/>--extract-all-keys]
    F[PK.esl KEK.esl db.esl dbx.esl]
    W[workspace/esp/oem_nvram/]
    OFF[Path A: enroll_ovmf_vars.sh<br/>offline OVMF_VARS.fd incl. PK.esl]
    IN[Path B: run_qemu.sh Setup Mode<br/>SecureManagerApp Opt 1 KEK/db/dbx + Opt 2 lab PK.auth]
    Q[QEMU + OVMF User Mode<br/>SecureBoot=1 SetupMode=0]
    H --> E --> F --> W
    W --> OFF --> Q
    W --> IN --> Q
```

## 06-boot-manager-policy

```mermaid
flowchart TB
    BM[Boot Manager]
    SB{SecureBoot == 1?}
    SM{SetupMode?}
    POL[Force integrity policy<br/>unsigned drivers blocked<br/>BCD debug flags ignored]
    BM --> SB
    SB -->|yes| POL
    SB -->|no| OK[honor BCD flags]
    POL --> SM
```

## 07-nvram-vtl-isolation

```mermaid
flowchart LR
    APP[VerifyRuntimeBoundaries.exe<br/>Elevated User Mode]
    NT[ntoskrnl.exe<br/>SetFirmwareEnvironmentVariableW]
    FW[UEFI Firmware Variable Driver<br/>SMM / OVMF AuthVariableLib]
    NV[NVRAM Variable Store<br/>PK / KEK / db / dbx / dbt]
    APP --> NT --> FW --> NV
    FW -.->|Rejects unsigned PK write<br/>with or without VBS| APP
```

## 08-credential-guard

```mermaid
flowchart LR
    L0[lsass.exe<br/>VTL 0 proxy]
    NT[ntoskrnl.exe]
    HV[VMCALL]
    L1[lsaiso.exe<br/>VTL 1 secrets]
    L0 --> NT --> HV --> L1
    L1 -.->|token only| L0
```

## 09-ept-translation

```mermaid
flowchart LR
    GVA[Guest virtual] --> GPT[Guest page tables] --> GPA[Guest physical]
    GPA --> EPT[Hyper-V EPT] --> HPA[Host physical]
    EPT -.-> PERM[R W X U/S bits<br/>owned by hypervisor]
```

## 10-hvci-wx

```mermaid
flowchart LR
    subgraph Bad[Denied]
        WX[Writable + Executable]
    end
    subgraph Good[Allowed]
        X[Executable, not writable]
        W[Writable, not executable]
    end
    WX -->|EPT violation| HV[Hypervisor]
    HV --> X
    HV --> W
```

## 11-esp

```mermaid
flowchart TB
    FW[UEFI Firmware<br/>reads this first]
    LL[LowLevelBootTools.exe<br/>opens via GLOBALROOT SystemPartition]
    subgraph Disk
        ESP[ESP FAT32 100-300MB<br/>bootmgfw.efi<br/>BCD<br/>EFI/Microsoft/Boot/]
        MSR[MSR]
        OS[Windows OS NTFS]
    end
    FW --> ESP
    LL --> ESP
```

## 12-vbs

```mermaid
flowchart TB
    subgraph Probe[VerifyRuntimeBoundaries.exe — Two Independent Checks]
        S1[Layer 1: UEFI Firmware Variables<br/>SecureBoot / SetupMode / db read<br/>Unsigned PK write rejected by SMM/AuthVariableLib<br/>--test-unauth-var contrasts benign vendor variable]
        S2[Layer 2: Windows VBS / VTL 1, HVCI & Credential Guard<br/>NtQuerySystemInformation 165 & 103 + DeviceGuard policy<br/>OpenProcess PROCESS_VM_READ on lsaiso.exe -> ACCESS_DENIED]
    end
    S1 --- FW[UEFI Firmware]
    S2 --- HV[Hyper-V / VTL 1]
```

## 14-winpe

```mermaid
flowchart LR
    ISO[ISO / boot.wim index 2] --> PE[WinPE boot]
    PE --> INJ[winpeshl.ini injects<br/>VerifyRuntimeBoundaries.exe<br/>AuditMeasuredBootLog.exe]
    INJ --> CMD[elevated cmd.exe<br/>before setup.exe]
```

## 15-secure-boot-databases

```mermaid
flowchart LR
    PK[1 PK<br/>EFI_GLOBAL_VARIABLE]
    KEK[2 KEK<br/>EFI_GLOBAL_VARIABLE]
    DB[3 db<br/>EFI_IMAGE_SECURITY_DATABASE_GUID]
    DBX[4 dbx<br/>EFI_IMAGE_SECURITY_DATABASE_GUID]
    DBT[5 dbt<br/>Trusted RFC 3161 TSA certs]
    PK --> KEK --> DB --> DBX
    KEK --> DBT
```

## 16-measured-boot-tpm

```mermaid
flowchart LR
    F[Firmware] --> P0[PCR 0]
    B[bootmgr / winload] --> P4[PCR 4]
    P[Secure Boot config + EV_EFI_VARIABLE_AUTHORITY] --> P7[PCR 7]
    V[VBS / BitLocker] --> P11[PCR 11]
    P0 --> LOG[TCG Crypto-Agile Event Log<br/>Spec ID Event03 / TCG_PCR_EVENT2]
    P4 --> LOG
    P7 --> LOG
    P11 --> LOG
    LOG --> AUD[AuditMeasuredBootLog.exe<br/>Tbsi_Get_TCG_Log / --file / --dump]
    LOG --> DIFF[verify_signatures.sh pcr7-diff<br/>Before vs After PCR 7 Policy Diff]
```

## 17-qemu-ovmf-nvram

```mermaid
flowchart LR
    subgraph HostOnly[Host-only state]
        CERTS[workspace/certs/*.key 0600]
        CODE[workspace/ovmf/CODE.fd]
        VARS[workspace/ovmf/VARS.fd]
        IMGS[workspace/images/*.iso & *.qcow2]
    end
    subgraph FS0[Guest FS0: = workspace/esp/]
        SM[SecureManagerApp.efi]
        SP[SignatureParserApp.efi]
        PUB[Public *.esl and *.auth]
    end
    CODE --> QEMU[QEMU + OVMF]
    VARS --> QEMU
    FS0 --> QEMU
```

## 18-win32-tools-touching

```mermaid
flowchart LR
    subgraph ESP[ESP FAT32]
        LL[LowLevelBootTools.exe<br/>--list-boot --extract-boot --extract-bcd --inspect-bcd]
    end
    subgraph NVRAM[UEFI Variables + VBS/HVCI]
        VR[VerifyRuntimeBoundaries.exe<br/>Secure Boot vars + VBS/HVCI probe]
    end
    subgraph Other
        AM[AuditMeasuredBootLog.exe<br/>TBS TCG Log / --file / --dump]
        PS[ParseSmBios.exe<br/>RSMB Types 0-3]
        DN[DumpNtfsVolume.exe<br/>Sector-aligned $MFT]
    end
```

## 19-image-loader-gates

```mermaid
flowchart LR
    S1[01_setup_certs] --> S2[03_generate_auth]
    S1 --> S3[05_sign_custom_winboot]
    S2 --> ISO[11_extract_and_patch_iso<br/>bootx64.efi + autounattend.xml<br/>+ optional --stage-auth *.auth]
    S3 --> ISO
    ISO --> Q[12_run_patched_iso_qemu]
    Q --> G[Image Loader<br/>Gate 1 dbx hash -> Gate 2 dbx cert/TBS -> Gate 3 db]
    G --> LOAD[load bootx64.efi]
```

## 20-signature-lists-keys

```mermaid
flowchart TB
    subgraph ESL[.esl structure]
        H[SignatureType GUID<br/>list size, header size, sig size]
        E1[EFI_CERT_X509<br/>owner GUID + DER cert]
        E2[EFI_CERT_SHA256<br/>owner GUID + 32B Authenticode digest]
        E3[EFI_CERT_X509_SHA256<br/>owner GUID + 32B TBS hash + 16B EFI_TIME]
    end
    subgraph Reads
        SIG[LowLevelBootTools --extract-sig<br/>cert table in PE]
        KEYS[LowLevelBootTools --extract-all-keys<br/>NVRAM databases]
        APP[SignatureParserApp.efi<br/>walks ESL / Auth2 / cert / p7b]
    end
```

## 21-authenticated-packets

```mermaid
flowchart TB
    T[EFI_TIME 16 bytes<br/>static or dynamic + offset]
    C[WIN_CERTIFICATE_UEFI_GUID<br/>bare PKCS#7 SignedData]
    P[ESL payload]
    T --> C --> P
    GEN[generate_auth_update.sh<br/>sign_db_with_kek.sh<br/>Replace 0x27 or Append 0x67] --> T
    VIO[simulate_integrity_violation.sh<br/>flips 4 bytes in PKCS#7 or ESL] -.-> C
    META[OVMF_VARS.fd internal AUTHENTICATED_VARIABLE_HEADER.TimeStamp<br/>Inspectable via verify_signatures.sh vars-timestamps]
```

## 22-media-winpe-long-path

```mermaid
flowchart TD
    A[setup_certs.sh] --> B[build_uefi.sh / deploy_uefi_apps.sh]
    B --> C[run_qemu.sh<br/>enroll into OVMF VARS]
    C --> D[extract_and_patch_iso.sh --extract --patch]
    D --> E[patch_winpe_image.sh<br/>inject Win32 tools + winpeshl.ini]
    E --> F[extract_and_patch_iso.sh --rebuild]
    F --> G[run_patched_iso_qemu.sh<br/>AHCI disk default]
```

## 23-image-loader-gates

```mermaid
flowchart TD
    START[Attempt to Load App.efi]
    G1{GATE 1<br/>Authenticode hash in dbx?}
    G2{GATE 2<br/>Signer cert or TBS hash in dbx?}
    G3{GATE 3<br/>Authenticode hash or signer cert in db?}
    B1[BLOCK]
    B2[BLOCK]
    ALLOW[ALLOW]
    B3[BLOCK]
    START --> G1
    G1 -->|yes| B1
    G1 -->|no| G2
    G2 -->|yes| B2
    G2 -->|no| G3
    G3 -->|yes| ALLOW
    G3 -->|no| B3
```
