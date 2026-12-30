/** @file
  BootTrust Toolkit — uefi/LabShimApp/LabShimApp.c

  Self-contained laboratory UEFI Shim simulator for Lab 05 (3rd-Party CA / MOK / SBAT).
  Demonstrates how a signed first-stage shim enforces:
    1. SbatLevel (SHIM_LOCK_GUID) generation revocation against a second-stage
       component policy file (\sbat_target.txt: "component,gen" e.g. "btt.stage2,1").
    2. MokList (SHIM_LOCK_GUID) presence/enrollment verification.

  Emits deterministic markers on stdout/serial for automated OVMF pytest labs:
    - BTT_LABSHIM_SBAT_REVOKED   when target generation < SbatLevel policy minimum
    - BTT_LABSHIM_MOK_MISSING    when MokList is absent
    - BTT_LABSHIM_ALLOWED        when SBAT generation >= minimum and MokList present
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Guid/FileInfo.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>

STATIC EFI_GUID  mShimLockGuid = {
  0x605dab50, 0xe046, 0x4300, { 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23 }
};

STATIC
UINTN
ParseSmallDecimal (
  IN CONST CHAR8  *Str,
  IN UINTN        MaxLen
  )
{
  UINTN  Val;
  UINTN  i;

  Val = 0;
  for (i = 0; i < MaxLen; i++) {
    if ((Str[i] >= '0') && (Str[i] <= '9')) {
      Val = Val * 10 + (UINTN)(Str[i] - '0');
    } else {
      break;
    }
  }
  return Val;
}

/**
  Search an ASCII CSV buffer (lines of "name,gen") for TargetName and return its generation.
**/
STATIC
BOOLEAN
LookupSbatGeneration (
  IN  CONST CHAR8  *Buf,
  IN  UINTN        BufLen,
  IN  CONST CHAR8  *TargetName,
  OUT UINTN        *GenOut
  )
{
  UINTN  NameLen;
  UINTN  Pos;
  UINTN  LineEnd;

  NameLen = AsciiStrLen (TargetName);
  Pos     = 0;
  while (Pos < BufLen) {
    LineEnd = Pos;
    while ((LineEnd < BufLen) && (Buf[LineEnd] != '\n') && (Buf[LineEnd] != '\r') && (Buf[LineEnd] != '\0')) {
      LineEnd++;
    }
    if ((LineEnd - Pos > NameLen + 1) &&
        (CompareMem (Buf + Pos, TargetName, NameLen) == 0) &&
        (Buf[Pos + NameLen] == ',')) {
      *GenOut = ParseSmallDecimal (Buf + Pos + NameLen + 1, LineEnd - (Pos + NameLen + 1));
      return TRUE;
    }
    Pos = LineEnd + 1;
  }
  return FALSE;
}

STATIC
EFI_STATUS
ReadSmallFileFromLaunchFs (
  IN  EFI_HANDLE  ImageHandle,
  IN  CHAR16      *Filename,
  OUT CHAR8       *OutBuf,
  IN  UINTN       MaxSize,
  OUT UINTN       *ReadSizeOut
  )
{
  EFI_STATUS                       Status;
  EFI_LOADED_IMAGE_PROTOCOL        *Loaded;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs;
  EFI_FILE_PROTOCOL                *Root;
  EFI_FILE_PROTOCOL                *File;
  UINTN                            Sz;

  Status = gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = gBS->HandleProtocol (Loaded->DeviceHandle, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = Root->Open (Root, &File, Filename, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status)) {
    Root->Close (Root);
    return Status;
  }
  Sz     = MaxSize - 1;
  Status = File->Read (File, &Sz, OutBuf);
  OutBuf[Sz]   = '\0';
  *ReadSizeOut = Sz;
  File->Close (File);
  Root->Close (Root);
  return Status;
}

EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  CHAR8       *SbatPolicy;
  UINTN       SbatPolicyLen;
  CHAR8       Stage2Meta[256];
  UINTN       Stage2Len;
  UINTN       MokSize;
  UINTN       PolicyMinGen;
  UINTN       TargetGen;
  BOOLEAN     HasPolicy;
  BOOLEAN     HasTarget;

  gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTCYAN, EFI_BLACK));
  Print (L"      \x2577" L" \x2577" L" \x2577" L" \x2577" L" \x2577" L" \x2577" L"                                      \n");
  Print (L"   \x250C" L"\x2500" L"\x2500" L"\x2534" L"\x2500" L"\x2534" L"\x2500" L"\x2534" L"\x2500" L"\x2534" L"\x2500" L"\x2534" L"\x2500" L"\x2534" L"\x2500" L"\x2500" L"\x2510" L"   \x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2557" L" \x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2557" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2557" L"      \n");
  Print (L" \x2500" L"\x2500" L"\x2524" L"  TPM 2.0 CRB  \x251C" L"\x2500" L"\x2500" L" \x2588" L"\x2588" L"\x2554" L"\x2550" L"\x2550" L"\x2588" L"\x2588" L"\x2557" L"\x255A" L"\x2550" L"\x2550" L"\x2588" L"\x2588" L"\x2554" L"\x2550" L"\x2550" L"\x255D" L"\x255A" L"\x2550" L"\x2550" L"\x2588" L"\x2588" L"\x2554" L"\x2550" L"\x2550" L"\x255D" L"      \n");
  Print (L" \x2500" L"\x2500" L"\x2524" L"  PCR 0\x00B7" L"4\x00B7" L"7\x00B7" L"11 \x251C" L"\x2500" L"\x2500" L" \x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2554" L"\x255D" L"   \x2588" L"\x2588" L"\x2551" L"      \x2588" L"\x2588" L"\x2551" L"         \n");
  Print (L" \x2500" L"\x2500" L"\x2524" L"  SMM / Auth2  \x251C" L"\x2500" L"\x2500" L" \x2588" L"\x2588" L"\x2554" L"\x2550" L"\x2550" L"\x2588" L"\x2588" L"\x2557" L"   \x2588" L"\x2588" L"\x2551" L"      \x2588" L"\x2588" L"\x2551" L"         \n");
  Print (L"   \x2514" L"\x2500" L"\x2500" L"\x252C" L"\x2500" L"\x252C" L"\x2500" L"\x252C" L"\x2500" L"\x252C" L"\x2500" L"\x252C" L"\x2500" L"\x252C" L"\x2500" L"\x2500" L"\x2518" L"   \x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2588" L"\x2554" L"\x255D" L"   \x2588" L"\x2588" L"\x2551" L"      \x2588" L"\x2588" L"\x2551" L"         \n");
  Print (L"      \x2575" L" \x2575" L" \x2575" L" \x2575" L" \x2575" L" \x2575" L"      \x255A" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x255D" L"    \x255A" L"\x2550" L"\x255D" L"      \x255A" L"\x2550" L"\x255D" L"  TOOLKIT\n");
  gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_WHITE, EFI_BLACK));
  Print (L"  BootTrust Toolkit version 1.0 - Damian Andres Ulanowicz (2026)\n");
  gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTGRAY, EFI_BLACK));
  Print (L"[+] BootTrust Toolkit LabShimApp (3rd-Party CA / MOK / SBAT Enforcement)\n");

  // 1. Check MokList presence under SHIM_LOCK_GUID.
  MokSize = 0;
  Status  = gRT->GetVariable (L"MokList", &mShimLockGuid, NULL, &MokSize, NULL);
  if ((Status != EFI_BUFFER_TOO_SMALL) || (MokSize == 0)) {
    Print (L"[-] MokList absent under SHIM_LOCK_GUID -> BTT_LABSHIM_MOK_MISSING\n");
    return EFI_SECURITY_VIOLATION;
  }
  Print (L"[+] MokList present (%u bytes)\n", (UINT32)MokSize);

  // 2. Dynamically allocate and read SbatLevel policy from NVRAM (handles policies > 1 KiB).
  SbatPolicy    = NULL;
  SbatPolicyLen = 0;
  Status        = gRT->GetVariable (L"SbatLevel", &mShimLockGuid, NULL, &SbatPolicyLen, NULL);
  if ((Status == EFI_BUFFER_TOO_SMALL) && (SbatPolicyLen > 0) && (SbatPolicyLen <= 65536)) {
    SbatPolicy = AllocateZeroPool (SbatPolicyLen + 1);
    if (SbatPolicy != NULL) {
      Status = gRT->GetVariable (L"SbatLevel", &mShimLockGuid, NULL, &SbatPolicyLen, SbatPolicy);
      if (EFI_ERROR (Status)) {
        FreePool (SbatPolicy);
        SbatPolicy    = NULL;
        SbatPolicyLen = 0;
      } else {
        Print (L"[+] SbatLevel policy loaded (%u bytes)\n", (UINT32)SbatPolicyLen);
      }
    }
  } else {
    Print (L"[*] SbatLevel absent (no SBAT revocations enforced)\n");
    SbatPolicyLen = 0;
  }

  // 3. Read stage2 SBAT descriptor from \sbat_target.txt (format: "btt.stage2,<gen>").
  Stage2Len = 0;
  Status    = ReadSmallFileFromLaunchFs (ImageHandle, L"sbat_target.txt", Stage2Meta, sizeof (Stage2Meta), &Stage2Len);
  if (EFI_ERROR (Status)) {
    Print (L"[*] sbat_target.txt not present; assuming default btt.stage2,1\n");
    AsciiStrCpyS (Stage2Meta, sizeof (Stage2Meta), "btt.stage2,1\n");
    Stage2Len = AsciiStrLen (Stage2Meta);
  } else if ((Stage2Len >= 2) &&
             ((UINT8)Stage2Meta[0] == 0xFF) &&
             ((UINT8)Stage2Meta[1] == 0xFE)) {
    // Normalize UTF-16LE with BOM (e.g. written by UEFI Shell redirection) to ASCII.
    UINTN SrcIdx = 2;
    UINTN DstIdx = 0;
    while ((SrcIdx + 1 < Stage2Len) && (DstIdx + 1 < sizeof (Stage2Meta))) {
      Stage2Meta[DstIdx++] = Stage2Meta[SrcIdx];
      SrcIdx += 2;
    }
    Stage2Meta[DstIdx] = '\0';
    Stage2Len          = DstIdx;
  }

  PolicyMinGen = 0;
  TargetGen    = 0;
  HasPolicy    = (SbatPolicy != NULL) && LookupSbatGeneration (SbatPolicy, SbatPolicyLen, "btt.stage2", &PolicyMinGen);
  HasTarget    = LookupSbatGeneration (Stage2Meta, Stage2Len, "btt.stage2", &TargetGen);

  if (SbatPolicy != NULL) {
    FreePool (SbatPolicy);
  }

  Print (L"[*] Stage2 SBAT: target_gen=%u (found=%u), policy_min_gen=%u (enforced=%u)\n",
         (UINT32)TargetGen, HasTarget ? 1 : 0, (UINT32)PolicyMinGen, HasPolicy ? 1 : 0);

  if (HasPolicy && !HasTarget) {
    Print (L"[!] SBAT REVOCATION: target lacks required btt.stage2 SBAT metadata (required >= %u) -> BTT_LABSHIM_SBAT_REVOKED\n",
           (UINT32)PolicyMinGen);
    return EFI_SECURITY_VIOLATION;
  }

  if (HasPolicy && (TargetGen < PolicyMinGen)) {
    Print (L"[!] SBAT REVOCATION: btt.stage2 gen %u < required %u -> BTT_LABSHIM_SBAT_REVOKED\n",
           (UINT32)TargetGen, (UINT32)PolicyMinGen);
    return EFI_SECURITY_VIOLATION;
  }

  Print (L"[+] SBAT + MokList checks passed -> BTT_LABSHIM_ALLOWED\n");
  return EFI_SUCCESS;
}
