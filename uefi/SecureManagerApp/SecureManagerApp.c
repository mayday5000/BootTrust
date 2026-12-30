/** @file
  BootTrust Toolkit — uefi/SecureManagerApp/SecureManagerApp.c

  Interactive UEFI Shell Secure Boot management application.

  Capabilities:
    [1] Setup Mode enrollment of raw .esl files into KEK, db, or dbx
        (automatically wrapped in an empty-CertData EFI_VARIABLE_AUTHENTICATION_2
        header with EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS so EDK2/OVMF
        AuthVariableLib accepts the write; PK requires a self-signed .auth via [2]).
    [2] Authenticated .auth variable update (PK, KEK, db, dbx) supporting both
        Replace (0x27) and Append (0x67, EFI_VARIABLE_APPEND_WRITE) modes.
    [3] Setup Mode dbx blacklist manager for DER X.509 certificates (.cer/.crt)
        or raw 32-byte PE/COFF Authenticode SHA-256 hashes (.bin/.hash).
    [4] Setup Mode database wipe (reports status for every variable: dbx, db, KEK, PK).
    [S] Refresh Secure Boot state and database summary (including dbt TSA certs).
    [Q] Exit application.

  Note on dbt (UEFI Spec Section 32.6.1):
    dbt is the Authorized TimeStamp Signature Database holding trusted RFC 3161
    Time Stamping Authority X.509 certificates. Per-variable anti-replay timestamps
    are maintained internally by firmware variable metadata and are not stored in dbt.
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Guid/FileInfo.h>
#include <Guid/GlobalVariable.h>
#include <Guid/ImageAuthentication.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>

#define MAX_FILES         64
#define MAX_FILENAME_LEN  256
#define MENU_CANCELLED    ((UINTN)-1)

#define AUTH2_REPLACE_ATTRS \
  (EFI_VARIABLE_NON_VOLATILE | \
   EFI_VARIABLE_BOOTSERVICE_ACCESS | \
   EFI_VARIABLE_RUNTIME_ACCESS | \
   EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS)

#define AUTH2_APPEND_ATTRS \
  (AUTH2_REPLACE_ATTRS | EFI_VARIABLE_APPEND_WRITE)

// Size of EFI_VARIABLE_AUTHENTICATION_2 with zero-byte CertData (16 + 24 = 40 bytes).
#define EMPTY_AUTH2_HEADER_SIZE \
  (OFFSET_OF (EFI_VARIABLE_AUTHENTICATION_2, AuthInfo) + \
   OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData))

STATIC EFI_HANDLE  mAppImageHandle = NULL;
STATIC CHAR16      mFileList[MAX_FILES][MAX_FILENAME_LEN];
STATIC UINTN       mFileCount = 0;

/**
  Convert an ASCII CHAR16 character to lowercase for case-insensitive matching.

  @param[in] Ch  Character to convert.
  @return        Lowercase equivalent if 'A'..'Z', otherwise Ch unchanged.
**/
STATIC
CHAR16
ToLowerChar16 (
  IN CHAR16  Ch
  )
{
  if ((Ch >= L'A') && (Ch <= L'Z')) {
    return (CHAR16)(Ch - L'A' + L'a');
  }
  return Ch;
}

/**
  Case-insensitive suffix check for FAT/UEFI filenames.

  @param[in] Name  Filename to test.
  @param[in] Ext   Extension including leading dot (e.g., L".auth").
  @return          TRUE if Name is strictly longer than Ext and ends with Ext.
**/
STATIC
BOOLEAN
HasExtensionInsensitive (
  IN CONST CHAR16  *Name,
  IN CONST CHAR16  *Ext
  )
{
  UINTN  NameLen;
  UINTN  ExtLen;
  UINTN  Offset;
  UINTN  Idx;

  if ((Name == NULL) || (Ext == NULL)) {
    return FALSE;
  }
  NameLen = StrLen (Name);
  ExtLen  = StrLen (Ext);
  if (NameLen <= ExtLen) {
    return FALSE;
  }
  Offset = NameLen - ExtLen;
  for (Idx = 0; Idx < ExtLen; Idx++) {
    if (ToLowerChar16 (Name[Offset + Idx]) != ToLowerChar16 (Ext[Idx])) {
      return FALSE;
    }
  }
  return TRUE;
}

/**
  Open the root directory of the SimpleFileSystem volume that launched this app,
  falling back to LocateProtocol if LoadedImage->DeviceHandle has no filesystem.

  @param[out] RootOut  Opened root directory handle (caller must Close()).
  @return              EFI_SUCCESS or error status.
**/
STATIC
EFI_STATUS
OpenAppVolumeRoot (
  OUT EFI_FILE_PROTOCOL  **RootOut
  )
{
  EFI_STATUS                       Status;
  EFI_LOADED_IMAGE_PROTOCOL        *LoadedImage;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *FileSystem;

  if (RootOut == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *RootOut   = NULL;
  FileSystem = NULL;

  if (mAppImageHandle != NULL) {
    LoadedImage = NULL;
    Status = gBS->HandleProtocol (
                    mAppImageHandle,
                    &gEfiLoadedImageProtocolGuid,
                    (VOID **)&LoadedImage
                    );
    if (!EFI_ERROR (Status) && (LoadedImage != NULL) && (LoadedImage->DeviceHandle != NULL)) {
      Status = gBS->HandleProtocol (
                      LoadedImage->DeviceHandle,
                      &gEfiSimpleFileSystemProtocolGuid,
                      (VOID **)&FileSystem
                      );
      if (!EFI_ERROR (Status) && (FileSystem != NULL)) {
        return FileSystem->OpenVolume (FileSystem, RootOut);
      }
    }
  }

  Status = gBS->LocateProtocol (&gEfiSimpleFileSystemProtocolGuid, NULL, (VOID **)&FileSystem);
  if (EFI_ERROR (Status) || (FileSystem == NULL)) {
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }
  return FileSystem->OpenVolume (FileSystem, RootOut);
}

/**
  Scan a single directory relative to Root and append matching files to mFileList.

  @param[in] Root     Opened volume root directory.
  @param[in] SubDir   Subdirectory path relative to Root, or NULL for Root itself.
  @param[in] Ext1     Primary extension to match (required).
  @param[in] Ext2     Optional secondary extension to match, or NULL.
**/
STATIC
VOID
ScanDirectoryForExtensions (
  IN EFI_FILE_PROTOCOL  *Root,
  IN CONST CHAR16       *SubDir,
  IN CONST CHAR16       *Ext1,
  IN CONST CHAR16       *Ext2
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *Dir;
  UINTN              BufferSize;
  EFI_FILE_INFO      *FileInfo;

  if (mFileCount >= MAX_FILES) {
    return;
  }

  if (SubDir == NULL) {
    Dir = Root;
    Dir->SetPosition (Dir, 0);
  } else {
    Dir = NULL;
    Status = Root->Open (Root, &Dir, (CHAR16 *)SubDir, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR (Status) || (Dir == NULL)) {
      return;
    }
  }

  BufferSize = sizeof (EFI_FILE_INFO) + MAX_FILENAME_LEN * sizeof (CHAR16);
  FileInfo   = AllocatePool (BufferSize);
  if (FileInfo == NULL) {
    if (SubDir != NULL) {
      Dir->Close (Dir);
    }
    return;
  }

  while (mFileCount < MAX_FILES) {
    UINTN  CurrentSize;

    CurrentSize = BufferSize;
    Status = Dir->Read (Dir, &CurrentSize, FileInfo);
    if (EFI_ERROR (Status) || (CurrentSize == 0)) {
      break;
    }
    if ((FileInfo->Attribute & EFI_FILE_DIRECTORY) != 0) {
      continue;
    }
    if (HasExtensionInsensitive (FileInfo->FileName, Ext1) ||
        ((Ext2 != NULL) && HasExtensionInsensitive (FileInfo->FileName, Ext2))) {
      UINTN  NameLen = StrLen (FileInfo->FileName);
      if (SubDir == NULL) {
        if (NameLen < MAX_FILENAME_LEN) {
          StrCpyS (mFileList[mFileCount], MAX_FILENAME_LEN, FileInfo->FileName);
          mFileCount++;
        }
      } else {
        if ((StrLen (SubDir) + 1 + NameLen) < MAX_FILENAME_LEN) {
          StrCpyS (mFileList[mFileCount], MAX_FILENAME_LEN, SubDir);
          StrCatS (mFileList[mFileCount], MAX_FILENAME_LEN, L"\\");
          StrCatS (mFileList[mFileCount], MAX_FILENAME_LEN, FileInfo->FileName);
          mFileCount++;
        }
      }
    }
  }

  FreePool (FileInfo);
  if (SubDir != NULL) {
    Dir->Close (Dir);
  }
}

/**
  Populate mFileList from the application volume root and common subdirectories.

  @param[in] Ext1  Primary extension (e.g., L".esl").
  @param[in] Ext2  Optional secondary extension (e.g., L".crt"), or NULL.
  @return          EFI_SUCCESS or volume open error.
**/
STATIC
EFI_STATUS
PopulateFilteredFileList (
  IN CONST CHAR16  *Ext1,
  IN CONST CHAR16  *Ext2
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *Root;

  mFileCount = 0;
  Root       = NULL;
  Status     = OpenAppVolumeRoot (&Root);
  if (EFI_ERROR (Status) || (Root == NULL)) {
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  ScanDirectoryForExtensions (Root, NULL, Ext1, Ext2);
  ScanDirectoryForExtensions (Root, L"certs", Ext1, Ext2);
  ScanDirectoryForExtensions (Root, L"certs\\extracted", Ext1, Ext2);
  ScanDirectoryForExtensions (Root, L"efi\\boottrust", Ext1, Ext2);

  Root->Close (Root);
  return EFI_SUCCESS;
}

/**
  Display an interactive keyboard-driven file selection menu.

  @param[in] MenuTitle  Heading displayed at the top of the menu.
  @return               Selected index in mFileList, or MENU_CANCELLED on ESC/Q or empty list.
**/
STATIC
UINTN
RunInteractiveScrollMenu (
  IN CONST CHAR16  *MenuTitle
  )
{
  EFI_INPUT_KEY  Key;
  UINTN          SelectedIndex;
  UINTN          Index;

  if (mFileCount == 0) {
    Print (L"[-] No matching files found on this volume.\n");
    return MENU_CANCELLED;
  }

  SelectedIndex = 0;
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);
  while (TRUE) {
    gST->ConOut->ClearScreen (gST->ConOut);
    Print (L"=== %s ===\n", MenuTitle);
    Print (L"(Up/Down to select, Enter to confirm, Esc or Q to cancel)\n\n");
    for (Index = 0; Index < mFileCount; Index++) {
      if (Index == SelectedIndex) {
        gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTGREEN, EFI_BLACK));
        Print (L"  -> [ %s ]\n", mFileList[Index]);
        gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTGRAY, EFI_BLACK));
      } else {
        Print (L"     %s\n", mFileList[Index]);
      }
    }

    gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &Index);
    if (EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
      continue;
    }
    if ((Key.ScanCode == SCAN_UP) && (SelectedIndex > 0)) {
      SelectedIndex--;
    } else if ((Key.ScanCode == SCAN_DOWN) && (SelectedIndex < (mFileCount - 1))) {
      SelectedIndex++;
    } else if ((Key.ScanCode == SCAN_ESC) || (Key.UnicodeChar == L'q') || (Key.UnicodeChar == L'Q')) {
      gST->ConOut->ClearScreen (gST->ConOut);
      gST->ConOut->EnableCursor (gST->ConOut, TRUE);
      return MENU_CANCELLED;
    } else if (Key.UnicodeChar == CHAR_CARRIAGE_RETURN) {
      gST->ConOut->ClearScreen (gST->ConOut);
      gST->ConOut->EnableCursor (gST->ConOut, TRUE);
      return SelectedIndex;
    }
  }
}

/**
  Query SetupMode and SecureBoot boolean variables.

  @param[out] SetupModeOut   1 if in Setup Mode, 0 if in User Mode (default 0 on error).
  @param[out] SecureBootOut  1 if Secure Boot is active, 0 otherwise (default 0 on error).
**/
STATIC
VOID
QuerySecureBootFlags (
  OUT UINT8  *SetupModeOut,
  OUT UINT8  *SecureBootOut
  )
{
  UINT8  Val;
  UINTN  Size;

  if (SetupModeOut != NULL) {
    Val  = 0;
    Size = sizeof (Val);
    if (!EFI_ERROR (gRT->GetVariable (L"SetupMode", &gEfiGlobalVariableGuid, NULL, &Size, &Val))) {
      *SetupModeOut = Val;
    } else {
      *SetupModeOut = 0;
    }
  }
  if (SecureBootOut != NULL) {
    Val  = 0;
    Size = sizeof (Val);
    if (!EFI_ERROR (gRT->GetVariable (L"SecureBoot", &gEfiGlobalVariableGuid, NULL, &Size, &Val))) {
      *SecureBootOut = Val;
    } else {
      *SecureBootOut = 0;
    }
  }
}

/**
  Count total signature entries inside a raw EFI_SIGNATURE_LIST variable blob
  using strict integer-underflow and bounds validation.

  @param[in]  Buffer         Raw variable bytes.
  @param[in]  BufferSize     Length of Buffer in bytes.
  @param[out] BlockCountOut  Number of valid EFI_SIGNATURE_LIST blocks.
  @param[out] EntryCountOut  Total signature entries across all blocks.
**/
STATIC
VOID
SummarizeSignatureListBlob (
  IN  CONST UINT8  *Buffer,
  IN  UINTN        BufferSize,
  OUT UINT32       *BlockCountOut,
  OUT UINT32       *EntryCountOut
  )
{
  CONST UINT8  *Ptr;
  UINTN        Remainder;
  UINT32       Blocks;
  UINT32       Entries;

  Ptr       = Buffer;
  Remainder = BufferSize;
  Blocks    = 0;
  Entries   = 0;

  while (Remainder >= sizeof (EFI_SIGNATURE_LIST)) {
    CONST EFI_SIGNATURE_LIST  *SigList;
    UINTN                     PayloadLen;

    SigList = (CONST EFI_SIGNATURE_LIST *)Ptr;
    if ((SigList->SignatureListSize < sizeof (EFI_SIGNATURE_LIST)) ||
        (SigList->SignatureListSize > Remainder)) {
      break;
    }
    if (SigList->SignatureHeaderSize > (SigList->SignatureListSize - sizeof (EFI_SIGNATURE_LIST))) {
      break;
    }
    PayloadLen = SigList->SignatureListSize - sizeof (EFI_SIGNATURE_LIST) - SigList->SignatureHeaderSize;
    if ((SigList->SignatureSize < sizeof (EFI_GUID)) || (SigList->SignatureSize > PayloadLen)) {
      break;
    }

    Blocks++;
    Entries += (UINT32)(PayloadLen / SigList->SignatureSize);
    Ptr       += SigList->SignatureListSize;
    Remainder -= SigList->SignatureListSize;
  }

  *BlockCountOut = Blocks;
  *EntryCountOut = Entries;
}

/**
  Print a single Secure Boot variable's presence, size, and signature entry count.
**/
STATIC
VOID
PrintDatabaseVariableSummary (
  IN CONST CHAR16    *VarName,
  IN CONST EFI_GUID  *VendorGuid,
  IN CONST CHAR16    *Description
  )
{
  EFI_STATUS  Status;
  UINTN       Size;
  VOID        *Buf;
  UINT32      Blocks;
  UINT32      Entries;

  Size   = 0;
  Status = gRT->GetVariable ((CHAR16 *)VarName, (EFI_GUID *)VendorGuid, NULL, &Size, NULL);
  if (Status == EFI_NOT_FOUND) {
    Print (L"  %-4s : absent  (%s)\n", VarName, Description);
    return;
  }
  if (Status != EFI_BUFFER_TOO_SMALL) {
    Print (L"  %-4s : query error %r\n", VarName, Status);
    return;
  }

  Buf = AllocatePool (Size);
  if (Buf == NULL) {
    Print (L"  %-4s : %u bytes (out of memory for summary)\n", VarName, (UINT32)Size);
    return;
  }
  Status = gRT->GetVariable ((CHAR16 *)VarName, (EFI_GUID *)VendorGuid, NULL, &Size, Buf);
  if (EFI_ERROR (Status)) {
    Print (L"  %-4s : read error %r\n", VarName, Status);
    FreePool (Buf);
    return;
  }

  SummarizeSignatureListBlob ((CONST UINT8 *)Buf, Size, &Blocks, &Entries);
  Print (L"  %-4s : %u bytes, %u list(s), %u entry(ies)  (%s)\n",
         VarName, (UINT32)Size, Blocks, Entries, Description);
  FreePool (Buf);
}

STATIC EFI_GUID  mShimLockGuid = { 0x605dab50, 0xe046, 0x4300, { 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23 } };

STATIC
UINT8
ReadGlobalByteOrZero (
  IN CONST CHAR16  *Name,
  OUT BOOLEAN      *PresentOut OPTIONAL
  )
{
  UINT8       Val;
  UINTN       Size;
  EFI_STATUS  Status;

  Val    = 0;
  Size   = sizeof (Val);
  Status = gRT->GetVariable ((CHAR16 *)Name, &gEfiGlobalVariableGuid, NULL, &Size, &Val);
  if (PresentOut != NULL) {
    *PresentOut = !EFI_ERROR (Status);
  }
  return EFI_ERROR (Status) ? 0 : Val;
}

/**
  Print Secure Boot mode (Setup/User + UEFI 2.7 AuditMode/DeployedMode) and DB summary.
**/
STATIC
VOID
PrintSecureBootSummary (
  VOID
  )
{
  UINT8    SetupMode;
  UINT8    SecureBoot;
  UINT8    AuditMode;
  UINT8    DeployedMode;
  BOOLEAN  HasAudit;
  BOOLEAN  HasDeployed;

  QuerySecureBootFlags (&SetupMode, &SecureBoot);
  AuditMode    = ReadGlobalByteOrZero (L"AuditMode", &HasAudit);
  DeployedMode = ReadGlobalByteOrZero (L"DeployedMode", &HasDeployed);

  Print (L"\n=========================================================================\n");
  Print (L"[*] SecureBoot = %u (%s) | SetupMode = %u (%s)\n",
         SecureBoot,
         (SecureBoot == 1) ? L"ENABLED" : L"DISABLED",
         SetupMode,
         (SetupMode == 1) ? L"SETUP MODE" : L"USER MODE");
  if (HasAudit || HasDeployed) {
    Print (L"[*] UEFI 2.7+  : AuditMode = %u | DeployedMode = %u\n", AuditMode, DeployedMode);
  }
  if (SetupMode == 1) {
    Print (L"    Setup Mode: KEK/db/dbx accept empty-Auth2 .esl enrollment (Option 1).\n");
    Print (L"    Enrolling PK requires a self-signed .auth (Option 2) and locks User Mode.\n");
  } else {
    Print (L"    User Mode: updates require cryptographically signed .auth packets (Option 2).\n");
  }
  Print (L"-------------------------------------------------------------------------\n");
  PrintDatabaseVariableSummary (L"PK",  &gEfiGlobalVariableGuid,        L"Platform Key");
  PrintDatabaseVariableSummary (L"KEK", &gEfiGlobalVariableGuid,        L"Key Exchange Key");
  PrintDatabaseVariableSummary (L"db",  &gEfiImageSecurityDatabaseGuid, L"Authorized Signature DB");
  PrintDatabaseVariableSummary (L"dbx", &gEfiImageSecurityDatabaseGuid, L"Forbidden Signature DB");
  PrintDatabaseVariableSummary (L"dbt", &gEfiImageSecurityDatabaseGuid, L"Authorized TSA Cert DB");
  Print (L"Note: Per UEFI Spec 32.6.1, dbt holds trusted RFC 3161 TSA X.509 certs.\n");
  Print (L"      Anti-replay timestamps are stored internally in firmware metadata.\n");
  Print (L"=========================================================================\n\n");
}

/**
  Read an entire file from the application volume into an allocated pool buffer.

  @param[in]  Filename    Path relative to the volume root.
  @param[out] Buffer      Allocated buffer (caller must FreePool()).
  @param[out] BufferSize  Number of bytes read.
  @return                 EFI_SUCCESS or error status.
**/
STATIC
EFI_STATUS
ReadWholeFile (
  IN  CONST CHAR16  *Filename,
  OUT VOID          **Buffer,
  OUT UINTN         *BufferSize
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *Root;
  EFI_FILE_PROTOCOL  *TargetFile;
  UINTN              InfoSize;
  EFI_FILE_INFO      *FileInfo;
  UINTN              ReadSize;

  if ((Filename == NULL) || (Buffer == NULL) || (BufferSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *Buffer     = NULL;
  *BufferSize = 0;
  Root        = NULL;
  TargetFile  = NULL;

  Status = OpenAppVolumeRoot (&Root);
  if (EFI_ERROR (Status) || (Root == NULL)) {
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  Status = Root->Open (Root, &TargetFile, (CHAR16 *)Filename, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || (TargetFile == NULL)) {
    Root->Close (Root);
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  InfoSize = sizeof (EFI_FILE_INFO) + MAX_FILENAME_LEN * sizeof (CHAR16);
  FileInfo = AllocatePool (InfoSize);
  if (FileInfo == NULL) {
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_OUT_OF_RESOURCES;
  }

  Status = TargetFile->GetInfo (TargetFile, &gEfiFileInfoGuid, &InfoSize, FileInfo);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    FreePool (FileInfo);
    FileInfo = AllocatePool (InfoSize);
    if (FileInfo == NULL) {
      TargetFile->Close (TargetFile);
      Root->Close (Root);
      return EFI_OUT_OF_RESOURCES;
    }
    Status = TargetFile->GetInfo (TargetFile, &gEfiFileInfoGuid, &InfoSize, FileInfo);
  }
  if (EFI_ERROR (Status)) {
    FreePool (FileInfo);
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return Status;
  }

  if (FileInfo->FileSize == 0) {
    FreePool (FileInfo);
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_SUCCESS;
  }
  if (FileInfo->FileSize > (16ULL * 1024 * 1024)) {
    FreePool (FileInfo);
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_BAD_BUFFER_SIZE;
  }

  ReadSize = (UINTN)FileInfo->FileSize;
  FreePool (FileInfo);

  *Buffer = AllocatePool (ReadSize);
  if (*Buffer == NULL) {
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_OUT_OF_RESOURCES;
  }

  Status = TargetFile->Read (TargetFile, &ReadSize, *Buffer);
  TargetFile->Close (TargetFile);
  Root->Close (Root);

  if (EFI_ERROR (Status)) {
    FreePool (*Buffer);
    *Buffer     = NULL;
    *BufferSize = 0;
    return Status;
  }

  *BufferSize = ReadSize;
  return EFI_SUCCESS;
}

/**
  Wrap an optional payload (ESL or empty for deletion) in a Setup Mode
  empty-CertData EFI_VARIABLE_AUTHENTICATION_2 descriptor and call SetVariable.

  EDK2/OVMF AuthVariableLib requires EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS
  (0x20) and an Auth2 header on Secure Boot variables even in Setup Mode.

  @param[in] VariableName  Target UEFI variable (KEK, db, dbx, PK).
  @param[in] VendorGuid    Namespace GUID for VariableName.
  @param[in] Attributes    AUTH2_REPLACE_ATTRS (0x27) or AUTH2_APPEND_ATTRS (0x67).
  @param[in] Payload       Raw ESL payload bytes, or NULL if PayloadSize == 0.
  @param[in] PayloadSize   Length of Payload in bytes.
  @return                  EFI_STATUS returned by gRT->SetVariable().
**/
STATIC
EFI_STATUS
SetVariableWithEmptyAuth2 (
  IN CONST CHAR16    *VariableName,
  IN CONST EFI_GUID  *VendorGuid,
  IN UINT32          Attributes,
  IN CONST VOID      *Payload,
  IN UINTN           PayloadSize
  )
{
  EFI_STATUS                     Status;
  UINTN                          TotalSize;
  UINT8                          *Combined;
  EFI_VARIABLE_AUTHENTICATION_2  *Auth2;
  EFI_TIME                       Now;

  TotalSize = EMPTY_AUTH2_HEADER_SIZE + PayloadSize;
  Combined  = AllocateZeroPool (TotalSize);
  if (Combined == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Auth2 = (EFI_VARIABLE_AUTHENTICATION_2 *)Combined;
  ZeroMem (&Now, sizeof (Now));
  if (EFI_ERROR (gRT->GetTime (&Now, NULL)) || (Now.Year < 1998)) {
    Now.Year   = 2026;
    Now.Month  = 10;
    Now.Day    = 4;
    Now.Hour   = 23;
    Now.Minute = 30;
    Now.Second = 0;
  }
  Now.Nanosecond = 0;
  Now.TimeZone   = 0;
  Now.Daylight   = 0;
  Now.Pad1       = 0;
  Now.Pad2       = 0;

  CopyMem (&Auth2->TimeStamp, &Now, sizeof (EFI_TIME));
  Auth2->AuthInfo.Hdr.dwLength         = (UINT32)OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData);
  Auth2->AuthInfo.Hdr.wRevision        = 0x0200;
  Auth2->AuthInfo.Hdr.wCertificateType = WIN_CERT_TYPE_EFI_GUID;
  CopyGuid (&Auth2->AuthInfo.CertType, &gEfiCertPkcs7Guid);

  if ((Payload != NULL) && (PayloadSize > 0)) {
    CopyMem (Combined + EMPTY_AUTH2_HEADER_SIZE, Payload, PayloadSize);
  }

  Status = gRT->SetVariable (
                  (CHAR16 *)VariableName,
                  (EFI_GUID *)VendorGuid,
                  Attributes,
                  TotalSize,
                  Combined
                  );
  FreePool (Combined);
  return Status;
}

/**
  Enroll a raw .esl file in Setup Mode (KEK, db, or dbx) by wrapping it with
  an empty-CertData Auth2 descriptor. Refuses raw .esl for PK because EDK2/OVMF
  requires a self-signed PK .auth packet even in Setup Mode.
**/
STATIC
EFI_STATUS
ExecuteSetupModeEslEnrollment (
  IN CONST CHAR16    *Filename,
  IN CONST CHAR16    *VariableName,
  IN CONST EFI_GUID  *VendorGuid
  )
{
  EFI_STATUS  Status;
  UINT8       SetupMode;
  VOID        *Buffer;
  UINTN       BufferSize;

  QuerySecureBootFlags (&SetupMode, NULL);
  if (SetupMode != 1) {
    Print (L"[-] System is in USER MODE. Raw .esl enrollment is disabled; use Option [2] with a signed .auth packet.\n");
    return EFI_SECURITY_VIOLATION;
  }

  if (StrCmp (VariableName, L"PK") == 0) {
    Print (L"[-] EDK2/OVMF requires a self-signed .auth packet to enroll PK via SetVariable()\n");
    Print (L"    even in Setup Mode (ProcessVarWithPk2).\n");
    Print (L"    - With lab PK.key : ./generate_auth_update.sh workspace/esp/PK.esl PK --static\n");
    Print (L"                        then apply update_target_PK.auth via Option [2].\n");
    Print (L"    - OEM PK.esl only : run on host without PK.key:\n");
    Print (L"                        ./enroll_ovmf_vars.sh --pk PK.esl --kek KEK.esl --db db.esl\n");
    return EFI_INVALID_PARAMETER;
  }

  Print (L"[+] Enrolling Setup Mode ESL (empty Auth2 header, 0x27): %s -> %s\n", Filename, VariableName);
  Status = ReadWholeFile (Filename, &Buffer, &BufferSize);
  if (EFI_ERROR (Status) || (Buffer == NULL) || (BufferSize < sizeof (EFI_SIGNATURE_LIST))) {
    Print (L"[-] Failed to read valid ESL %s: %r\n", Filename, Status);
    if (Buffer != NULL) {
      FreePool (Buffer);
    }
    return EFI_ERROR (Status) ? Status : EFI_INVALID_PARAMETER;
  }

  Status = SetVariableWithEmptyAuth2 (VariableName, VendorGuid, AUTH2_REPLACE_ATTRS, Buffer, BufferSize);
  if (EFI_ERROR (Status)) {
    Print (L"[-] Enrollment rejected (%r).\n", Status);
  } else {
    Print (L"[+] Enrolled %s (%u ESL bytes).\n", VariableName, (UINT32)BufferSize);
  }

  FreePool (Buffer);
  return Status;
}

/**
  Dispatch a pre-signed EFI_VARIABLE_AUTHENTICATION_2 (.auth) packet via SetVariable.

  @param[in] Filename      Path to the .auth file on the volume.
  @param[in] VariableName  Target variable (PK, KEK, db, dbx).
  @param[in] VendorGuid    Namespace GUID.
  @param[in] AppendMode    TRUE for AUTH2_APPEND_ATTRS (0x67), FALSE for AUTH2_REPLACE_ATTRS (0x27).
  @return                  EFI_STATUS from validation or SetVariable.
**/
STATIC
EFI_STATUS
ExecuteAuthUpdate (
  IN CONST CHAR16    *Filename,
  IN CONST CHAR16    *VariableName,
  IN CONST EFI_GUID  *VendorGuid,
  IN BOOLEAN         AppendMode
  )
{
  EFI_STATUS                     Status;
  VOID                           *Buffer;
  UINTN                          BufferSize;
  EFI_VARIABLE_AUTHENTICATION_2  *Auth2;
  UINT32                         Attributes;

  if (AppendMode && (StrCmp (VariableName, L"PK") == 0)) {
    Print (L"[-] UEFI forbids EFI_VARIABLE_APPEND_WRITE on PK; switching to Replace (0x27).\n");
    AppendMode = FALSE;
  }

  Attributes = AppendMode ? AUTH2_APPEND_ATTRS : AUTH2_REPLACE_ATTRS;
  Print (L"[+] Applying signed .auth packet (%s, attr=0x%02X): %s -> %s\n",
         AppendMode ? L"APPEND" : L"REPLACE",
         Attributes,
         Filename,
         VariableName);

  Status = ReadWholeFile (Filename, &Buffer, &BufferSize);
  if (EFI_ERROR (Status) || (Buffer == NULL)) {
    Print (L"[-] Failed to read %s: %r\n", Filename, Status);
    return EFI_ERROR (Status) ? Status : EFI_LOAD_ERROR;
  }

  if (BufferSize < EMPTY_AUTH2_HEADER_SIZE) {
    Print (L"[-] File too small to contain an EFI_VARIABLE_AUTHENTICATION_2 header (%u bytes).\n",
           (UINT32)BufferSize);
    FreePool (Buffer);
    return EFI_INVALID_PARAMETER;
  }

  Auth2 = (EFI_VARIABLE_AUTHENTICATION_2 *)Buffer;
  if ((Auth2->AuthInfo.Hdr.wCertificateType != WIN_CERT_TYPE_EFI_GUID) ||
      !CompareGuid (&Auth2->AuthInfo.CertType, &gEfiCertPkcs7Guid) ||
      (Auth2->AuthInfo.Hdr.dwLength < OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData)) ||
      ((UINTN)Auth2->AuthInfo.Hdr.dwLength > (BufferSize - sizeof (EFI_TIME)))) {
    Print (L"[-] Malformed WIN_CERTIFICATE_UEFI_GUID header inside %s.\n", Filename);
    FreePool (Buffer);
    return EFI_INVALID_PARAMETER;
  }

  Status = gRT->SetVariable (
                  (CHAR16 *)VariableName,
                  (EFI_GUID *)VendorGuid,
                  Attributes,
                  BufferSize,
                  Buffer
                  );
  if (EFI_ERROR (Status)) {
    Print (L"[-] Authenticated update rejected: %r\n", Status);
    Print (L"    Common causes: bad signature, wrong signing key, Replace/Append attribute\n");
    Print (L"    mismatch vs signed TBS bytes, or timestamp rollback vs firmware metadata.\n");
  } else {
    Print (L"[+] Authenticated update applied to %s (%u bytes).\n", VariableName, (UINT32)BufferSize);
  }

  FreePool (Buffer);
  return Status;
}

/**
  Append a single revocation entry (DER X.509 cert or 32-byte Authenticode SHA-256)
  to dbx in Setup Mode using an empty-Auth2 descriptor with EFI_VARIABLE_APPEND_WRITE.
**/
STATIC
VOID
AppendSetupModeDbxRevocation (
  IN CONST VOID      *PayloadBuffer,
  IN UINTN           PayloadSize,
  IN CONST EFI_GUID  *SigTypeGuid,
  IN UINT32          SingleRecordSize
  )
{
  EFI_STATUS          Status;
  EFI_SIGNATURE_LIST  *NewEslBlock;
  UINTN               NewEslSize;
  EFI_SIGNATURE_DATA  *SigData;

  NewEslSize  = sizeof (EFI_SIGNATURE_LIST) + SingleRecordSize;
  NewEslBlock = AllocateZeroPool (NewEslSize);
  if (NewEslBlock == NULL) {
    Print (L"[-] Out of memory building dbx EFI_SIGNATURE_LIST.\n");
    return;
  }

  CopyGuid (&NewEslBlock->SignatureType, SigTypeGuid);
  NewEslBlock->SignatureListSize   = (UINT32)NewEslSize;
  NewEslBlock->SignatureHeaderSize = 0;
  NewEslBlock->SignatureSize       = SingleRecordSize;

  SigData = (EFI_SIGNATURE_DATA *)(NewEslBlock + 1);
  // Deterministic laboratory owner GUID so repeated lab runs stay comparable.
  SigData->SignatureOwner.Data1 = 0xA5A5A5A5;
  CopyMem (SigData->SignatureData, PayloadBuffer, PayloadSize);

  Status = SetVariableWithEmptyAuth2 (
             L"dbx",
             &gEfiImageSecurityDatabaseGuid,
             AUTH2_APPEND_ATTRS,
             NewEslBlock,
             NewEslSize
             );
  if (EFI_ERROR (Status)) {
    Print (L"[-] Failed to append entry to dbx: %r\n", Status);
  } else {
    Print (L"[+] Appended %u-byte EFI_SIGNATURE_LIST block to dbx.\n", (UINT32)NewEslSize);
  }

  FreePool (NewEslBlock);
}

/**
  Validate a candidate certificate (DER X.509) or 32-byte hash file and append to dbx.
**/
STATIC
VOID
ProcessFileForBlacklist (
  IN CONST CHAR16  *Filename,
  IN BOOLEAN       IsHashMode
  )
{
  EFI_STATUS  Status;
  VOID        *ReadBuffer;
  UINTN       FileSize;
  CONST UINT8 *Bytes;

  Status = ReadWholeFile (Filename, &ReadBuffer, &FileSize);
  if (EFI_ERROR (Status) || (ReadBuffer == NULL) || (FileSize == 0)) {
    Print (L"[-] Unable to read %s: %r\n", Filename, Status);
    if (ReadBuffer != NULL) {
      FreePool (ReadBuffer);
    }
    return;
  }

  Bytes = (CONST UINT8 *)ReadBuffer;
  if (IsHashMode) {
    if (FileSize != 32) {
      Print (L"[-] Raw SHA-256 Authenticode hash files must be exactly 32 bytes (got %u).\n",
             (UINT32)FileSize);
    } else {
      AppendSetupModeDbxRevocation (ReadBuffer, FileSize, &gEfiCertSha256Guid, 16 + 32);
    }
  } else {
    // UEFI gEfiCertX509Guid requires DER-encoded ASN.1 X.509 (leading 0x30), not PEM text.
    if ((FileSize >= 11) && (CompareMem (Bytes, "-----BEGIN ", 11) == 0)) {
      Print (L"[-] %s is PEM-encoded text. Convert to DER first:\n", Filename);
      Print (L"    openssl x509 -in cert.crt -outform DER -out cert.cer\n");
    } else if (Bytes[0] != 0x30) {
      Print (L"[-] %s does not start with DER SEQUENCE tag 0x30.\n", Filename);
    } else {
      AppendSetupModeDbxRevocation (ReadBuffer, FileSize, &gEfiCertX509Guid, (UINT32)(16 + FileSize));
    }
  }

  FreePool (ReadBuffer);
}

/**
  Interactive Setup Mode dbx blacklist submenu.
**/
STATIC
VOID
RunBlacklistManagerMenu (
  VOID
  )
{
  EFI_INPUT_KEY  Key;
  UINTN          SelectionIdx;
  UINTN          EventIdx;
  UINT8          SetupMode;

  QuerySecureBootFlags (&SetupMode, NULL);
  if (SetupMode != 1) {
    Print (L"[-] System is in USER MODE. Revoking into dbx requires a KEK-signed .auth packet.\n");
    Print (L"    Build one with: ./generate_auth_update.sh <target> dbx --append --dynamic\n");
    Print (L"    Then apply via Option [2] (Append mode).\n");
    return;
  }

  gST->ConOut->ClearScreen (gST->ConOut);
  Print (L"=== Setup Mode dbx Blacklist Manager ===\n\n");
  Print (L"  [1] Revoke by DER X.509 certificate (.cer / .crt)\n");
  Print (L"  [2] Revoke by 32-byte PE/COFF Authenticode SHA-256 hash (.bin / .hash)\n");
  Print (L"  [Q] Cancel\n");

  gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
  if (EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    return;
  }

  if (Key.UnicodeChar == L'1') {
    PopulateFilteredFileList (L".cer", L".crt");
    SelectionIdx = RunInteractiveScrollMenu (L"Select DER X.509 Certificate to Revoke in dbx");
    if (SelectionIdx != MENU_CANCELLED) {
      ProcessFileForBlacklist (mFileList[SelectionIdx], FALSE);
    }
  } else if (Key.UnicodeChar == L'2') {
    PopulateFilteredFileList (L".bin", L".hash");
    SelectionIdx = RunInteractiveScrollMenu (L"Select 32-Byte Authenticode SHA-256 Hash to Revoke in dbx");
    if (SelectionIdx != MENU_CANCELLED) {
      ProcessFileForBlacklist (mFileList[SelectionIdx], TRUE);
    }
  } else {
    Print (L"[*] Cancelled.\n");
  }
}

/**
  Clear Secure Boot databases (dbx, db, KEK, PK) in Setup Mode using empty-payload
  Auth2 deletes, printing the status of every individual SetVariable call.
**/
STATIC
VOID
ExecuteEmergencyDatabaseWipe (
  VOID
  )
{
  UINT8       SetupMode;
  EFI_STATUS  StDbx;
  EFI_STATUS  StDb;
  EFI_STATUS  StKek;
  EFI_STATUS  StPk;

  QuerySecureBootFlags (&SetupMode, NULL);
  if (SetupMode != 1) {
    Print (L"[-] System is in USER MODE. Firmware will reject unsigned database wipes.\n");
    Print (L"    To clear PK in User Mode, apply a PK-signed empty-payload .auth via Option [2],\n");
    Print (L"    or reset the QEMU variable store with: ./run_qemu.sh --reset-vars\n");
    return;
  }

  Print (L"[!] Clearing Secure Boot databases in Setup Mode (empty-payload Auth2 deletes)...\n");
  StDbx = SetVariableWithEmptyAuth2 (L"dbx", &gEfiImageSecurityDatabaseGuid, AUTH2_REPLACE_ATTRS, NULL, 0);
  StDb  = SetVariableWithEmptyAuth2 (L"db",  &gEfiImageSecurityDatabaseGuid, AUTH2_REPLACE_ATTRS, NULL, 0);
  StKek = SetVariableWithEmptyAuth2 (L"KEK", &gEfiGlobalVariableGuid,        AUTH2_REPLACE_ATTRS, NULL, 0);
  StPk  = SetVariableWithEmptyAuth2 (L"PK",  &gEfiGlobalVariableGuid,        AUTH2_REPLACE_ATTRS, NULL, 0);

  Print (L"  dbx : %r\n", StDbx);
  Print (L"  db  : %r\n", StDb);
  Print (L"  KEK : %r\n", StKek);
  Print (L"  PK  : %r\n", StPk);
}

STATIC
CHAR16
PromptVariableTarget (
  VOID
  )
{
  EFI_INPUT_KEY  Key;
  UINTN          EventIdx;

  Print (L"Select destination variable:\n");
  Print (L"  [P] PK     [K] KEK     [D] db     [X] dbx     [Q] Cancel\n");
  gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
  if (EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    return L'q';
  }
  return Key.UnicodeChar;
}

STATIC
BOOLEAN
PromptAppendMode (
  VOID
  )
{
  EFI_INPUT_KEY  Key;
  UINTN          EventIdx;

  Print (L"Select write attribute mode (must match the flags signed into the .auth packet):\n");
  Print (L"  [R] Replace (0x27, default)     [A] Append (0x67, EFI_VARIABLE_APPEND_WRITE)\n");
  gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
  if (EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    return FALSE;
  }
  return (Key.UnicodeChar == L'A') || (Key.UnicodeChar == L'a');
}

STATIC
VOID
InspectBootAndPersistenceVariables (
  VOID
  )
{
  UINTN       Size;
  EFI_STATUS  Status;
  UINT16      *Order;
  UINTN       Count;
  UINTN       Idx;
  UINT16      BootNext;

  Print (L"\n=== UEFI Boot / Driver / Shim Persistence Variable Audit ===\n");
  Size   = sizeof (BootNext);
  Status = gRT->GetVariable (L"BootNext", &gEfiGlobalVariableGuid, NULL, &Size, &BootNext);
  if (!EFI_ERROR (Status)) {
    Print (L"  [!] BootNext    : 0x%04X (one-shot boot override ACTIVE)\n", BootNext);
  } else {
    Print (L"  [*] BootNext    : not set\n");
  }

  Size = 0;
  Status = gRT->GetVariable (L"BootOrder", &gEfiGlobalVariableGuid, NULL, &Size, NULL);
  if ((Status == EFI_BUFFER_TOO_SMALL) && (Size >= sizeof (UINT16))) {
    Order = AllocatePool (Size);
    if ((Order != NULL) && !EFI_ERROR (gRT->GetVariable (L"BootOrder", &gEfiGlobalVariableGuid, NULL, &Size, Order))) {
      Count = Size / sizeof (UINT16);
      Print (L"  [*] BootOrder   : %u entry(ies):", (UINT32)Count);
      for (Idx = 0; Idx < Count && Idx < 8; Idx++) {
        Print (L" %04X", Order[Idx]);
      }
      Print (L"\n");
    }
    if (Order != NULL) FreePool (Order);
  }

  Size = 0;
  Status = gRT->GetVariable (L"DriverOrder", &gEfiGlobalVariableGuid, NULL, &Size, NULL);
  if ((Status == EFI_BUFFER_TOO_SMALL) && (Size >= sizeof (UINT16))) {
    Order = AllocatePool (Size);
    if ((Order != NULL) && !EFI_ERROR (gRT->GetVariable (L"DriverOrder", &gEfiGlobalVariableGuid, NULL, &Size, Order))) {
      Count = Size / sizeof (UINT16);
      Print (L"  [!] DriverOrder : %u entry(ies):", (UINT32)Count);
      for (Idx = 0; Idx < Count && Idx < 8; Idx++) {
        Print (L" Driver%04X", Order[Idx]);
      }
      Print (L"\n");
      for (Idx = 0; Idx < Count && Idx < 8; Idx++) {
        CHAR16  DrvName[16];
        UINTN   OptSize;
        UINT8   *OptBuf;

        UnicodeSPrint (DrvName, sizeof (DrvName), L"Driver%04X", Order[Idx]);
        OptSize = 0;
        if (gRT->GetVariable (DrvName, &gEfiGlobalVariableGuid, NULL, &OptSize, NULL) == EFI_BUFFER_TOO_SMALL &&
            OptSize >= 8 && OptSize <= 4096) {
          OptBuf = AllocateZeroPool (OptSize + 2);
          if (OptBuf != NULL) {
            if (!EFI_ERROR (gRT->GetVariable (DrvName, &gEfiGlobalVariableGuid, NULL, &OptSize, OptBuf))) {
              Print (L"      -> %s : \"%s\" (%u bytes)\n", DrvName, (CHAR16 *)(OptBuf + 6), (UINT32)OptSize);
            }
            FreePool (OptBuf);
          }
        }
      }
    }
    if (Order != NULL) FreePool (Order);
  } else {
    Print (L"  [*] DriverOrder : none\n");
  }

  Size = 0;
  Status = gRT->GetVariable (L"MokList", &mShimLockGuid, NULL, &Size, NULL);
  Print (L"  [*] MokList     : %s (%u bytes)\n", (Status == EFI_BUFFER_TOO_SMALL) ? L"present" : L"absent", (UINT32)Size);

  Size = 0;
  Status = gRT->GetVariable (L"SbatLevel", &mShimLockGuid, NULL, &Size, NULL);
  Print (L"  [*] SbatLevel   : %s (%u bytes)\n", (Status == EFI_BUFFER_TOO_SMALL) ? L"present" : L"absent", (UINT32)Size);
}

STATIC
VOID
RunUefi27ModeTransitionMenu (
  VOID
  )
{
  UINT8       AuditMode;
  UINT8       DeployedMode;
  UINT8       SetupMode;
  UINT8       Val;
  EFI_STATUS  Status;
  EFI_INPUT_KEY Key;
  UINTN       EventIdx;

  QuerySecureBootFlags (&SetupMode, NULL);
  AuditMode    = ReadGlobalByteOrZero (L"AuditMode", NULL);
  DeployedMode = ReadGlobalByteOrZero (L"DeployedMode", NULL);
  Print (L"\n=== UEFI 2.7+ AuditMode / DeployedMode State Machine ===\n");
  Print (L"  Current: SetupMode=%u  AuditMode=%u  DeployedMode=%u\n", SetupMode, AuditMode, DeployedMode);
  Print (L"  [A] Request AuditMode=1     [D] Request DeployedMode=1     [Q] Cancel\n");
  gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
  if (EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    return;
  }
  Val = 1;
  if ((Key.UnicodeChar == L'A') || (Key.UnicodeChar == L'a')) {
    Status = gRT->SetVariable (L"AuditMode", &gEfiGlobalVariableGuid,
                               EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Val), &Val);
    Print (L"  SetVariable(AuditMode=1) -> %r\n", Status);
  } else if ((Key.UnicodeChar == L'D') || (Key.UnicodeChar == L'd')) {
    Status = gRT->SetVariable (L"DeployedMode", &gEfiGlobalVariableGuid,
                               EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Val), &Val);
    Print (L"  SetVariable(DeployedMode=1) -> %r\n", Status);
  } else {
    Print (L"  [*] Cancelled.\n");
  }
}

/**
  UEFI application entry point.
**/
EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_INPUT_KEY  Key;
  UINTN          SelectionIdx;
  UINTN          EventIdx;
  CHAR16         Which;
  BOOLEAN        AppendMode;

  mAppImageHandle = ImageHandle;

  while (TRUE) {
    gST->ConOut->ClearScreen (gST->ConOut);
    gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTMAGENTA, EFI_BLACK));
    Print (L"\x2554" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2557" L"\n");
    gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTCYAN, EFI_BLACK));
    Print (L"\x2551" L"  \x2591" L"\x2588" L"\x2580" L"\x2584" L"\x2591" L"\x2588" L"\x2580" L"\x2588" L"\x2591" L"\x2588" L"\x2580" L"\x2588" L"\x2591" L"\x2580" L"\x2588" L"\x2580" L"\x2591" L"\x2580" L"\x2588" L"\x2580" L"\x2591" L"\x2588" L"\x2580" L"\x2584" L"\x2591" L"\x2588" L"\x2591" L"\x2588" L"\x2591" L"\x2588" L"\x2580" L"\x2580" L"\x2591" L"\x2580" L"\x2588" L"\x2580" L"   T O O L K I T        \x2551" L"\n");
    Print (L"\x2551" L"  \x2591" L"\x2588" L"\x2580" L"\x2584" L"\x2591" L"\x2588" L"\x2591" L"\x2588" L"\x2591" L"\x2588" L"\x2591" L"\x2588" L"\x2591" L"\x2591" L"\x2588" L"\x2591" L"\x2591" L"\x2591" L"\x2588" L"\x2591" L"\x2591" L"\x2588" L"\x2580" L"\x2584" L"\x2591" L"\x2588" L"\x2591" L"\x2588" L"\x2591" L"\x2580" L"\x2580" L"\x2588" L"\x2591" L"\x2591" L"\x2588" L"\x2591" L"   UEFI \x00B7" L" TPM \x00B7" L" VBS     \x2551" L"\n");
    Print (L"\x2551" L"  \x2591" L"\x2580" L"\x2580" L"\x2591" L"\x2591" L"\x2580" L"\x2580" L"\x2580" L"\x2591" L"\x2580" L"\x2580" L"\x2580" L"\x2591" L"\x2591" L"\x2580" L"\x2591" L"\x2591" L"\x2591" L"\x2580" L"\x2591" L"\x2591" L"\x2580" L"\x2591" L"\x2580" L"\x2591" L"\x2580" L"\x2580" L"\x2580" L"\x2591" L"\x2580" L"\x2580" L"\x2580" L"\x2591" L"\x2591" L"\x2580" L"\x2591" L"   v1.0 \x00B7" L" SecureManager \x2551" L"\n");
    gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTMAGENTA, EFI_BLACK));
    Print (L"\x255A" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x2550" L"\x255D" L"\n");
    gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_WHITE, EFI_BLACK));
    Print (L"  BootTrust Toolkit version 1.0 - Damian Andres Ulanowicz (2026)\n");
    gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTGRAY, EFI_BLACK));
    Print (L"[+] BootTrust Toolkit SecureManagerApp\n");
    PrintSecureBootSummary ();
    Print (L"Select operation:\n");
    Print (L"  [1] Enroll raw .esl into KEK/db/dbx (Setup Mode, empty Auth2 header)\n");
    Print (L"  [2] Apply signed .auth update to PK/KEK/db/dbx (Replace 0x27 or Append 0x67)\n");
    Print (L"  [3] Blacklist Manager (Setup Mode dbx append via DER cert or 32B SHA-256)\n");
    Print (L"  [4] Clear Secure Boot variables (Setup Mode)\n");
    Print (L"  [5] Audit BootOrder / BootNext / DriverOrder / MokList / SbatLevel\n");
    Print (L"  [6] UEFI 2.7+ AuditMode / DeployedMode state transition test\n");
    Print (L"  [S] Refresh Secure Boot state and database summary\n");
    Print (L"  [Q] Exit to UEFI Shell\n\n");

    gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
    if (EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
      continue;
    }

    if (Key.UnicodeChar == L'1') {
      if (EFI_ERROR (PopulateFilteredFileList (L".esl", NULL))) {
        Print (L"[-] Unable to enumerate files on this volume.\n");
        SelectionIdx = MENU_CANCELLED;
      } else {
        SelectionIdx = RunInteractiveScrollMenu (L"Select .esl File for Setup Mode Enrollment");
      }
      if (SelectionIdx != MENU_CANCELLED) {
        Which = PromptVariableTarget ();
        if ((Which == L'P') || (Which == L'p')) {
          ExecuteSetupModeEslEnrollment (mFileList[SelectionIdx], L"PK", &gEfiGlobalVariableGuid);
        } else if ((Which == L'K') || (Which == L'k')) {
          ExecuteSetupModeEslEnrollment (mFileList[SelectionIdx], L"KEK", &gEfiGlobalVariableGuid);
        } else if ((Which == L'D') || (Which == L'd')) {
          ExecuteSetupModeEslEnrollment (mFileList[SelectionIdx], L"db", &gEfiImageSecurityDatabaseGuid);
        } else if ((Which == L'X') || (Which == L'x')) {
          ExecuteSetupModeEslEnrollment (mFileList[SelectionIdx], L"dbx", &gEfiImageSecurityDatabaseGuid);
        } else {
          Print (L"[*] Cancelled.\n");
        }
      }
    } else if (Key.UnicodeChar == L'2') {
      if (EFI_ERROR (PopulateFilteredFileList (L".auth", NULL))) {
        Print (L"[-] Unable to enumerate files on this volume.\n");
        SelectionIdx = MENU_CANCELLED;
      } else {
        SelectionIdx = RunInteractiveScrollMenu (L"Select Signed .auth Packet");
      }
      if (SelectionIdx != MENU_CANCELLED) {
        Which = PromptVariableTarget ();
        if ((Which == L'P') || (Which == L'p')) {
          ExecuteAuthUpdate (mFileList[SelectionIdx], L"PK", &gEfiGlobalVariableGuid, FALSE);
        } else if ((Which == L'K') || (Which == L'k')) {
          AppendMode = PromptAppendMode ();
          ExecuteAuthUpdate (mFileList[SelectionIdx], L"KEK", &gEfiGlobalVariableGuid, AppendMode);
        } else if ((Which == L'D') || (Which == L'd')) {
          AppendMode = PromptAppendMode ();
          ExecuteAuthUpdate (mFileList[SelectionIdx], L"db", &gEfiImageSecurityDatabaseGuid, AppendMode);
        } else if ((Which == L'X') || (Which == L'x')) {
          AppendMode = PromptAppendMode ();
          ExecuteAuthUpdate (mFileList[SelectionIdx], L"dbx", &gEfiImageSecurityDatabaseGuid, AppendMode);
        } else {
          Print (L"[*] Cancelled.\n");
        }
      }
    } else if (Key.UnicodeChar == L'3') {
      RunBlacklistManagerMenu ();
    } else if (Key.UnicodeChar == L'4') {
      ExecuteEmergencyDatabaseWipe ();
    } else if (Key.UnicodeChar == L'5') {
      InspectBootAndPersistenceVariables ();
    } else if (Key.UnicodeChar == L'6') {
      RunUefi27ModeTransitionMenu ();
    } else if ((Key.UnicodeChar == L'S') || (Key.UnicodeChar == L's') ||
               (Key.UnicodeChar == L'T') || (Key.UnicodeChar == L't')) {
      continue;
    } else if ((Key.UnicodeChar == L'q') || (Key.UnicodeChar == L'Q') || (Key.ScanCode == SCAN_ESC)) {
      break;
    } else {
      Print (L"[-] Unrecognized selection.\n");
    }

    Print (L"\nPress any key to return to main menu...");
    gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
    gST->ConIn->ReadKeyStroke (gST->ConIn, &Key);
  }

  return EFI_SUCCESS;
}
