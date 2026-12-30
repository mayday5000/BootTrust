/** @file
  BootTrust Toolkit — uefi/SignatureParserApp/SignatureParserApp.c

  On-device UEFI inspection utility for Secure Boot signature artifacts:
    - .auth : EFI_VARIABLE_AUTHENTICATION_2 envelopes (prints EFI_TIME,
              WIN_CERTIFICATE_UEFI_GUID header, PKCS#7 length, and inner ESL).
    - .esl  : EFI_SIGNATURE_LIST chains (EFI_CERT_X509_GUID, EFI_CERT_SHA256_GUID,
              and EFI_CERT_X509_SHA256_GUID with owner GUIDs, hashes, and
              TimeOfRevocation).
    - .cer / .crt : X.509 certificates (detects DER ASN.1 SEQUENCE vs PEM text).
    - .p7b  : Detached PKCS#7/CMS SignedData blobs (validates ASN.1 SEQUENCE and
              id-signedData OID 1.2.840.113549.1.7.2).

  Also prints the UEFI Image Loader three-gate enforcement diagram.
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Guid/FileInfo.h>
#include <Guid/ImageAuthentication.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>

#define MAX_FILES         64
#define MAX_FILENAME_LEN  256
#define MENU_CANCELLED    ((UINTN)-1)

#define EMPTY_AUTH2_HEADER_SIZE \
  (OFFSET_OF (EFI_VARIABLE_AUTHENTICATION_2, AuthInfo) + \
   OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData))

// DER encoding of OID 1.2.840.113549.1.7.2 (pkcs7-signedData).
STATIC CONST UINT8  mOidSignedData[11] = {
  0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02
};

// EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID {6dcbd5ed-e82d-4c44-bda1-7194199ad92a}.
STATIC EFI_GUID  mFmpCapsuleGuid = {
  0x6dcbd5ed, 0xe82d, 0x4c44, { 0xbd, 0xa1, 0x71, 0x94, 0x19, 0x9a, 0xd9, 0x2a }
};

STATIC EFI_HANDLE  mAppImageHandle = NULL;
STATIC CHAR16      mFileList[MAX_FILES][MAX_FILENAME_LEN];
STATIC UINTN       mFileCount = 0;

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
  Bounds-safe case-insensitive suffix matcher. Never underflows on short filenames.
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

STATIC
VOID
LogSecureBootFlowDiagram (
  VOID
  )
{
  Print (L"\n=========================================================================\n");
  Print (L"         UEFI SECURE BOOT IMAGE LOADER ENFORCEMENT GATES                 \n");
  Print (L"=========================================================================\n");
  Print (L"[ Attempt to Load Image.efi ]\n");
  Print (L"            |\n");
  Print (L"            v\n");
  Print (L"  GATE 1: Authenticode Hash in 'dbx'      --> Found? --> [ BLOCK ]\n");
  Print (L"            | Not Found\n");
  Print (L"            v\n");
  Print (L"  GATE 2: Signer Cert / TBS in 'dbx'      --> Found? --> [ BLOCK ]\n");
  Print (L"            | Not Found\n");
  Print (L"            v\n");
  Print (L"  GATE 3: Hash or Signer Cert in 'db'     --> Found? --> [ ALLOW ]\n");
  Print (L"            | Not Found\n");
  Print (L"            v\n");
  Print (L"        [ BLOCK ]\n");
  Print (L"=========================================================================\n\n");
}

/**
  Open the root directory of the SimpleFileSystem volume that launched this app,
  falling back to LocateProtocol only if LoadedImage->DeviceHandle lacks one.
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

STATIC
VOID
ScanParserDir (
  IN EFI_FILE_PROTOCOL  *Root,
  IN CONST CHAR16       *SubDir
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

    if (HasExtensionInsensitive (FileInfo->FileName, L".esl")  ||
        HasExtensionInsensitive (FileInfo->FileName, L".auth") ||
        HasExtensionInsensitive (FileInfo->FileName, L".cer")  ||
        HasExtensionInsensitive (FileInfo->FileName, L".crt")  ||
        HasExtensionInsensitive (FileInfo->FileName, L".p7b")  ||
        HasExtensionInsensitive (FileInfo->FileName, L".cap")) {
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

STATIC
EFI_STATUS
PopulateParserFileList (
  VOID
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

  ScanParserDir (Root, NULL);
  ScanParserDir (Root, L"certs");
  ScanParserDir (Root, L"certs\\extracted");
  ScanParserDir (Root, L"efi\\boottrust");

  Root->Close (Root);
  return EFI_SUCCESS;
}

STATIC
UINTN
RunParserScrollMenu (
  VOID
  )
{
  EFI_INPUT_KEY  Key;
  UINTN          SelectedIndex;
  UINTN          Index;

  if (mFileCount == 0) {
    Print (L"[-] No .esl / .auth / .cer / .crt / .p7b files found on this volume.\n");
    return MENU_CANCELLED;
  }

  SelectedIndex = 0;
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);
  while (TRUE) {
    gST->ConOut->ClearScreen (gST->ConOut);
    Print (L"=== SignatureParserApp File Selection ===\n");
    Print (L"(Up/Down to navigate, Enter to inspect, Esc or Q to quit)\n\n");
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
      gST->ConOut->EnableCursor (gST->ConOut, TRUE);
      return MENU_CANCELLED;
    } else if (Key.UnicodeChar == CHAR_CARRIAGE_RETURN) {
      gST->ConOut->EnableCursor (gST->ConOut, TRUE);
      return SelectedIndex;
    }
  }
}

STATIC
VOID
PrintHexBytes (
  IN CONST UINT8  *Data,
  IN UINTN        Len
  )
{
  UINTN  Idx;

  for (Idx = 0; Idx < Len; Idx++) {
    Print (L"%02X", Data[Idx]);
  }
}

/**
  Decode an EFI_SIGNATURE_LIST chain with strict underflow and bounds checks.
**/
STATIC
VOID
DecodeSignaturePayload (
  IN CONST VOID  *Buffer,
  IN UINTN       Size
  )
{
  CONST UINT8  *Pointer;
  UINTN        Remainder;
  UINT32       BlockNum;

  if ((Buffer == NULL) || (Size == 0)) {
    Print (L"[*] Empty payload (0 bytes).\n");
    return;
  }

  Pointer   = (CONST UINT8 *)Buffer;
  Remainder = Size;
  BlockNum  = 0;

  while (Remainder >= sizeof (EFI_SIGNATURE_LIST)) {
    CONST EFI_SIGNATURE_LIST  *SigList;
    CONST UINT8               *EntryPtr;
    UINTN                     PayloadLen;
    UINT32                    Count;
    UINT32                    Index;

    SigList = (CONST EFI_SIGNATURE_LIST *)Pointer;
    if ((SigList->SignatureListSize < sizeof (EFI_SIGNATURE_LIST)) ||
        (SigList->SignatureListSize > Remainder)) {
      Print (L"[-] Malformed SignatureListSize (%u) with %u bytes remaining.\n",
             SigList->SignatureListSize, (UINT32)Remainder);
      break;
    }
    if (SigList->SignatureHeaderSize > (SigList->SignatureListSize - sizeof (EFI_SIGNATURE_LIST))) {
      Print (L"[-] Malformed SignatureHeaderSize (%u).\n", SigList->SignatureHeaderSize);
      break;
    }
    PayloadLen = SigList->SignatureListSize - sizeof (EFI_SIGNATURE_LIST) - SigList->SignatureHeaderSize;
    if ((SigList->SignatureSize < sizeof (EFI_GUID)) || (SigList->SignatureSize > PayloadLen)) {
      Print (L"[-] Malformed SignatureSize (%u) for payload length %u.\n",
             SigList->SignatureSize, (UINT32)PayloadLen);
      break;
    }

    BlockNum++;
    Count = (UINT32)(PayloadLen / SigList->SignatureSize);
    Print (L"\n[Block #%u]\n", BlockNum);
    Print (L"  List Size   : %u bytes (header=%u, record=%u, entries=%u)\n",
           SigList->SignatureListSize, SigList->SignatureHeaderSize, SigList->SignatureSize, Count);
    Print (L"  Type GUID   : %g ", &SigList->SignatureType);
    if (CompareGuid (&SigList->SignatureType, &gEfiCertX509Guid)) {
      Print (L"(EFI_CERT_X509)\n");
    } else if (CompareGuid (&SigList->SignatureType, &gEfiCertSha256Guid)) {
      Print (L"(EFI_CERT_SHA256 - PE/COFF image hash)\n");
    } else if (CompareGuid (&SigList->SignatureType, &gEfiCertX509Sha256Guid)) {
      Print (L"(EFI_CERT_X509_SHA256 - TBSCertificate hash + revocation time)\n");
    } else {
      Print (L"(Other)\n");
    }

    EntryPtr = Pointer + sizeof (EFI_SIGNATURE_LIST) + SigList->SignatureHeaderSize;
    for (Index = 0; Index < Count; Index++) {
      CONST EFI_SIGNATURE_DATA  *SigEntry;
      UINTN                     DataLen;

      SigEntry = (CONST EFI_SIGNATURE_DATA *)EntryPtr;
      DataLen  = SigList->SignatureSize - sizeof (EFI_GUID);
      Print (L"    [Entry #%u] Owner GUID: %g\n", Index + 1, &SigEntry->SignatureOwner);

      if (CompareGuid (&SigList->SignatureType, &gEfiCertSha256Guid) && (DataLen >= 32)) {
        Print (L"      SHA-256 : ");
        PrintHexBytes (SigEntry->SignatureData, 32);
        Print (L"\n");
      } else if (CompareGuid (&SigList->SignatureType, &gEfiCertX509Sha256Guid) && (DataLen >= 48)) {
        CONST EFI_TIME  *RevTime;
        Print (L"      TBS SHA-256 : ");
        PrintHexBytes (SigEntry->SignatureData, 32);
        Print (L"\n");
        RevTime = (CONST EFI_TIME *)(SigEntry->SignatureData + 32);
        Print (L"      Revoked At  : %04u-%02u-%02u %02u:%02u:%02u UTC\n",
               RevTime->Year, RevTime->Month, RevTime->Day,
               RevTime->Hour, RevTime->Minute, RevTime->Second);
      } else if (CompareGuid (&SigList->SignatureType, &gEfiCertX509Guid)) {
        Print (L"      X.509 DER   : %u bytes (inspect full fields with verify_signatures.sh x509)\n",
               (UINT32)DataLen);
      } else {
        Print (L"      Data        : %u bytes\n", (UINT32)DataLen);
      }

      EntryPtr += SigList->SignatureSize;
    }

    Pointer   += SigList->SignatureListSize;
    Remainder -= SigList->SignatureListSize;
  }

  if ((BlockNum == 0) && (Remainder > 0)) {
    Print (L"[-] No valid EFI_SIGNATURE_LIST blocks found (%u bytes).\n", (UINT32)Size);
  }
}

/**
  Inspect a standalone X.509 certificate (.cer / .crt) in DER or PEM form.
**/
STATIC
VOID
InspectCertificateFile (
  IN CONST UINT8  *Bytes,
  IN UINTN        Size
  )
{
  UINTN  PreviewLen;

  Print (L"[+] Detected standalone X.509 certificate file (%u bytes)\n", (UINT32)Size);
  if ((Size >= 11) && (CompareMem (Bytes, "-----BEGIN ", 11) == 0)) {
    Print (L"    Encoding : PEM ASCII armor (UEFI enrollment requires DER via cert-to-efi-sig-list)\n");
  } else if ((Size >= 2) && (Bytes[0] == 0x30)) {
    Print (L"    Encoding : DER ASN.1 SEQUENCE (0x30)\n");
    PreviewLen = (Size < 32) ? Size : 32;
    Print (L"    Leading  : ");
    PrintHexBytes (Bytes, PreviewLen);
    Print (L"\n");
  } else {
    Print (L"    Encoding : Unrecognized certificate encoding.\n");
  }
  Print (L"    Tip      : Use ./verify_signatures.sh x509 <file> on host for subject/issuer/fingerprint.\n");
}

/**
  Inspect a detached PKCS#7 / CMS SignedData container (.p7b).
**/
STATIC
VOID
InspectPkcs7File (
  IN CONST UINT8  *Bytes,
  IN UINTN        Size
  )
{
  BOOLEAN  FoundOid;
  UINTN    Idx;
  UINTN    PreviewLen;

  Print (L"[+] Detected PKCS#7 / CMS signature file (%u bytes)\n", (UINT32)Size);
  if ((Size >= 2) && (Bytes[0] == 0x30)) {
    Print (L"    Encoding : DER ASN.1 SEQUENCE (0x30)\n");
  } else {
    Print (L"    Encoding : Non-DER or PEM container\n");
  }

  FoundOid = FALSE;
  if (Size >= sizeof (mOidSignedData)) {
    for (Idx = 0; Idx <= Size - sizeof (mOidSignedData); Idx++) {
      if (CompareMem (Bytes + Idx, mOidSignedData, sizeof (mOidSignedData)) == 0) {
        FoundOid = TRUE;
        break;
      }
    }
  }
  Print (L"    PKCS#7   : id-signedData OID (1.2.840.113549.1.7.2) %s\n",
         FoundOid ? L"present" : L"not found (bare SignedData or non-CMS)");
  PreviewLen = (Size < 32) ? Size : 32;
  Print (L"    Leading  : ");
  PrintHexBytes (Bytes, PreviewLen);
  Print (L"\n");
  Print (L"    Tip      : Use ./verify_signatures.sh p7b <file> or ./extract_certs_to_esl.sh on host.\n");
}

STATIC
VOID
InspectCapsuleFile (
  IN CONST UINT8  *Bytes,
  IN UINTN        Size
  )
{
  CONST EFI_CAPSULE_HEADER  *Hdr;

  if (Size < sizeof (EFI_CAPSULE_HEADER)) {
    Print (L"[-] Capsule file smaller than 28-byte EFI_CAPSULE_HEADER.\n");
    return;
  }
  Hdr = (CONST EFI_CAPSULE_HEADER *)Bytes;
  Print (L"[+] Format: UEFI Capsule (.cap, %u bytes)\n", (UINT32)Size);
  Print (L"    CapsuleGuid : %g %s\n",
         &Hdr->CapsuleGuid,
         CompareGuid (&Hdr->CapsuleGuid, &mFmpCapsuleGuid) ? L"(FMP Capsule)" : L"(Custom)");
  Print (L"    HeaderSize  : %u bytes | Flags: 0x%08X | ImageSize: %u bytes\n",
         Hdr->HeaderSize, Hdr->Flags, Hdr->CapsuleImageSize);
  Print (L"    Tip         : Verify signature & anti-rollback with ./capsule_lab.sh verify on host.\n");
}

/**
  Dispatch inspection by filename extension and header signature.
**/
STATIC
VOID
InspectSelectedFile (
  IN CONST CHAR16  *Filename,
  IN CONST VOID    *Buffer,
  IN UINTN         Size
  )
{
  CONST UINT8                    *Ptr;
  CONST EFI_VARIABLE_AUTHENTICATION_2  *Auth2;

  Ptr = (CONST UINT8 *)Buffer;

  if (HasExtensionInsensitive (Filename, L".cap")) {
    InspectCapsuleFile (Ptr, Size);
    return;
  }
  if (HasExtensionInsensitive (Filename, L".cer") || HasExtensionInsensitive (Filename, L".crt")) {
    InspectCertificateFile (Ptr, Size);
    return;
  }
  if (HasExtensionInsensitive (Filename, L".p7b")) {
    InspectPkcs7File (Ptr, Size);
    return;
  }

  if (Size >= EMPTY_AUTH2_HEADER_SIZE) {
    Auth2 = (CONST EFI_VARIABLE_AUTHENTICATION_2 *)Ptr;
    if ((Auth2->AuthInfo.Hdr.wCertificateType == WIN_CERT_TYPE_EFI_GUID) &&
        CompareGuid (&Auth2->AuthInfo.CertType, &gEfiCertPkcs7Guid) &&
        (Auth2->AuthInfo.Hdr.dwLength >= OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData)) &&
        ((UINTN)Auth2->AuthInfo.Hdr.dwLength <= (Size - sizeof (EFI_TIME)))) {
      UINTN  HeaderOffset;
      UINTN  Pkcs7Bytes;

      HeaderOffset = sizeof (EFI_TIME) + (UINTN)Auth2->AuthInfo.Hdr.dwLength;
      Pkcs7Bytes   = (UINTN)Auth2->AuthInfo.Hdr.dwLength - OFFSET_OF (WIN_CERTIFICATE_UEFI_GUID, CertData);
      Print (L"[+] Format: EFI_VARIABLE_AUTHENTICATION_2 (.auth)\n");
      Print (L"    EFI_TIME  : %04u-%02u-%02u %02u:%02u:%02u UTC\n",
             Auth2->TimeStamp.Year, Auth2->TimeStamp.Month, Auth2->TimeStamp.Day,
             Auth2->TimeStamp.Hour, Auth2->TimeStamp.Minute, Auth2->TimeStamp.Second);
      Print (L"    WIN_CERT  : dwLength=%u, wRevision=0x%04X, PKCS#7=%u bytes\n",
             Auth2->AuthInfo.Hdr.dwLength, Auth2->AuthInfo.Hdr.wRevision, (UINT32)Pkcs7Bytes);
      Print (L"    Payload   : offset=%u, size=%u bytes\n",
             (UINT32)HeaderOffset, (UINT32)(Size - HeaderOffset));
      if (Size > HeaderOffset) {
        DecodeSignaturePayload (Ptr + HeaderOffset, Size - HeaderOffset);
      } else {
        Print (L"    [*] Zero-length payload (signed variable deletion packet).\n");
      }
      return;
    }
  }

  Print (L"[+] Format: EFI Signature List (.esl)\n");
  DecodeSignaturePayload (Buffer, Size);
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
  EFI_STATUS         Status;
  UINTN              Index;
  EFI_FILE_PROTOCOL  *Root;
  EFI_FILE_PROTOCOL  *TargetFile;
  UINTN              InfoSize;
  EFI_FILE_INFO      *FileInfo;
  UINTN              ReadSize;
  VOID               *ReadBuffer;
  EFI_INPUT_KEY      Key;
  UINTN              EventIdx;

  mAppImageHandle = ImageHandle;
  gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTCYAN, EFI_BLACK));
  Print (L"\n");
  Print (L"\x28FF" L"\x28C9" L"\x28C9" L"\x28C9" L"\x2836" L"\x2800" L"\x28F6" L"\x2809" L"\x2809" L"\x2809" L"\x28F6" L"\x2800" L"\x28F6" L"\x2809" L"\x2809" L"\x2809" L"\x28F6" L"\x2800" L"\x2809" L"\x2809" L"\x28FF" L"\x2809" L"\x2809" L"\x2800" L"\x2809" L"\x2809" L"\x28FF" L"\x2809" L"\x2809" L"\x2800" L"\x28FF" L"\x28C9" L"\x28C9" L"\x28C9" L"\x2836" L"\x2800" L"\x28FF" L"\x2800" L"\x2800" L"\x2800" L"\x28FF" L"\x2800" L"\x2836" L"\x28C9" L"\x28C9" L"\x28C9" L"\x2809" L"\x2800" L"\x2809" L"\x2809" L"\x28FF" L"\x2809" L"\x2809" L"\n");
  Print (L"\x283F" L"\x2824" L"\x2824" L"\x2824" L"\x281B" L"\x2800" L"\x281B" L"\x2824" L"\x2824" L"\x2824" L"\x281B" L"\x2800" L"\x281B" L"\x2824" L"\x2824" L"\x2824" L"\x281B" L"\x2800" L"\x2800" L"\x2800" L"\x283F" L"\x2800" L"\x2800" L"\x2800" L"\x2800" L"\x2800" L"\x283F" L"\x2800" L"\x2800" L"\x2800" L"\x283F" L"\x2800" L"\x2809" L"\x2812" L"\x2824" L"\x2800" L"\x281B" L"\x2824" L"\x2824" L"\x2824" L"\x281B" L"\x2800" L"\x2824" L"\x2824" L"\x2824" L"\x2824" L"\x281B" L"\x2800" L"\x2800" L"\x2800" L"\x283F" L"\n");
  gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_WHITE, EFI_BLACK));
  Print (L"  SignatureParserApp - BootTrust Toolkit version 1.0 - Damian Andres Ulanowicz (2026)\n");
  gST->ConOut->SetAttribute (gST->ConOut, EFI_TEXT_ATTR (EFI_LIGHTGRAY, EFI_BLACK));
  LogSecureBootFlowDiagram ();
  Print (L"Press any key to open file picker (Esc or Q to quit)...\n");
  gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
  if (!EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    if ((Key.ScanCode == SCAN_ESC) || (Key.UnicodeChar == L'q') || (Key.UnicodeChar == L'Q')) {
      return EFI_SUCCESS;
    }
  }

  Status = PopulateParserFileList ();
  if (EFI_ERROR (Status)) {
    Print (L"[-] Failed to enumerate volume files: %r\n", Status);
    return Status;
  }

  Index = RunParserScrollMenu ();
  if (Index == MENU_CANCELLED) {
    return EFI_SUCCESS;
  }

  Print (L"\n[*] Inspecting: %s\n", mFileList[Index]);
  Root       = NULL;
  TargetFile = NULL;
  FileInfo   = NULL;
  ReadBuffer = NULL;

  Status = OpenAppVolumeRoot (&Root);
  if (EFI_ERROR (Status) || (Root == NULL)) {
    Print (L"[-] Failed to open volume root: %r\n", Status);
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  Status = Root->Open (Root, &TargetFile, mFileList[Index], EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status) || (TargetFile == NULL)) {
    Print (L"[-] Failed to open %s: %r\n", mFileList[Index], Status);
    Root->Close (Root);
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  InfoSize = sizeof (EFI_FILE_INFO) + MAX_FILENAME_LEN * sizeof (CHAR16);
  FileInfo = AllocatePool (InfoSize);
  if (FileInfo == NULL) {
    Print (L"[-] Out of memory allocating EFI_FILE_INFO.\n");
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_OUT_OF_RESOURCES;
  }

  Status = TargetFile->GetInfo (TargetFile, &gEfiFileInfoGuid, &InfoSize, FileInfo);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    FreePool (FileInfo);
    FileInfo = AllocatePool (InfoSize);
    if (FileInfo == NULL) {
      Print (L"[-] Out of memory allocating EFI_FILE_INFO.\n");
      TargetFile->Close (TargetFile);
      Root->Close (Root);
      return EFI_OUT_OF_RESOURCES;
    }
    Status = TargetFile->GetInfo (TargetFile, &gEfiFileInfoGuid, &InfoSize, FileInfo);
  }
  if (EFI_ERROR (Status)) {
    Print (L"[-] GetInfo failed for %s: %r\n", mFileList[Index], Status);
    FreePool (FileInfo);
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return Status;
  }

  if (FileInfo->FileSize > (16ULL * 1024 * 1024)) {
    Print (L"[-] File exceeds 16 MiB safety limit.\n");
    FreePool (FileInfo);
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_BAD_BUFFER_SIZE;
  }
  ReadSize = (UINTN)FileInfo->FileSize;
  FreePool (FileInfo);

  if (ReadSize == 0) {
    Print (L"[-] File is empty (0 bytes).\n");
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_SUCCESS;
  }

  ReadBuffer = AllocatePool (ReadSize);
  if (ReadBuffer == NULL) {
    Print (L"[-] Out of memory allocating %u bytes.\n", (UINT32)ReadSize);
    TargetFile->Close (TargetFile);
    Root->Close (Root);
    return EFI_OUT_OF_RESOURCES;
  }

  Status = TargetFile->Read (TargetFile, &ReadSize, ReadBuffer);
  TargetFile->Close (TargetFile);
  Root->Close (Root);

  if (EFI_ERROR (Status)) {
    Print (L"[-] Read failed for %s: %r\n", mFileList[Index], Status);
    FreePool (ReadBuffer);
    return Status;
  }

  InspectSelectedFile (mFileList[Index], ReadBuffer, ReadSize);
  FreePool (ReadBuffer);

  Print (L"\nPress any key to return to the UEFI Shell...\n");
  gBS->WaitForEvent (1, &gST->ConIn->WaitForKey, &EventIdx);
  gST->ConIn->ReadKeyStroke (gST->ConIn, &Key);
  return EFI_SUCCESS;
}
