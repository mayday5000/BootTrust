//-------------------------------------------------------------------
// Copyright (C) Microsoft.  All rights reserved.
// Example of verifying the embedded signature of a PE file by using
// the WinVerifyTrust function.
//
// BootTrust Toolkit — win32/WinVerifyTrust.cpp
// Standalone Authenticode verification tool. Returns exit code 0 only
// when WinVerifyTrust verifies the embedded signature (ERROR_SUCCESS),
// and exit code 1 for unsigned, disallowed, untrusted, or missing files.

#ifndef UNICODE
#define UNICODE 1
#endif
#ifndef _UNICODE
#define _UNICODE 1
#endif

#include <windows.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <cstring>
#include <iostream>
#include "PlatformProbe.h"
#include "JsonOutput.h"
#include "Banner.h"

#ifdef _MSC_VER
#pragma comment(lib, "wintrust.lib")
#endif

namespace {

void PrintUsage() {
    std::wcout <<
        L"WinVerifyTrust.exe - Standalone PE Authenticode signature verifier\n\n"
        L"Usage:\n"
        L"  WinVerifyTrust.exe <path-to-pe> [--json]   Verify embedded Authenticode signature\n"
        L"  WinVerifyTrust.exe --probe [--json]        Print firmware type and TPM presence, then exit\n"
        L"  WinVerifyTrust.exe --help         Show this text\n\n"
        L"Exit codes:\n"
        L"  0  Embedded signature is present and verified (or --help / --probe)\n"
        L"  1  File missing, unsigned, untrusted, disallowed, or usage error\n";
}

// Verify the embedded Authenticode signature of pwszSourceFile using
// WINTRUST_ACTION_GENERIC_VERIFY_V2 (no UI, no online revocation checks).
// Inputs:  pwszSourceFile - wide-character path to the PE binary.
// Outputs: TRUE iff WinVerifyTrust returns ERROR_SUCCESS.
BOOL VerifyEmbeddedSignature(LPCWSTR pwszSourceFile, bool asJson) {
    WINTRUST_FILE_INFO fileData{};
    fileData.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileData.pcwszFilePath = pwszSourceFile;

    GUID wvtPolicyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA winTrustData{};
    winTrustData.cbStruct = sizeof(WINTRUST_DATA);
    winTrustData.dwUIChoice = WTD_UI_NONE;
    winTrustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    winTrustData.dwUnionChoice = WTD_CHOICE_FILE;
    winTrustData.dwStateAction = WTD_STATEACTION_VERIFY;
    winTrustData.pFile = &fileData;

    LONG verifyStatus = WinVerifyTrust(nullptr, &wvtPolicyGuid, &winTrustData);
    DWORD lastErr = GetLastError();

    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("path"); j.WStr(pwszSourceFile);
        j.Key("verified"); j.Bool(verifyStatus == ERROR_SUCCESS);
        j.Key("status"); j.Uint(static_cast<ULONG>(verifyStatus));
        j.Key("last_error"); j.Uint(lastErr);
        j.EndObject();
        std::cout << j.Build() << "\n";
    } else {
        switch (verifyStatus) {
            case ERROR_SUCCESS:
                std::wcout << L"[+] The file \"" << pwszSourceFile
                           << L"\" is signed and the signature was verified.\n";
                break;
            case TRUST_E_NOSIGNATURE: {
                HRESULT hr = static_cast<HRESULT>(lastErr);
                if (hr == TRUST_E_NOSIGNATURE ||
                    hr == TRUST_E_SUBJECT_FORM_UNKNOWN ||
                    hr == TRUST_E_PROVIDER_UNKNOWN) {
                    std::wcout << L"[-] The file \"" << pwszSourceFile << L"\" is not signed.\n";
                } else {
                    std::wcerr << L"[-] Signature verification failed for \"" << pwszSourceFile
                               << L"\" (error 0x" << std::hex << static_cast<ULONG>(hr) << std::dec << L").\n";
                }
                break;
            }
            case TRUST_E_EXPLICIT_DISTRUST:
                std::wcout << L"[-] The signature is present, but explicitly disallowed.\n";
                break;
            case TRUST_E_SUBJECT_NOT_TRUSTED:
                std::wcout << L"[-] The signature is present, but not trusted.\n";
                break;
            case CRYPT_E_SECURITY_SETTINGS:
                std::wcout << L"[-] CRYPT_E_SECURITY_SETTINGS: publisher or hash is not trusted by policy.\n";
                break;
            default:
                std::wcout << L"[-] Verification failed with status: 0x"
                           << std::hex << static_cast<ULONG>(verifyStatus) << std::dec << L"\n";
                break;
        }
    }

    winTrustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &wvtPolicyGuid, &winTrustData);
    return verifyStatus == ERROR_SUCCESS ? TRUE : FALSE;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (HasHelpFlag(argc, argv)) {
        PrintUsage();
        return 0;
    }
    bool asJson = false;
    std::wstring target;
    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--json") == 0) {
            asJson = true;
        } else if (target.empty()) {
            target = argv[i];
        } else {
            std::wcerr << L"[-] Expected a single PE file path (or --probe).\n";
            PrintUsage();
            return 1;
        }
    }
    if (target.empty()) {
        std::wcerr << L"[-] Expected a single PE file path (or --probe).\n";
        PrintUsage();
        return 1;
    }

    if (!asJson && target != L"--probe") {
        btt::PrintRandomWin32Banner({27, 44, 49}, "WinVerifyTrust - PE Authenticode Signature Verifier");
    }
    if (!asJson) PrintPlatformProbe();
    if (target == L"--probe") {
        if (asJson) {
            PlatformStatus s = ProbePlatform();
            btt::JsonWriter j;
            j.BeginObject();
            j.Key("firmware"); j.WStr(s.firmwareName);
            j.Key("uefi"); j.Bool(s.uefi);
            j.Key("tpm"); j.Bool(s.tpm);
            j.Key("tpm_version"); j.WStr(s.tpmVersion);
            j.EndObject();
            std::cout << j.Build() << "\n";
        }
        return 0;
    }

    if (GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES) {
        PrintWin32Error(L"Open subject file", GetLastError());
        return 1;
    }

    return VerifyEmbeddedSignature(target.c_str(), asJson) ? 0 : 1;
}
