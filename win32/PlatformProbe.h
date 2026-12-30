#pragma once
// BootTrust Toolkit — win32/PlatformProbe.h
//
// Shared host probe and UEFI Secure Boot namespace helpers for the Win32
// diagnostic executables. Uses kernel32.dll and a runtime load of tbs.dll
// so callers that do not touch TBS or Advapi32 need no extra link libraries.

#include <windows.h>
#include <cwchar>
#include <iostream>

// UEFI Spec Section 32.6.1 variable namespace GUIDs.
// PK, KEK, SecureBoot, and SetupMode live under EFI_GLOBAL_VARIABLE_GUID.
// db, dbx, and dbt live under EFI_IMAGE_SECURITY_DATABASE_GUID.
inline constexpr const wchar_t* EFI_GLOBAL_VARIABLE_GUID =
    L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
inline constexpr const wchar_t* EFI_IMAGE_SECURITY_DATABASE_GUID =
    L"{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}";

// Return the UEFI Spec namespace GUID for a Secure Boot variable name.
// Inputs:  name - NUL-terminated UEFI variable name (e.g., L"PK", L"db").
// Outputs: EFI_IMAGE_SECURITY_DATABASE_GUID for db/dbx/dbt;
//          EFI_GLOBAL_VARIABLE_GUID for PK/KEK/SecureBoot/SetupMode and others.
inline const wchar_t* GetSecureBootVariableGuid(const wchar_t* name) {
    if (!name) return EFI_GLOBAL_VARIABLE_GUID;
    if (_wcsicmp(name, L"db") == 0 ||
        _wcsicmp(name, L"dbx") == 0 ||
        _wcsicmp(name, L"dbt") == 0) {
        return EFI_IMAGE_SECURITY_DATABASE_GUID;
    }
    return EFI_GLOBAL_VARIABLE_GUID;
}

// Print a diagnostic message for a Win32 error code to stderr.
// Inputs:  what - short operation label; err - Win32 GetLastError() code.
inline void PrintWin32Error(const wchar_t* what, DWORD err) {
    std::wcerr << L"[-] " << what << L" failed. Error " << err;
    if (err == ERROR_INVALID_FUNCTION)
        std::wcerr << L" (ERROR_INVALID_FUNCTION: no UEFI runtime variable interface or unsupported operation)";
    else if (err == ERROR_FILE_NOT_FOUND)
        std::wcerr << L" (ERROR_FILE_NOT_FOUND)";
    else if (err == ERROR_PATH_NOT_FOUND)
        std::wcerr << L" (ERROR_PATH_NOT_FOUND: path absent; legacy BIOS boots have no ESP link)";
    else if (err == ERROR_ACCESS_DENIED)
        std::wcerr << L" (ERROR_ACCESS_DENIED: elevate this console or write rejected by firmware/OS)";
    else if (err == ERROR_INVALID_PARAMETER)
        std::wcerr << L" (ERROR_INVALID_PARAMETER)";
    else if (err == ERROR_ENVVAR_NOT_FOUND)
        std::wcerr << L" (ERROR_ENVVAR_NOT_FOUND: UEFI variable does not exist)";
    else if (err == ERROR_PRIVILEGE_NOT_HELD)
        std::wcerr << L" (ERROR_PRIVILEGE_NOT_HELD: SeSystemEnvironmentPrivilege is not held)";
    std::wcerr << L"\n";
}

struct PlatformStatus {
    bool uefi;
    bool tpm;
    const wchar_t* firmwareName;
    const wchar_t* tpmVersion;
};

// Resolve a DLL export cleanly without triggering GCC -Wcast-function-type.
template <typename Fn>
inline Fn ResolveProc(HMODULE mod, const char* name) {
    if (!mod) return nullptr;
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(mod, name)));
}

// Probe the running Windows host for UEFI firmware and TPM 2.0 / 1.2 presence.
// Outputs: PlatformStatus with firmware type (Uefi/Bios/Unknown) and TPM status.
// Failure modes: Missing GetFirmwareType or tbs.dll degrades gracefully to false/unknown.
inline PlatformStatus ProbePlatform() {
    PlatformStatus s{false, false, L"Unknown", L"none"};

    // FirmwareTypeBios = 1, FirmwareTypeUefi = 2 (Windows 8+ kernel32!GetFirmwareType).
    typedef BOOL (WINAPI* GetFirmwareTypeFn)(DWORD*);
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    auto getFirmwareType = ResolveProc<GetFirmwareTypeFn>(kernel, "GetFirmwareType");
    if (getFirmwareType) {
        DWORD kind = 0;
        if (getFirmwareType(&kind)) {
            if (kind == 2) {
                s.uefi = true;
                s.firmwareName = L"Uefi";
            } else if (kind == 1) {
                s.firmwareName = L"Bios";
            } else {
                s.firmwareName = L"Unknown";
            }
        }
    }

    // Per Windows SDK tbs.h, TBS_CONTEXT_PARAMS2.flags bit layout is:
    //   bit 0 (0x1) = requestRaw
    //   bit 1 (0x2) = includeTpm12
    //   bit 2 (0x4) = includeTpm20
    // Probe TPM 2.0 (0x4) first, then TPM 1.2 (0x2). Never set requestRaw alone.
    HMODULE tbs = LoadLibraryW(L"tbs.dll");
    if (tbs) {
        typedef UINT32 (WINAPI* CreateFn)(const void*, void**);
        typedef UINT32 (WINAPI* CloseFn)(void*);
        auto create = ResolveProc<CreateFn>(tbs, "Tbsi_Context_Create");
        auto closeCtx = ResolveProc<CloseFn>(tbs, "Tbsip_Context_Close");
        if (create) {
            struct TbsParams2 {
                UINT32 version;
                UINT32 flags;
            };
            void* ctx = nullptr;
            TbsParams2 p20{2, 0x4};
            if (create(&p20, &ctx) == 0) {
                s.tpm = true;
                s.tpmVersion = L"2.0";
                if (closeCtx && ctx) closeCtx(ctx);
            } else {
                ctx = nullptr;
                TbsParams2 p12{2, 0x2};
                if (create(&p12, &ctx) == 0) {
                    s.tpm = true;
                    s.tpmVersion = L"1.2";
                    if (closeCtx && ctx) closeCtx(ctx);
                }
            }
        }
        FreeLibrary(tbs);
    }
    return s;
}

// Print the host platform probe summary to stdout.
inline void PrintPlatformProbe() {
    PlatformStatus s = ProbePlatform();
    std::wcout << L"[*] Firmware type : " << s.firmwareName << L"\n";
    std::wcout << L"[*] UEFI runtime  : " << (s.uefi ? L"present" : L"not present") << L"\n";
    if (s.tpm) {
        std::wcout << L"[*] TPM device    : present (TPM " << s.tpmVersion << L")\n";
    } else {
        std::wcout << L"[*] TPM device    : not present\n";
    }
}

// Return true if an explicit help flag (--help, -h, /?) was passed as argv[1].
// Does NOT treat argc < 2 as help, so zero-argument tools run normally.
inline bool HasHelpFlag(int argc, wchar_t** argv) {
    if (argc < 2 || !argv || !argv[1]) return false;
    return wcscmp(argv[1], L"--help") == 0 ||
           wcscmp(argv[1], L"-h") == 0 ||
           wcscmp(argv[1], L"/?") == 0;
}
