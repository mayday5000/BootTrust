// BootTrust Toolkit — win32/VerifyRuntimeBoundaries.cpp
//
// Audits three distinct platform security boundary layers independently:
//   1. UEFI Secure Boot & Authenticated Variable Enforcement (firmware / SMM /
//      OVMF AuthVariableLib): SecureBoot, SetupMode, AuditMode, DeployedMode, db,
//      unsigned PK rejection, and optional --test-unauth-var contrast probe.
//   2. Windows VBS / VTL 1, HVCI & Credential Guard Runtime State (Hyper-V):
//      SystemIsolatedUserModeInformation (165), SystemCodeIntegrityInformation (103),
//      DeviceGuard registry policy, and live lsaiso.exe VTL 1 probe.
//   3. Red/Purple-Team Defense-in-Depth Posture:
//      WDAC / App Control active policies, Microsoft Vulnerable Driver Blocklist
//      (BYOVD mitigation), EnableCertPaddingCheck (CVE-2013-3900), ACPI DMAR /
//      Kernel DMA Protection, and BitLocker FVE PCR binding policy.
//
// Supports human-readable output (default) and machine-readable --json.

#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include "PlatformProbe.h"
#include "JsonOutput.h"
#include "Banner.h"

#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

namespace {

constexpr ULONG kSystemCodeIntegrityInformation = 103;
constexpr ULONG kSystemIsolatedUserModeInformation = 165;

constexpr ULONG kCiEnabled = 0x00000001;
constexpr ULONG kCiTestSign = 0x00000002;
constexpr ULONG kCiHvciKmciEnabled = 0x00000400;
constexpr ULONG kCiHvciKmciAudit = 0x00000800;
constexpr ULONG kCiHvciKmciStrict = 0x00001000;
constexpr ULONG kCiHvciIumEnabled = 0x00002000;

constexpr const wchar_t* kLabProbeGuid = L"{7A5F2C90-4B61-4E12-9F8D-112233445566}";
constexpr const wchar_t* kLabProbeVar  = L"BttLabWriteProbe";

struct SystemCodeIntegrityInfo {
    ULONG length;
    ULONG codeIntegrityOptions;
};

struct SystemIsolatedUserModeInfo {
    UINT64 flags;
    UINT64 spare;
};

typedef LONG (WINAPI* NtQuerySystemInformationFn)(ULONG, PVOID, ULONG, PULONG);

struct AuditSnapshot {
    PlatformStatus host{false, false, L"Unknown", L"none"};
    bool privilegeOk = false;

    bool hasSecureBoot = false;
    BYTE secureBoot = 0;
    bool hasSetupMode = false;
    BYTE setupMode = 0;
    bool hasAuditMode = false;
    BYTE auditMode = 0;
    bool hasDeployedMode = false;
    BYTE deployedMode = 0;
    bool dbReadable = false;
    size_t dbBytes = 0;
    bool unsignedPkRejected = false;
    DWORD pkWriteError = 0;
    bool unauthVarTested = false;
    bool unauthVarRoundtripOk = false;

    bool iumAvailable = false;
    bool secureKernel = false;
    bool hvciEnabled = false;
    bool hvciStrict = false;
    bool fwPageProt = false;
    bool trustletRunning = false;

    bool ciAvailable = false;
    ULONG ciOptions = 0;
    DWORD lsaisoPid = 0;
    bool lsaisoVtl1Denied = false;

    bool hasVbsCfg = false;
    DWORD vbsCfg = 0;
    bool hasReqFeat = false;
    DWORD reqFeat = 0;
    bool hasHvciCfg = false;
    DWORD hvciCfg = 0;
    bool hasLsaCfg = false;
    DWORD lsaCfg = 0;

    // Defense-in-depth red/purple-team posture fields.
    bool hasByovdCfg = false;
    DWORD byovdCfg = 0;
    std::vector<std::wstring> activeWdacPolicies;

    bool hasCertPad64 = false;
    bool certPad64Enabled = false;
    bool hasCertPad32 = false;
    bool certPad32Enabled = false;

    bool acpiDmarPresent = false;
    DWORD acpiDmarBytes = 0;
    bool hasDmaEnumPolicy = false;
    DWORD dmaEnumPolicy = 0;

    bool hasFveOsEncType = false;
    DWORD fveOsEncType = 0;
    bool hasFveUseTpmPin = false;
    DWORD fveUseTpmPin = 0;
    bool hasFvePcrProfile = false;
    DWORD fvePcrProfile = 0;
};

void PrintUsage() {
    std::wcout <<
        L"VerifyRuntimeBoundaries.exe - UEFI Secure Boot, VBS/HVCI/VTL1 & WDAC/DMA boundary audit\n\n"
        L"Usage:\n"
        L"  VerifyRuntimeBoundaries.exe                    Run full firmware, VBS/HVCI, WDAC & DMA audit\n"
        L"  VerifyRuntimeBoundaries.exe --test-unauth-var  Also write/read/delete benign BttLabWriteProbe\n"
        L"  VerifyRuntimeBoundaries.exe --json             Emit machine-readable JSON report to stdout\n"
        L"  VerifyRuntimeBoundaries.exe --probe [--json]   Print firmware type and TPM presence, then exit\n"
        L"  VerifyRuntimeBoundaries.exe --help             Show this text\n\n"
        L"Exit codes:\n"
        L"  0  Diagnostic completed cleanly (and unsigned PK write was rejected by firmware)\n"
        L"  1  Usage error, non-UEFI boot, missing privilege, or unexpected boundary failure\n";
}

bool SetFirmwareEnvironmentPrivilege(BOOL enable) {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, L"SeSystemEnvironmentPrivilege", &luid)) {
        CloseHandle(hToken);
        return false;
    }
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return ok && (err == ERROR_SUCCESS);
}

bool ReadUefiByteVar(const wchar_t* name, BYTE* outVal, DWORD* outErr) {
    BYTE val = 0;
    DWORD n = GetFirmwareEnvironmentVariableW(name, EFI_GLOBAL_VARIABLE_GUID, &val, sizeof(val));
    if (n == 0) {
        if (outErr) *outErr = GetLastError();
        return false;
    }
    if (outVal) *outVal = val;
    if (outErr) *outErr = ERROR_SUCCESS;
    return true;
}

bool ReadUefiBlobVar(const wchar_t* name, const wchar_t* guid, std::vector<BYTE>& outBytes, DWORD* outErr) {
    DWORD cap = 64 * 1024;
    for (int attempt = 0; attempt < 4; attempt++) {
        outBytes.assign(cap, 0);
        DWORD n = GetFirmwareEnvironmentVariableW(name, guid, outBytes.data(), cap);
        if (n > 0) {
            outBytes.resize(n);
            if (outErr) *outErr = ERROR_SUCCESS;
            return true;
        }
        DWORD err = GetLastError();
        if (err == ERROR_INSUFFICIENT_BUFFER && cap < 1024 * 1024) {
            cap *= 2;
            continue;
        }
        outBytes.clear();
        if (outErr) *outErr = err;
        return false;
    }
    if (outErr) *outErr = ERROR_INSUFFICIENT_BUFFER;
    return false;
}

bool ReadHklmDword(const wchar_t* subkey, const wchar_t* valueName, DWORD* outVal) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD data = 0;
    DWORD cb = sizeof(data);
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<BYTE*>(&data), &cb);
    RegCloseKey(hKey);
    if (rc == ERROR_SUCCESS && type == REG_DWORD && cb == sizeof(data)) {
        *outVal = data;
        return true;
    }
    return false;
}

// Read EnableCertPaddingCheck which Microsoft allows as REG_SZ ("1") or REG_DWORD (1).
bool ReadHklmBoolSetting(const wchar_t* subkey, const wchar_t* valueName, bool* outEnabled) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    BYTE buf[64]{};
    DWORD cb = sizeof(buf);
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, buf, &cb);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) return false;
    if (type == REG_DWORD && cb == sizeof(DWORD)) {
        DWORD v = 0;
        std::memcpy(&v, buf, sizeof(v));
        *outEnabled = (v != 0);
        return true;
    }
    if (type == REG_SZ && cb >= sizeof(wchar_t)) {
        const wchar_t* s = reinterpret_cast<const wchar_t*>(buf);
        *outEnabled = (s[0] == L'1');
        return true;
    }
    return false;
}

DWORD FindProcessIdByName(const wchar_t* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD foundPid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                foundPid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return foundPid;
}

void EnumerateWdacPolicies(std::vector<std::wstring>& out) {
    wchar_t winDir[MAX_PATH]{};
    DWORD n = GetWindowsDirectoryW(winDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;
    std::wstring ciDir = std::wstring(winDir) + L"\\System32\\CodeIntegrity\\";
    std::wstring legacyPolicy = ciDir + L"SiPolicy.p7b";
    if (GetFileAttributesW(legacyPolicy.c_str()) != INVALID_FILE_ATTRIBUTES) {
        out.push_back(L"SiPolicy.p7b");
    }
    std::wstring activeGlob = ciDir + L"CiPolicies\\Active\\*.cip";
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(activeGlob.c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                out.push_back(std::wstring(L"CiPolicies\\Active\\") + fd.cFileName);
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
}

void CollectVbsAndDefensePosture(AuditSnapshot& snap) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto ntQuery = ResolveProc<NtQuerySystemInformationFn>(ntdll, "NtQuerySystemInformation");
    if (ntQuery) {
        SystemIsolatedUserModeInfo ium{};
        ULONG retLen = 0;
        if (ntQuery(kSystemIsolatedUserModeInformation, &ium, sizeof(ium), &retLen) == 0) {
            snap.iumAvailable = true;
            snap.secureKernel = (ium.flags & (1ULL << 0)) != 0;
            snap.hvciEnabled = (ium.flags & (1ULL << 1)) != 0;
            snap.hvciStrict = (ium.flags & (1ULL << 2)) != 0;
            snap.fwPageProt = (ium.flags & (1ULL << 4)) != 0;
            snap.trustletRunning = (ium.flags & (1ULL << 6)) != 0;
        }
        SystemCodeIntegrityInfo ci{};
        ci.length = sizeof(ci);
        retLen = 0;
        if (ntQuery(kSystemCodeIntegrityInformation, &ci, sizeof(ci), &retLen) == 0) {
            snap.ciAvailable = true;
            snap.ciOptions = ci.codeIntegrityOptions;
        }
    }

    snap.lsaisoPid = FindProcessIdByName(L"lsaiso.exe");
    if (snap.lsaisoPid != 0) {
        HANDLE hProc = OpenProcess(PROCESS_VM_READ, FALSE, snap.lsaisoPid);
        if (hProc != nullptr) {
            CloseHandle(hProc);
            snap.lsaisoVtl1Denied = false;
        } else {
            snap.lsaisoVtl1Denied = (GetLastError() == ERROR_ACCESS_DENIED);
        }
    }

    snap.hasVbsCfg = ReadHklmDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                                   L"EnableVirtualizationBasedSecurity", &snap.vbsCfg);
    snap.hasReqFeat = ReadHklmDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                                    L"RequirePlatformSecurityFeatures", &snap.reqFeat);
    snap.hasHvciCfg = ReadHklmDword(
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        L"Enabled", &snap.hvciCfg);
    snap.hasLsaCfg = ReadHklmDword(L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
                                   L"LsaCfgFlags", &snap.lsaCfg);

    // WDAC / BYOVD vulnerable driver blocklist.
    snap.hasByovdCfg = ReadHklmDword(L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
                                     L"VulnerableDriverBlocklistEnable", &snap.byovdCfg);
    EnumerateWdacPolicies(snap.activeWdacPolicies);

    // CVE-2013-3900 EnableCertPaddingCheck (64-bit and WOW64).
    snap.hasCertPad64 = ReadHklmBoolSetting(
        L"SOFTWARE\\Microsoft\\Cryptography\\Wintrust\\Config",
        L"EnableCertPaddingCheck", &snap.certPad64Enabled);
    snap.hasCertPad32 = ReadHklmBoolSetting(
        L"SOFTWARE\\Wow6432Node\\Microsoft\\Cryptography\\Wintrust\\Config",
        L"EnableCertPaddingCheck", &snap.certPad32Enabled);

    // ACPI DMAR (Intel VT-d IOMMU) & Kernel DMA Protection policy.
    constexpr DWORD kAcpiProvider = 0x41435049; // 'ACPI'
    constexpr DWORD kDmarTableId  = 0x52414D44; // 'DMAR' little-endian
    DWORD dmarSz = GetSystemFirmwareTable(kAcpiProvider, kDmarTableId, nullptr, 0);
    if (dmarSz > 0) {
        snap.acpiDmarPresent = true;
        snap.acpiDmarBytes = dmarSz;
    }
    snap.hasDmaEnumPolicy = ReadHklmDword(
        L"SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel DMA Protection",
        L"DeviceEnumerationPolicy", &snap.dmaEnumPolicy);

    // BitLocker FVE / TPM PCR policy indicators.
    snap.hasFveOsEncType = ReadHklmDword(L"SOFTWARE\\Policies\\Microsoft\\FVE", L"OSEncryptionType", &snap.fveOsEncType);
    snap.hasFveUseTpmPin = ReadHklmDword(L"SOFTWARE\\Policies\\Microsoft\\FVE", L"UseTPMPIN", &snap.fveUseTpmPin);
    snap.hasFvePcrProfile = ReadHklmDword(L"SOFTWARE\\Policies\\Microsoft\\FVE", L"OSValidationProfile", &snap.fvePcrProfile);
}

void EmitJson(const AuditSnapshot& s) {
    btt::JsonWriter j;
    j.BeginObject();
    j.Key("platform");
    j.BeginObject();
    j.Key("firmware"); j.WStr(s.host.firmwareName);
    j.Key("uefi"); j.Bool(s.host.uefi);
    j.Key("tpm"); j.Bool(s.host.tpm);
    j.Key("tpm_version"); j.WStr(s.host.tpmVersion);
    j.EndObject();

    j.Key("secure_boot");
    j.BeginObject();
    j.Key("privilege_ok"); j.Bool(s.privilegeOk);
    j.Key("secure_boot"); if (s.hasSecureBoot) j.Uint(s.secureBoot); else j.Null();
    j.Key("setup_mode"); if (s.hasSetupMode) j.Uint(s.setupMode); else j.Null();
    j.Key("audit_mode"); if (s.hasAuditMode) j.Uint(s.auditMode); else j.Null();
    j.Key("deployed_mode"); if (s.hasDeployedMode) j.Uint(s.deployedMode); else j.Null();
    j.Key("db_readable"); j.Bool(s.dbReadable);
    j.Key("db_bytes"); j.Uint(s.dbBytes);
    j.Key("unsigned_pk_rejected"); j.Bool(s.unsignedPkRejected);
    j.Key("pk_write_error"); j.Uint(s.pkWriteError);
    if (s.unauthVarTested) {
        j.Key("unauth_var_roundtrip_ok"); j.Bool(s.unauthVarRoundtripOk);
    }
    j.EndObject();

    j.Key("vbs");
    j.BeginObject();
    j.Key("ium_available"); j.Bool(s.iumAvailable);
    j.Key("secure_kernel_running"); j.Bool(s.secureKernel);
    j.Key("hvci_enabled"); j.Bool(s.hvciEnabled || ((s.ciOptions & kCiHvciKmciEnabled) != 0));
    j.Key("hvci_strict"); j.Bool(s.hvciStrict);
    j.Key("firmware_page_protection"); j.Bool(s.fwPageProt);
    j.Key("ci_options"); j.Uint(s.ciOptions);
    j.Key("testsigning"); j.Bool((s.ciOptions & kCiTestSign) != 0);
    j.Key("lsaiso_pid"); j.Uint(s.lsaisoPid);
    j.Key("lsaiso_vtl1_denied"); j.Bool(s.lsaisoVtl1Denied);
    j.Key("policy_vbs"); if (s.hasVbsCfg) j.Uint(s.vbsCfg); else j.Null();
    j.Key("policy_hvci"); if (s.hasHvciCfg) j.Uint(s.hvciCfg); else j.Null();
    j.Key("policy_lsa_cfg_flags"); if (s.hasLsaCfg) j.Uint(s.lsaCfg); else j.Null();
    j.EndObject();

    j.Key("wdac");
    j.BeginObject();
    j.Key("vulnerable_driver_blocklist_configured"); j.Bool(s.hasByovdCfg);
    j.Key("vulnerable_driver_blocklist_enabled"); j.Bool(s.hasByovdCfg ? (s.byovdCfg != 0) : false);
    j.Key("active_policies");
    j.BeginArray();
    for (const auto& p : s.activeWdacPolicies) j.WStr(p);
    j.EndArray();
    j.EndObject();

    j.Key("cert_padding_check");
    j.BeginObject();
    j.Key("x64_configured"); j.Bool(s.hasCertPad64);
    j.Key("x64_enabled"); j.Bool(s.certPad64Enabled);
    j.Key("wow64_configured"); j.Bool(s.hasCertPad32);
    j.Key("wow64_enabled"); j.Bool(s.certPad32Enabled);
    j.Key("enabled"); j.Bool(s.certPad64Enabled && (!s.hasCertPad32 || s.certPad32Enabled));
    j.EndObject();

    j.Key("dma_protection");
    j.BeginObject();
    j.Key("acpi_dmar_present"); j.Bool(s.acpiDmarPresent);
    j.Key("acpi_dmar_bytes"); j.Uint(s.acpiDmarBytes);
    j.Key("device_enumeration_policy"); if (s.hasDmaEnumPolicy) j.Uint(s.dmaEnumPolicy); else j.Null();
    j.EndObject();

    j.Key("bitlocker_policy");
    j.BeginObject();
    j.Key("os_encryption_type"); if (s.hasFveOsEncType) j.Uint(s.fveOsEncType); else j.Null();
    j.Key("use_tpm_pin"); if (s.hasFveUseTpmPin) j.Uint(s.fveUseTpmPin); else j.Null();
    j.Key("os_validation_profile_mask"); if (s.hasFvePcrProfile) j.Uint(s.fvePcrProfile); else j.Null();
    j.EndObject();

    j.EndObject();
    std::cout << j.Build() << "\n";
}

void PrintHuman(const AuditSnapshot& s) {
    std::wcout << L"\n=========================================================================\n";
    std::wcout << L"   UEFI SECURE VAULT: FIRMWARE, VBS/HVCI/VTL1 & WDAC/DMA BOUNDARY AUDIT  \n";
    std::wcout << L"=========================================================================\n";

    std::wcout << L"\n--- Section 1: UEFI Secure Boot & Authenticated Variable Layer ---\n";
    if (!s.host.uefi) {
        std::wcerr << L"[-] This Windows boot is not UEFI; firmware runtime variables are not exposed.\n";
    } else if (!s.privilegeOk) {
        std::wcerr << L"[-] SeSystemEnvironmentPrivilege not enabled (run elevated).\n";
    } else {
        if (s.hasSecureBoot)
            std::wcout << L"[*] UEFI SecureBoot             : " << static_cast<int>(s.secureBoot)
                       << (s.secureBoot == 1 ? L" (Enabled)" : L" (Disabled)") << L"\n";
        if (s.hasSetupMode)
            std::wcout << L"[*] UEFI SetupMode              : " << static_cast<int>(s.setupMode)
                       << (s.setupMode == 1 ? L" (Setup Mode)" : L" (User Mode)") << L"\n";
        if (s.hasAuditMode)
            std::wcout << L"[*] UEFI AuditMode              : " << static_cast<int>(s.auditMode) << L"\n";
        if (s.hasDeployedMode)
            std::wcout << L"[*] UEFI DeployedMode           : " << static_cast<int>(s.deployedMode) << L"\n";
        std::wcout << L"[*] Gate A ('db' read)          : "
                   << (s.dbReadable ? (std::to_wstring(s.dbBytes) + L" bytes") : L"unreadable/empty") << L"\n";
        std::wcout << L"[*] Gate B (unsigned PK write)  : "
                   << (s.unsignedPkRejected ? L"rejected as expected (error " : L"UNEXPECTEDLY ALLOWED (error ")
                   << s.pkWriteError << L")\n";
        if (s.unauthVarTested) {
            std::wcout << L"[*] Gate C (unauth vendor var)  : "
                       << (s.unauthVarRoundtripOk ? L"round-trip OK (contrast confirmed)" : L"failed") << L"\n";
        }
    }

    std::wcout << L"\n--- Section 2: Windows VBS / VTL 1, HVCI & Credential Guard State ---\n";
    if (s.iumAvailable) {
        std::wcout << L"[*] VBS (Secure Kernel / VTL 1) : " << (s.secureKernel ? L"running" : L"not running") << L"\n";
        std::wcout << L"[*] HVCI (IUM flag)             : " << (s.hvciEnabled ? L"enabled" : L"disabled")
                   << (s.hvciStrict ? L" (strict)" : L"") << L"\n";
        std::wcout << L"[*] Firmware page protection    : " << (s.fwPageProt ? L"enabled" : L"disabled") << L"\n";
    }
    if (s.ciAvailable) {
        std::wcout << L"[*] Code Integrity options      : 0x" << std::hex << s.ciOptions << std::dec
                   << L" (CI=" << ((s.ciOptions & kCiEnabled) ? L"on" : L"off")
                   << L", TestSign=" << ((s.ciOptions & kCiTestSign) ? L"on" : L"off")
                   << L", HVCI_KMCI=" << ((s.ciOptions & kCiHvciKmciEnabled) ? L"on" : L"off")
                   << L", HVCI_Strict=" << ((s.ciOptions & kCiHvciKmciStrict) ? L"on" : L"off")
                   << L", HVCI_Audit=" << ((s.ciOptions & kCiHvciKmciAudit) ? L"on" : L"off")
                   << L", HVCI_IUM=" << ((s.ciOptions & kCiHvciIumEnabled) ? L"on" : L"off") << L")\n";
    }
    if (s.lsaisoPid != 0) {
        std::wcout << L"[*] Credential Guard (lsaiso)   : PID " << s.lsaisoPid
                   << (s.lsaisoVtl1Denied ? L" (VTL 1 isolation verified)" : L" (OpenProcess NOT denied)") << L"\n";
    } else {
        std::wcout << L"[*] Credential Guard (lsaiso)   : not running on this boot\n";
    }

    std::wcout << L"\n--- Section 3: WDAC / BYOVD, Authenticode Padding, DMA & BitLocker ---\n";
    std::wcout << L"[*] BYOVD Driver Blocklist      : "
               << (s.hasByovdCfg ? (s.byovdCfg ? L"enabled (1)" : L"DISABLED (0)") : L"not explicitly set (OS default)") << L"\n";
    std::wcout << L"[*] Active WDAC/CI policies     : " << s.activeWdacPolicies.size() << L" file(s)\n";
    for (const auto& p : s.activeWdacPolicies) {
        std::wcout << L"      - " << p << L"\n";
    }
    std::wcout << L"[*] EnableCertPaddingCheck x64  : "
               << (s.hasCertPad64 ? (s.certPad64Enabled ? L"enabled (CVE-2013-3900 hardened)" : L"disabled") : L"NOT SET (CVE-2013-3900 unhardened)") << L"\n";
    std::wcout << L"[*] EnableCertPaddingCheck x86  : "
               << (s.hasCertPad32 ? (s.certPad32Enabled ? L"enabled" : L"disabled") : L"NOT SET") << L"\n";
    std::wcout << L"[*] ACPI DMAR (Intel VT-d)      : "
               << (s.acpiDmarPresent ? (L"present (" + std::to_wstring(s.acpiDmarBytes) + L" bytes)") : L"absent") << L"\n";
    std::wcout << L"[*] Kernel DMA Enum Policy      : "
               << (s.hasDmaEnumPolicy ? std::to_wstring(s.dmaEnumPolicy) : L"not configured") << L"\n";
    std::wcout << L"[*] BitLocker PCR Policy Mask   : ";
    if (s.hasFvePcrProfile) {
        std::wcout << L"0x" << std::hex << s.fvePcrProfile << std::dec << L"\n";
    } else {
        std::wcout << L"default (OS PCR 7+11 on UEFI)\n";
    }
    std::wcout << L"\n=========================================================================\n";
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (HasHelpFlag(argc, argv)) {
        PrintUsage();
        return 0;
    }

    bool probeOnly = false;
    bool testUnauthVar = false;
    bool asJson = false;

    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--probe") == 0) {
            probeOnly = true;
        } else if (wcscmp(argv[i], L"--test-unauth-var") == 0) {
            testUnauthVar = true;
        } else if (wcscmp(argv[i], L"--json") == 0) {
            asJson = true;
        } else {
            std::wcerr << L"[-] Unknown argument: " << argv[i] << L"\n";
            PrintUsage();
            return 1;
        }
    }

    AuditSnapshot snap;
    snap.host = ProbePlatform();

    if (probeOnly) {
        if (asJson) {
            btt::JsonWriter j;
            j.BeginObject();
            j.Key("firmware"); j.WStr(snap.host.firmwareName);
            j.Key("uefi"); j.Bool(snap.host.uefi);
            j.Key("tpm"); j.Bool(snap.host.tpm);
            j.Key("tpm_version"); j.WStr(snap.host.tpmVersion);
            j.EndObject();
            std::cout << j.Build() << "\n";
        } else {
            PrintPlatformProbe();
        }
        return 0;
    }

    if (!asJson) {
        btt::PrintRandomWin32Banner({39, 43, 51}, "VerifyRuntimeBoundaries - UEFI, VBS/HVCI & Defense-in-Depth Audit");
        PrintPlatformProbe();
    }

    int exitCode = 0;
    if (!snap.host.uefi) {
        exitCode = 1;
    } else if (!SetFirmwareEnvironmentPrivilege(TRUE)) {
        exitCode = 1;
    } else {
        snap.privilegeOk = true;
        DWORD err = 0;
        snap.hasSecureBoot = ReadUefiByteVar(L"SecureBoot", &snap.secureBoot, &err);
        snap.hasSetupMode = ReadUefiByteVar(L"SetupMode", &snap.setupMode, &err);
        snap.hasAuditMode = ReadUefiByteVar(L"AuditMode", &snap.auditMode, &err);
        snap.hasDeployedMode = ReadUefiByteVar(L"DeployedMode", &snap.deployedMode, &err);

        std::vector<BYTE> dbBytes;
        snap.dbReadable = ReadUefiBlobVar(L"db", GetSecureBootVariableGuid(L"db"), dbBytes, &err);
        snap.dbBytes = dbBytes.size();

        BYTE dummyPayload[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        BOOL writeOk = SetFirmwareEnvironmentVariableW(
            L"PK", GetSecureBootVariableGuid(L"PK"), dummyPayload, sizeof(dummyPayload));
        if (writeOk) {
            snap.unsignedPkRejected = false;
            snap.pkWriteError = 0;
            exitCode = 1;
        } else {
            snap.unsignedPkRejected = true;
            snap.pkWriteError = GetLastError();
        }

        if (testUnauthVar) {
            snap.unauthVarTested = true;
            BYTE probeValue[4] = { 'U', 'S', 'V', '1' };
            if (SetFirmwareEnvironmentVariableW(kLabProbeVar, kLabProbeGuid, probeValue, sizeof(probeValue))) {
                BYTE rb[4]{};
                DWORD n = GetFirmwareEnvironmentVariableW(kLabProbeVar, kLabProbeGuid, rb, sizeof(rb));
                snap.unauthVarRoundtripOk = (n == sizeof(probeValue)) && (std::memcmp(probeValue, rb, sizeof(probeValue)) == 0);
                SetFirmwareEnvironmentVariableW(kLabProbeVar, kLabProbeGuid, nullptr, 0);
            }
        }
    }

    CollectVbsAndDefensePosture(snap);
    if (asJson) {
        EmitJson(snap);
    } else {
        PrintHuman(snap);
    }
    return exitCode;
}
