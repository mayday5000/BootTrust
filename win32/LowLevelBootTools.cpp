// BootTrust Toolkit — win32/LowLevelBootTools.cpp
//
// Elevated Windows inspector for the EFI System Partition (ESP), PE/Authenticode
// bootloaders, offline BCD registry hives (via offreg.dll), UEFI Secure Boot
// NVRAM databases (PK, KEK, db, dbx, dbt), BootOrder/BootNext/DriverOrder/MokList
// /SbatLevel persistence surfaces, recursive ESP scanning, and raw SMBIOS dump.

#include <windows.h>
#include <winioctl.h>
#include <softpub.h>
#include <wintrust.h>
#include <wincrypt.h>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>
#include "PlatformProbe.h"
#include "JsonOutput.h"
#include "Banner.h"

#ifdef _MSC_VER
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#endif

namespace {

const std::wstring SYS_PARTITION_ROOT = L"\\\\?\\GLOBALROOT\\SystemPartition\\";
const std::wstring BOOT_DIR_PATH      = L"\\\\?\\GLOBALROOT\\SystemPartition\\EFI\\Microsoft\\Boot\\";
const std::wstring EFI_ROOT_PATH      = L"\\\\?\\GLOBALROOT\\SystemPartition\\EFI";

const wchar_t* BCD_BOOTMGR_GUID = L"{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
const wchar_t* BCD_TIMEOUT_ELEM = L"25000004";
const wchar_t* SHIM_LOCK_GUID   = L"{605DAB50-E046-4300-ABB6-3DD810DD8B23}";

const GUID GUID_EFI_CERT_X509        = { 0xa5c059a1, 0x94e4, 0x4aa7, { 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72 } };
const GUID GUID_EFI_CERT_SHA256      = { 0xc1c41626, 0x504c, 0x4092, { 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28 } };
const GUID GUID_EFI_CERT_X509_SHA256 = { 0x3bd2a492, 0x96c0, 0x4079, { 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed } };

typedef DWORD (WINAPI* pfnOROpenHive)(PCWSTR, PHANDLE);
typedef DWORD (WINAPI* pfnORCloseHive)(HANDLE);
typedef DWORD (WINAPI* pfnOROpenKey)(HANDLE, PCWSTR, PHANDLE);
typedef DWORD (WINAPI* pfnORCreateKey)(HANDLE, PCWSTR, PWSTR, DWORD, PSECURITY_DESCRIPTOR, PHANDLE, PDWORD);
typedef DWORD (WINAPI* pfnORCloseKey)(HANDLE);
typedef DWORD (WINAPI* pfnOREnumKey)(HANDLE, DWORD, PWSTR, PDWORD, PWSTR, PDWORD, PFILETIME);
typedef DWORD (WINAPI* pfnORGetValue)(HANDLE, PCWSTR, PCWSTR, PDWORD, PVOID, PDWORD);
typedef DWORD (WINAPI* pfnORSetValue)(HANDLE, PCWSTR, DWORD, const BYTE*, DWORD);
typedef DWORD (WINAPI* pfnORSaveHive)(HANDLE, PCWSTR, DWORD, DWORD);

void PrintUsage() {
    std::wcout <<
        L"LowLevelBootTools.exe - BootTrust Toolkit boot-partition, NVRAM & red-team surface inspector\n"
        L"Run from an elevated Administrator console.\n\n"
        L"Usage:\n"
        L"  --help                              Show this text\n"
        L"  --probe [--json]                    Print firmware type and TPM presence, then exit\n\n"
        L"ESP / bootloader:\n"
        L"  --list-root                         List \\\\?\\GLOBALROOT\\SystemPartition\\\n"
        L"  --list-boot                         List EFI\\Microsoft\\Boot\n"
        L"  --scan-esp [dir] [--json]           Recursively audit .efi binaries (SHA-256 + WinVerifyTrust)\n"
        L"  --parse <file>                      Alias of --parse-boot-file\n"
        L"  --parse-boot-file [path] [--json]   Parse PE headers + WinVerifyTrust (default bootmgfw.efi)\n"
        L"  --extract-boot [dest]               Copy bootmgfw.efi out of ESP (default .\\bootmgfw.efi)\n"
        L"  --extract-sig [src] [dest.p7b]      Detach the Authenticode PKCS#7 certificate table\n"
        L"  --extract-bcd [dest]                Copy the live BCD hive (default .\\BCD)\n"
        L"  --inspect-bcd [hive]                Enumerate offline BCD Objects\\* GUIDs\n"
        L"  --audit-bcd [hive] [--json]         Audit BCD for testsigning/nointegritychecks/debug/path overrides\n"
        L"  --modify-timeout <sec> [hive]       Set {bootmgr} timeout (REG_BINARY 8B) and save hive copy\n\n"
        L"NVRAM / ESL / Boot Persistence:\n"
        L"  --extract-all-keys [outdir]         Dump PK, KEK (Global) and db, dbx, dbt (Security DB)\n"
        L"  --extract-hardware-keys [outdir]    Alias of --extract-all-keys\n"
        L"  --audit-boot-vars [--json]          Audit BootOrder/BootNext/Boot####/DriverOrder/Driver####/MokList/SbatLevel\n"
        L"  --parse-esl [file.esl]              Walk EFI_SIGNATURE_LIST blocks (default .\\nvram\\db.esl)\n"
        L"  --esl-to-cer <file.esl> [out.cer]   Extract first X.509 DER certificate from an ESL\n\n"
        L"Firmware identity:\n"
        L"  --dump-smbios                       Dump raw SMBIOS table bytes (use ParseSmBios.exe for fields)\n\n"
        L"Exit codes:\n"
        L"  0  Operation succeeded\n"
        L"  1  Usage error, missing privileges, or operation failure\n";
}

bool ReadAllFileW(const std::wstring& path, std::vector<BYTE>& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"Open input file", GetLastError());
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 256LL * 1024 * 1024) {
        std::wcerr << L"[-] Invalid or oversized file: " << path << L"\n";
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    size_t offset = 0;
    while (offset < out.size()) {
        DWORD chunk = static_cast<DWORD>(
            (out.size() - offset > 65536) ? 65536 : (out.size() - offset));
        DWORD got = 0;
        if (!ReadFile(h, out.data() + offset, chunk, &got, nullptr) || got == 0) {
            PrintWin32Error(L"ReadFile", GetLastError());
            CloseHandle(h);
            return false;
        }
        offset += got;
    }
    CloseHandle(h);
    return true;
}

bool WriteAllFileW(const std::wstring& path, const BYTE* data, size_t len) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"Create output file", GetLastError());
        return false;
    }
    size_t offset = 0;
    while (offset < len) {
        DWORD chunk = static_cast<DWORD>((len - offset > 65536) ? 65536 : (len - offset));
        DWORD written = 0;
        if (!WriteFile(h, data + offset, chunk, &written, nullptr) || written != chunk) {
            PrintWin32Error(L"WriteFile", GetLastError());
            CloseHandle(h);
            return false;
        }
        offset += written;
    }
    CloseHandle(h);
    return true;
}

bool EnableFirmwarePrivilege() {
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
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return ok && (err == ERROR_SUCCESS);
}

std::string ComputeSha256Hex(const BYTE* data, size_t len) {
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    std::string result;
    if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
            if (CryptHashData(hHash, data, static_cast<DWORD>(len), 0)) {
                BYTE dig[32]{};
                DWORD dlen = sizeof(dig);
                if (CryptGetHashParam(hHash, HP_HASHVAL, dig, &dlen, 0)) {
                    result = btt::BytesToHex(dig, dlen);
                }
            }
            CryptDestroyHash(hHash);
        }
        CryptReleaseContext(hProv, 0);
    }
    return result;
}

bool ListDirectoryContents(const std::wstring& directoryPath) {
    std::wcout << L"\n--- Listing Directory: " << directoryPath << L" ---\n";
    WIN32_FIND_DATAW findData{};
    HANDLE hFind = FindFirstFileW((directoryPath + L"*").c_str(), &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"List directory", GetLastError());
        return false;
    }
    do {
        std::wstring fileName = findData.cFileName;
        if (fileName == L"." || fileName == L"..") continue;
        ULONGLONG fullSize = (static_cast<ULONGLONG>(findData.nFileSizeHigh) << 32) |
                             static_cast<ULONGLONG>(findData.nFileSizeLow);
        std::wcout << ((findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? L" [DIR]  " : L" [FILE] ")
                   << std::setw(12) << fullSize << L" bytes | " << fileName << L"\n";
    } while (FindNextFileW(hFind, &findData));
    FindClose(hFind);
    return true;
}

bool ExtractRawBootFile(const std::wstring& src, const std::wstring& dest) {
    std::wcout << L"[*] Source: " << src << L"\n[*] Target: " << dest << L"\n";
    HANDLE hSource = CreateFileW(src.c_str(), GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hSource == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"Open source file", GetLastError());
        return false;
    }
    HANDLE hDest = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hDest == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"Create destination file", GetLastError());
        CloseHandle(hSource);
        return false;
    }
    BYTE buffer[65536];
    DWORD bytesRead = 0;
    ULONGLONG total = 0;
    bool ok = true;
    while (true) {
        if (!ReadFile(hSource, buffer, sizeof(buffer), &bytesRead, nullptr)) {
            PrintWin32Error(L"ReadFile", GetLastError());
            ok = false;
            break;
        }
        if (bytesRead == 0) break;
        DWORD bytesWritten = 0;
        if (!WriteFile(hDest, buffer, bytesRead, &bytesWritten, nullptr) || bytesWritten != bytesRead) {
            PrintWin32Error(L"WriteFile", GetLastError());
            ok = false;
            break;
        }
        total += bytesWritten;
    }
    CloseHandle(hSource);
    CloseHandle(hDest);
    if (!ok) {
        DeleteFileW(dest.c_str());
    } else {
        std::wcout << L"[+] Extraction complete: " << total << L" bytes copied.\n";
    }
    return ok;
}

struct PeSecurityInfo {
    WORD machine;
    WORD sections;
    WORD optMagic;
    DWORD secFileOffset;
    DWORD secSize;
};

bool InspectPeBuffer(const std::vector<BYTE>& file, PeSecurityInfo& out) {
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, file.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) return false;
    size_t peOff = static_cast<size_t>(dos.e_lfanew);
    if (peOff > file.size() || file.size() - peOff < sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD)) {
        return false;
    }
    DWORD ntSig = 0;
    std::memcpy(&ntSig, file.data() + peOff, sizeof(ntSig));
    if (ntSig != IMAGE_NT_SIGNATURE) return false;
    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, file.data() + peOff + sizeof(DWORD), sizeof(fh));
    size_t optOff = peOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    WORD magic = 0;
    std::memcpy(&magic, file.data() + optOff, sizeof(magic));

    out = {};
    out.machine = fh.Machine;
    out.sections = fh.NumberOfSections;
    out.optMagic = magic;

    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (file.size() - optOff < sizeof(IMAGE_OPTIONAL_HEADER64)) return false;
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, file.data() + optOff, sizeof(opt));
        if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
            out.secFileOffset = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
            out.secSize = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
        }
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (file.size() - optOff < sizeof(IMAGE_OPTIONAL_HEADER32)) return false;
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, file.data() + optOff, sizeof(opt));
        if (opt.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
            out.secFileOffset = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
            out.secSize = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
        }
    } else {
        return false;
    }
    return true;
}

LONG RunWinVerifyTrust(const std::wstring& path) {
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();
    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &fileInfo;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &action, &trust);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &trust);
    return status;
}

bool ParseBootFile(const std::wstring& path, bool asJson) {
    std::vector<BYTE> file;
    if (!ReadAllFileW(path, file)) return false;
    PeSecurityInfo pe{};
    if (!InspectPeBuffer(file, pe)) {
        std::wcerr << L"[-] Invalid PE binary: " << path << L"\n";
        return false;
    }
    LONG status = RunWinVerifyTrust(path);
    std::string sha = ComputeSha256Hex(file.data(), file.size());
    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("path"); j.WStr(path);
        j.Key("size"); j.Uint(file.size());
        j.Key("sha256"); j.Str(sha);
        j.Key("format"); j.Str(pe.optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? "PE32+" : "PE32");
        j.Key("machine"); j.Uint(pe.machine);
        j.Key("sections"); j.Uint(pe.sections);
        j.Key("security_dir_offset"); j.Uint(pe.secFileOffset);
        j.Key("security_dir_size"); j.Uint(pe.secSize);
        j.Key("winverifytrust_status"); j.Uint(static_cast<ULONG>(status));
        j.Key("verified"); j.Bool(status == ERROR_SUCCESS);
        j.EndObject();
        std::cout << j.Build() << "\n";
        return true;
    }

    std::wcout << L"\n--- Parsing PE and verifying signature: " << path << L" ---\n";
    std::wcout << L"[*] PE Format : " << (pe.optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? L"PE32+" : L"PE32") << L"\n";
    std::wcout << L"[*] Machine   : 0x" << std::hex << pe.machine << std::dec << L"\n";
    std::wcout << L"[*] Sections  : " << pe.sections << L"\n";
    std::wcout << L"[*] SHA-256   : " << std::wstring(sha.begin(), sha.end()) << L"\n";
    std::wcout << L"[*] Security directory offset: " << pe.secFileOffset << L" size: " << pe.secSize << L"\n";
    std::wcout << L"[*] WinVerifyTrust status: 0x" << std::hex << static_cast<ULONG>(status) << std::dec
               << (status == ERROR_SUCCESS ? L" (verified)" : L" (not verified)") << L"\n";
    return true;
}

bool EndsWithInsensitive(const std::wstring& s, const std::wstring& suffix) {
    if (s.size() < suffix.size()) return false;
    return _wcsicmp(s.c_str() + (s.size() - suffix.size()), suffix.c_str()) == 0;
}

struct EspFileRecord {
    std::wstring path;
    size_t size = 0;
    std::string sha256;
    WORD machine = 0;
    bool hasCertTable = false;
    LONG wvtStatus = 0;
    bool verified = false;
    bool fallbackBootPath = false;
};

void WalkEspRecursive(const std::wstring& dir, std::vector<EspFileRecord>& out, int depth) {
    if (depth > 8) return;
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            WalkEspRecursive(full, out, depth + 1);
        } else if (EndsWithInsensitive(name, L".efi")) {
            EspFileRecord rec;
            rec.path = full;
            std::vector<BYTE> bytes;
            if (ReadAllFileW(full, bytes)) {
                rec.size = bytes.size();
                rec.sha256 = ComputeSha256Hex(bytes.data(), bytes.size());
                PeSecurityInfo pe{};
                if (InspectPeBuffer(bytes, pe)) {
                    rec.machine = pe.machine;
                    rec.hasCertTable = (pe.secFileOffset != 0 && pe.secSize >= 8);
                }
            }
            rec.wvtStatus = RunWinVerifyTrust(full);
            rec.verified = (rec.wvtStatus == ERROR_SUCCESS);
            rec.fallbackBootPath = EndsWithInsensitive(full, L"\\EFI\\BOOT\\BOOTX64.EFI") ||
                                   EndsWithInsensitive(full, L"\\EFI\\BOOT\\BOOTAA64.EFI");
            out.push_back(rec);
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
}

bool ScanEsp(const std::wstring& rootDir, bool asJson) {
    std::vector<EspFileRecord> files;
    WalkEspRecursive(rootDir, files, 0);
    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("root"); j.WStr(rootDir);
        j.Key("count"); j.Uint(files.size());
        j.Key("files");
        j.BeginArray();
        for (const auto& f : files) {
            j.BeginObject();
            j.Key("path"); j.WStr(f.path);
            j.Key("size"); j.Uint(f.size);
            j.Key("sha256"); j.Str(f.sha256);
            j.Key("machine"); j.Uint(f.machine);
            j.Key("has_cert_table"); j.Bool(f.hasCertTable);
            j.Key("winverifytrust_status"); j.Uint(static_cast<ULONG>(f.wvtStatus));
            j.Key("verified"); j.Bool(f.verified);
            j.Key("fallback_boot_path"); j.Bool(f.fallbackBootPath);
            j.EndObject();
        }
        j.EndArray();
        j.EndObject();
        std::cout << j.Build() << "\n";
        return true;
    }
    std::wcout << L"\n--- Recursive ESP .efi Audit (" << rootDir << L") ---\n";
    std::wcout << L"[*] Discovered " << files.size() << L" EFI executable(s):\n";
    for (const auto& f : files) {
        std::wcout << (f.verified ? L"  [OK  ] " : L"  [WARN] ") << f.path
                   << L" (" << f.size << L"B, wvt=0x" << std::hex << static_cast<ULONG>(f.wvtStatus) << std::dec
                   << (f.fallbackBootPath ? L", FALLBACK_PATH" : L"") << L")\n";
        std::wcout << L"         sha256=" << std::wstring(f.sha256.begin(), f.sha256.end()) << L"\n";
    }
    return true;
}

bool ReadUefiVarBuf(const std::wstring& name, const wchar_t* guid, std::vector<BYTE>& out) {
    DWORD cap = 64 * 1024;
    for (int attempt = 0; attempt < 3; attempt++) {
        out.assign(cap, 0);
        DWORD n = GetFirmwareEnvironmentVariableW(name.c_str(), guid, out.data(), cap);
        if (n > 0) {
            out.resize(n);
            return true;
        }
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && cap < 1024 * 1024) {
            cap *= 2;
            continue;
        }
        out.clear();
        return false;
    }
    out.clear();
    return false;
}

// Parse EFI_LOAD_OPTION: Attributes(4), FilePathListLength(2), Description(UTF-16LE NUL), DevicePath[].
void ParseLoadOption(const std::vector<BYTE>& raw, UINT32& attrs, std::wstring& desc, std::wstring& filePathHint) {
    attrs = 0;
    desc.clear();
    filePathHint.clear();
    if (raw.size() < 8) return;
    std::memcpy(&attrs, raw.data(), 4);
    UINT16 fpLen = 0;
    std::memcpy(&fpLen, raw.data() + 4, 2);
    size_t pos = 6;
    while (pos + 2 <= raw.size()) {
        wchar_t ch = static_cast<wchar_t>(raw[pos] | (raw[pos + 1] << 8));
        pos += 2;
        if (ch == 0) break;
        desc.push_back(ch);
    }
    size_t dpEnd = (pos + fpLen <= raw.size()) ? (pos + fpLen) : raw.size();
    while (pos + 4 <= dpEnd) {
        BYTE t = raw[pos];
        BYTE sub = raw[pos + 1];
        UINT16 nlen = static_cast<UINT16>(raw[pos + 2] | (raw[pos + 3] << 8));
        if (nlen < 4 || pos + nlen > dpEnd) break;
        if (t == 0x7F && sub == 0xFF) break;
        if (t == 0x04 && sub == 0x04 && nlen > 4) {
            for (size_t p = pos + 4; p + 2 <= pos + nlen; p += 2) {
                wchar_t ch = static_cast<wchar_t>(raw[p] | (raw[p + 1] << 8));
                if (ch == 0) break;
                filePathHint.push_back(ch);
            }
        }
        pos += nlen;
    }
}

bool AuditBootVariables(bool asJson) {
    if (!EnableFirmwarePrivilege()) {
        PrintWin32Error(L"Enable SeSystemEnvironmentPrivilege", GetLastError());
        return false;
    }

    auto readOrder = [](const std::wstring& name) -> std::vector<UINT16> {
        std::vector<BYTE> buf;
        std::vector<UINT16> res;
        if (ReadUefiVarBuf(name, EFI_GLOBAL_VARIABLE_GUID, buf)) {
            for (size_t i = 0; i + 2 <= buf.size(); i += 2) {
                UINT16 v = 0;
                std::memcpy(&v, buf.data() + i, 2);
                res.push_back(v);
            }
        }
        return res;
    };

    std::vector<UINT16> bootOrder = readOrder(L"BootOrder");
    std::vector<UINT16> driverOrder = readOrder(L"DriverOrder");
    std::vector<UINT16> sysPrepOrder = readOrder(L"SysPrepOrder");

    bool hasBootNext = false;
    UINT16 bootNext = 0;
    std::vector<BYTE> tmp;
    if (ReadUefiVarBuf(L"BootNext", EFI_GLOBAL_VARIABLE_GUID, tmp) && tmp.size() >= 2) {
        hasBootNext = true;
        std::memcpy(&bootNext, tmp.data(), 2);
    }

    auto readByte = [](const std::wstring& name, bool& present, BYTE& val) {
        std::vector<BYTE> b;
        present = ReadUefiVarBuf(name, EFI_GLOBAL_VARIABLE_GUID, b) && !b.empty();
        val = present ? b[0] : 0;
    };
    bool hasSb = false, hasSm = false, hasAm = false, hasDm = false;
    BYTE sb = 0, sm = 0, am = 0, dm = 0;
    readByte(L"SecureBoot", hasSb, sb);
    readByte(L"SetupMode", hasSm, sm);
    readByte(L"AuditMode", hasAm, am);
    readByte(L"DeployedMode", hasDm, dm);

    std::vector<BYTE> mokList, sbatLevel;
    bool hasMok = ReadUefiVarBuf(L"MokList", SHIM_LOCK_GUID, mokList);
    bool hasSbat = ReadUefiVarBuf(L"SbatLevel", SHIM_LOCK_GUID, sbatLevel);

    struct LoadEntry {
        std::wstring varName;
        UINT32 attrs = 0;
        std::wstring desc;
        std::wstring filePath;
    };
    auto loadEntries = [](const wchar_t* prefix, const std::vector<UINT16>& order) {
        std::vector<LoadEntry> out;
        for (UINT16 id : order) {
            wchar_t name[32];
            swprintf(name, 32, L"%ls%04X", prefix, id);
            std::vector<BYTE> b;
            if (ReadUefiVarBuf(name, EFI_GLOBAL_VARIABLE_GUID, b)) {
                LoadEntry e;
                e.varName = name;
                ParseLoadOption(b, e.attrs, e.desc, e.filePath);
                out.push_back(e);
            }
        }
        return out;
    };
    auto bootEntries = loadEntries(L"Boot", bootOrder);
    auto driverEntries = loadEntries(L"Driver", driverOrder);

    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("secure_boot"); if (hasSb) j.Uint(sb); else j.Null();
        j.Key("setup_mode"); if (hasSm) j.Uint(sm); else j.Null();
        j.Key("audit_mode"); if (hasAm) j.Uint(am); else j.Null();
        j.Key("deployed_mode"); if (hasDm) j.Uint(dm); else j.Null();
        j.Key("boot_next"); if (hasBootNext) j.Uint(bootNext); else j.Null();
        j.Key("mok_list_bytes"); j.Uint(hasMok ? mokList.size() : 0);
        std::string sbatStr;
        if (hasSbat) {
            size_t sbatLen = sbatLevel.size();
            while (sbatLen > 0 && sbatLevel[sbatLen - 1] == 0) {
                --sbatLen;
            }
            sbatStr.assign(reinterpret_cast<const char*>(sbatLevel.data()), sbatLen);
        }
        j.Key("sbat_level"); j.Str(sbatStr);

        j.Key("boot_order");
        j.BeginArray();
        for (const auto& e : bootEntries) {
            j.BeginObject();
            j.Key("var"); j.WStr(e.varName);
            j.Key("attributes"); j.Uint(e.attrs);
            j.Key("description"); j.WStr(e.desc);
            j.Key("file_path"); j.WStr(e.filePath);
            j.EndObject();
        }
        j.EndArray();

        j.Key("driver_order");
        j.BeginArray();
        for (const auto& e : driverEntries) {
            j.BeginObject();
            j.Key("var"); j.WStr(e.varName);
            j.Key("attributes"); j.Uint(e.attrs);
            j.Key("description"); j.WStr(e.desc);
            j.Key("file_path"); j.WStr(e.filePath);
            j.EndObject();
        }
        j.EndArray();

        j.Key("sysprep_order_count"); j.Uint(sysPrepOrder.size());
        j.EndObject();
        std::cout << j.Build() << "\n";
        return true;
    }

    std::wcout << L"\n--- UEFI Boot & Driver Persistence Variable Audit ---\n";
    std::wcout << L"[*] SecureBoot=" << (hasSb ? std::to_wstring(sb) : L"n/a")
               << L" SetupMode=" << (hasSm ? std::to_wstring(sm) : L"n/a")
               << L" AuditMode=" << (hasAm ? std::to_wstring(am) : L"n/a")
               << L" DeployedMode=" << (hasDm ? std::to_wstring(dm) : L"n/a") << L"\n";
    if (hasBootNext) {
        std::wcout << L"[!] BootNext SET: 0x" << std::hex << std::setw(4) << std::setfill(L'0')
                   << bootNext << std::dec << std::setfill(L' ') << L"\n";
    } else {
        std::wcout << L"[*] BootNext    : not set\n";
    }
    std::wcout << L"[*] BootOrder   : " << bootEntries.size() << L" entry(ies)\n";
    for (const auto& e : bootEntries) {
        std::wcout << L"    - " << e.varName << L" : \"" << e.desc << L"\" -> " << e.filePath << L"\n";
    }
    std::wcout << L"[*] DriverOrder : " << driverEntries.size() << L" entry(ies)\n";
    for (const auto& e : driverEntries) {
        std::wcout << L"    [!] " << e.varName << L" : \"" << e.desc << L"\" -> " << e.filePath << L"\n";
    }
    std::wcout << L"[*] SysPrepOrder: " << sysPrepOrder.size() << L" entry(ies)\n";
    std::wcout << L"[*] MokList     : " << (hasMok ? (std::to_wstring(mokList.size()) + L" bytes") : L"absent") << L"\n";
    std::wcout << L"[*] SbatLevel   : " << (hasSbat ? (std::to_wstring(sbatLevel.size()) + L" bytes") : L"absent") << L"\n";
    return true;
}

bool AuditBcd(const std::wstring& hivePath, bool asJson) {
    HMODULE hOff = LoadLibraryW(L"offreg.dll");
    if (!hOff) {
        PrintWin32Error(L"Load offreg.dll", GetLastError());
        return false;
    }
    auto fnOpenHive = ResolveProc<pfnOROpenHive>(hOff, "OROpenHive");
    auto fnCloseHive = ResolveProc<pfnORCloseHive>(hOff, "ORCloseHive");
    auto fnOpenKey = ResolveProc<pfnOROpenKey>(hOff, "OROpenKey");
    auto fnCloseKey = ResolveProc<pfnORCloseKey>(hOff, "ORCloseKey");
    auto fnEnumKey = ResolveProc<pfnOREnumKey>(hOff, "OREnumKey");
    auto fnGetValue = ResolveProc<pfnORGetValue>(hOff, "ORGetValue");
    if (!fnOpenHive || !fnCloseHive || !fnOpenKey || !fnCloseKey || !fnEnumKey || !fnGetValue) {
        std::wcerr << L"[-] Required offreg.dll exports unavailable.\n";
        FreeLibrary(hOff);
        return false;
    }

    HANDLE hive = nullptr;
    DWORD err = fnOpenHive(hivePath.c_str(), &hive);
    if (err != ERROR_SUCCESS) {
        PrintWin32Error(L"OROpenHive", err);
        FreeLibrary(hOff);
        return false;
    }
    HANDLE hObjects = nullptr;
    err = fnOpenKey(hive, L"Objects", &hObjects);
    if (err != ERROR_SUCCESS) {
        PrintWin32Error(L"OROpenKey(Objects)", err);
        fnCloseHive(hive);
        FreeLibrary(hOff);
        return false;
    }

    struct BcdFinding {
        std::wstring objectGuid;
        std::wstring elementId;
        std::wstring label;
        std::wstring detail;
    };
    std::vector<BcdFinding> findings;
    size_t objectCount = 0;

    auto checkBoolElem = [&](HANDLE hObj, const std::wstring& guid, const wchar_t* elemId, const wchar_t* label) {
        std::wstring sub = std::wstring(L"Elements\\") + elemId;
        HANDLE hEl = nullptr;
        if (fnOpenKey(hObj, sub.c_str(), &hEl) == ERROR_SUCCESS) {
            BYTE buf[16]{};
            DWORD cb = sizeof(buf), type = 0;
            if (fnGetValue(hEl, nullptr, L"Element", &type, buf, &cb) == ERROR_SUCCESS && cb >= 1 && buf[0] != 0) {
                findings.push_back({guid, elemId, label, L"enabled (non-zero)"});
            }
            fnCloseKey(hEl);
        }
    };

    DWORD index = 0;
    WCHAR name[256];
    while (true) {
        DWORD nameLen = 256;
        if (fnEnumKey(hObjects, index++, name, &nameLen, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        objectCount++;
        HANDLE hObj = nullptr;
        if (fnOpenKey(hObjects, name, &hObj) == ERROR_SUCCESS) {
            checkBoolElem(hObj, name, L"16000049", L"testsigning");
            checkBoolElem(hObj, name, L"16000048", L"nointegritychecks");
            checkBoolElem(hObj, name, L"16000010", L"bootdebug");
            checkBoolElem(hObj, name, L"1600007e", L"flightsigning");

            HANDLE hPath = nullptr;
            if (fnOpenKey(hObj, L"Elements\\12000002", &hPath) == ERROR_SUCCESS) {
                WCHAR pbuf[512]{};
                DWORD cb = sizeof(pbuf) - sizeof(WCHAR), type = 0;
                if (fnGetValue(hPath, nullptr, L"Element", &type, pbuf, &cb) == ERROR_SUCCESS && type == REG_SZ) {
                    std::wstring p(pbuf);
                    bool standard = (_wcsicmp(p.c_str(), L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi") == 0) ||
                                    (_wcsicmp(p.c_str(), L"\\Windows\\system32\\winload.efi") == 0) ||
                                    (_wcsicmp(p.c_str(), L"\\Windows\\system32\\winresume.efi") == 0) ||
                                    (_wcsicmp(p.c_str(), L"\\EFI\\Microsoft\\Boot\\memtest.efi") == 0);
                    if (!standard && !p.empty()) {
                        findings.push_back({name, L"12000002", L"non_standard_boot_path", p});
                    }
                }
                fnCloseKey(hPath);
            }
            fnCloseKey(hObj);
        }
    }

    fnCloseKey(hObjects);
    fnCloseHive(hive);
    FreeLibrary(hOff);

    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("hive"); j.WStr(hivePath);
        j.Key("object_count"); j.Uint(objectCount);
        j.Key("findings");
        j.BeginArray();
        for (const auto& f : findings) {
            j.BeginObject();
            j.Key("object"); j.WStr(f.objectGuid);
            j.Key("element"); j.WStr(f.elementId);
            j.Key("flag"); j.WStr(f.label);
            j.Key("detail"); j.WStr(f.detail);
            j.EndObject();
        }
        j.EndArray();
        j.EndObject();
        std::cout << j.Build() << "\n";
        return true;
    }

    std::wcout << L"\n--- Offline BCD Security Audit (" << hivePath << L") ---\n";
    std::wcout << L"[*] Inspected " << objectCount << L" BCD object(s); " << findings.size() << L" finding(s):\n";
    for (const auto& f : findings) {
        std::wcout << L"  [!] " << f.objectGuid << L" [" << f.elementId << L"] "
                   << f.label << L" = " << f.detail << L"\n";
    }
    return true;
}

bool ExtractSignature(const std::wstring& src, const std::wstring& dest) {
    std::vector<BYTE> file;
    if (!ReadAllFileW(src, file)) return false;
    PeSecurityInfo pe{};
    if (!InspectPeBuffer(file, pe)) return false;
    uint64_t secEnd = static_cast<uint64_t>(pe.secFileOffset) + static_cast<uint64_t>(pe.secSize);
    if (pe.secFileOffset == 0 || pe.secSize < 8 || secEnd > file.size()) {
        std::wcerr << L"[-] No valid Authenticode certificate table in " << src << L".\n";
        return false;
    }
    DWORD certLen = 0;
    std::memcpy(&certLen, file.data() + pe.secFileOffset, sizeof(certLen));
    if (certLen <= 8 || certLen > pe.secSize) {
        std::wcerr << L"[-] Invalid WIN_CERTIFICATE.dwLength (" << certLen << L").\n";
        return false;
    }
    DWORD payloadLen = certLen - 8;
    if (!WriteAllFileW(dest, file.data() + pe.secFileOffset + 8, payloadLen)) return false;
    std::wcout << L"[+] Wrote " << payloadLen << L" PKCS#7 bytes to " << dest << L"\n";
    return true;
}

bool InspectBcd(const std::wstring& hivePath) {
    HMODULE hOff = LoadLibraryW(L"offreg.dll");
    if (!hOff) { PrintWin32Error(L"Load offreg.dll", GetLastError()); return false; }
    auto fnOpenHive = ResolveProc<pfnOROpenHive>(hOff, "OROpenHive");
    auto fnCloseHive = ResolveProc<pfnORCloseHive>(hOff, "ORCloseHive");
    auto fnOpenKey = ResolveProc<pfnOROpenKey>(hOff, "OROpenKey");
    auto fnCloseKey = ResolveProc<pfnORCloseKey>(hOff, "ORCloseKey");
    auto fnEnumKey = ResolveProc<pfnOREnumKey>(hOff, "OREnumKey");
    if (!fnOpenHive || !fnCloseHive || !fnOpenKey || !fnCloseKey || !fnEnumKey) {
        FreeLibrary(hOff);
        return false;
    }
    HANDLE hive = nullptr;
    if (fnOpenHive(hivePath.c_str(), &hive) != ERROR_SUCCESS) { FreeLibrary(hOff); return false; }
    HANDLE hObjects = nullptr;
    if (fnOpenKey(hive, L"Objects", &hObjects) != ERROR_SUCCESS) {
        fnCloseHive(hive); FreeLibrary(hOff); return false;
    }
    std::wcout << L"\n================ ACTIVE BCD OBJECT GUIDS (Objects\\) ================\n";
    DWORD index = 0;
    WCHAR name[256];
    while (true) {
        DWORD nameLen = 256;
        if (fnEnumKey(hObjects, index++, name, &nameLen, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wcout << L"  " << name;
        if (_wcsicmp(name, BCD_BOOTMGR_GUID) == 0) std::wcout << L"  ({bootmgr})";
        std::wcout << L"\n";
    }
    std::wcout << L"====================================================================\n";
    fnCloseKey(hObjects);
    fnCloseHive(hive);
    FreeLibrary(hOff);
    return true;
}

bool ModifyTimeout(const std::wstring& hivePath, DWORD seconds) {
    HMODULE hOff = LoadLibraryW(L"offreg.dll");
    if (!hOff) { PrintWin32Error(L"Load offreg.dll", GetLastError()); return false; }
    auto fnOpenHive = ResolveProc<pfnOROpenHive>(hOff, "OROpenHive");
    auto fnCloseHive = ResolveProc<pfnORCloseHive>(hOff, "ORCloseHive");
    auto fnOpenKey = ResolveProc<pfnOROpenKey>(hOff, "OROpenKey");
    auto fnCreateKey = ResolveProc<pfnORCreateKey>(hOff, "ORCreateKey");
    auto fnCloseKey = ResolveProc<pfnORCloseKey>(hOff, "ORCloseKey");
    auto fnSetValue = ResolveProc<pfnORSetValue>(hOff, "ORSetValue");
    auto fnSaveHive = ResolveProc<pfnORSaveHive>(hOff, "ORSaveHive");
    if (!fnOpenHive || !fnCloseHive || !fnOpenKey || !fnCreateKey || !fnCloseKey || !fnSetValue || !fnSaveHive) {
        FreeLibrary(hOff); return false;
    }
    HANDLE hive = nullptr;
    if (fnOpenHive(hivePath.c_str(), &hive) != ERROR_SUCCESS) { FreeLibrary(hOff); return false; }
    std::wstring bootMgrPath = std::wstring(L"Objects\\") + BCD_BOOTMGR_GUID;
    HANDLE hBootMgr = nullptr;
    if (fnOpenKey(hive, bootMgrPath.c_str(), &hBootMgr) != ERROR_SUCCESS) {
        fnCloseHive(hive); FreeLibrary(hOff); return false;
    }
    HANDLE hElements = nullptr, hTimeout = nullptr;
    DWORD disp = 0;
    bool ok = false;
    if (fnCreateKey(hBootMgr, L"Elements", nullptr, 0, nullptr, &hElements, &disp) == ERROR_SUCCESS) {
        if (fnCreateKey(hElements, BCD_TIMEOUT_ELEM, nullptr, 0, nullptr, &hTimeout, &disp) == ERROR_SUCCESS) {
            UINT64 timeout64 = static_cast<UINT64>(seconds);
            if (fnSetValue(hTimeout, L"Element", REG_BINARY,
                           reinterpret_cast<const BYTE*>(&timeout64), sizeof(timeout64)) == ERROR_SUCCESS) {
                std::wstring out = hivePath + L".timeout" + std::to_wstring(seconds);
                DeleteFileW(out.c_str());
                if (fnSaveHive(hive, out.c_str(), 6, 1) == ERROR_SUCCESS) {
                    std::wcout << L"[+] Updated {bootmgr}\\Elements\\" << BCD_TIMEOUT_ELEM
                               << L"\\Element = " << seconds << L"s\n[+] Saved to " << out << L"\n";
                    ok = true;
                }
            }
            fnCloseKey(hTimeout);
        }
        fnCloseKey(hElements);
    }
    fnCloseKey(hBootMgr);
    fnCloseHive(hive);
    FreeLibrary(hOff);
    return ok;
}

bool SaveUefiVariable(const std::wstring& name, const std::wstring& outPath, size_t* outBytes = nullptr, bool quiet = false) {
    const wchar_t* guid = GetSecureBootVariableGuid(name.c_str());
    std::vector<BYTE> buffer;
    if (!ReadUefiVarBuf(name, guid, buffer)) {
        if (!quiet) {
            std::wstring what = L"Extract " + name + L" (" + guid + L")";
            PrintWin32Error(what.c_str(), GetLastError());
        }
        return false;
    }
    if (!WriteAllFileW(outPath, buffer.data(), buffer.size())) return false;
    if (outBytes) *outBytes = buffer.size();
    if (!quiet) {
        std::wcout << L"[+] Extracted '" << name << L"' (" << buffer.size() << L" bytes) -> " << outPath << L"\n";
    }
    return true;
}

bool ParseEsl(const std::wstring& path) {
    std::vector<BYTE> data;
    if (!ReadAllFileW(path, data)) return false;
    if (data.size() < 28) return false;
    std::wcout << L"\n--- Parsing UEFI Signature List (.esl) Binary Layout ---\n";
    size_t off = 0;
    int block = 0;
    while (off < data.size()) {
        if (data.size() - off < 28) return false;
        GUID type{};
        DWORD listSize = 0, headerSize = 0, sigSize = 0;
        std::memcpy(&type, data.data() + off, sizeof(GUID));
        std::memcpy(&listSize, data.data() + off + 16, 4);
        std::memcpy(&headerSize, data.data() + off + 20, 4);
        std::memcpy(&sigSize, data.data() + off + 24, 4);
        if (listSize < 28 || listSize > data.size() - off || headerSize > listSize - 28 ||
            sigSize < 16 || sigSize > listSize - 28 - headerSize) return false;
        block++;
        DWORD count = (listSize - 28 - headerSize) / sigSize;
        bool isSha256 = IsEqualGUID(type, GUID_EFI_CERT_SHA256) != 0;
        bool isX509 = IsEqualGUID(type, GUID_EFI_CERT_X509) != 0;
        bool isX509Sha256 = IsEqualGUID(type, GUID_EFI_CERT_X509_SHA256) != 0;
        std::wcout << L"[Block " << block << L"] list=" << listSize << L" entries=" << count << L"\n";
        size_t entry = off + 28 + headerSize;
        for (DWORD i = 0; i < count; i++) {
            std::wcout << L"  entry " << (i + 1);
            if ((isSha256 || isX509Sha256) && sigSize >= 48) {
                std::string hex = btt::BytesToHex(data.data() + entry + 16, 32);
                std::wcout << L" sha256=" << std::wstring(hex.begin(), hex.end());
            } else if (isX509) {
                std::wcout << L" der_bytes=" << (sigSize - 16);
            }
            std::wcout << L"\n";
            entry += sigSize;
        }
        off += listSize;
    }
    return block > 0;
}

bool EslToCer(const std::wstring& esl, const std::wstring& cer) {
    std::vector<BYTE> data;
    if (!ReadAllFileW(esl, data)) return false;
    size_t off = 0;
    while (off + 28 <= data.size()) {
        GUID type{};
        DWORD listSize = 0, headerSize = 0, sigSize = 0;
        std::memcpy(&type, data.data() + off, sizeof(GUID));
        std::memcpy(&listSize, data.data() + off + 16, 4);
        std::memcpy(&headerSize, data.data() + off + 20, 4);
        std::memcpy(&sigSize, data.data() + off + 24, 4);
        if (listSize < 28 || listSize > data.size() - off || headerSize > listSize - 28 ||
            sigSize <= 16 || sigSize > listSize - 28 - headerSize) return false;
        if (IsEqualGUID(type, GUID_EFI_CERT_X509)) {
            size_t entry = off + 28 + headerSize;
            const BYTE* cert = data.data() + entry + 16;
            DWORD certLen = sigSize - 16;
            PCCERT_CONTEXT ctx = CertCreateCertificateContext(X509_ASN_ENCODING, cert, certLen);
            if (ctx) CertFreeCertificateContext(ctx);
            if (!WriteAllFileW(cer, cert, certLen)) return false;
            std::wcout << L"[+] Wrote " << certLen << L" certificate bytes to " << cer << L"\n";
            return true;
        }
        off += listSize;
    }
    return false;
}

bool DumpSmbios() {
    constexpr DWORD kRsmbSignature = 0x52534D42;
    DWORD size = GetSystemFirmwareTable(kRsmbSignature, 0, nullptr, 0);
    if (size == 0) { PrintWin32Error(L"GetSystemFirmwareTable(RSMB)", GetLastError()); return false; }
    std::vector<BYTE> buf(size);
    if (GetSystemFirmwareTable(kRsmbSignature, 0, buf.data(), size) == 0) return false;
    std::wcout << L"[*] SMBIOS raw table " << size << L" bytes. First 64:\n";
    for (DWORD i = 0; i < size && i < 64; i++) {
        std::wcout << std::hex << std::setw(2) << std::setfill(L'0') << static_cast<int>(buf[i]) << L" ";
        if ((i + 1) % 16 == 0) std::wcout << L"\n";
    }
    std::wcout << std::dec << std::setfill(L' ') << L"\n";
    return true;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (HasHelpFlag(argc, argv)) {
        PrintUsage();
        return 0;
    }
    if (argc < 2) {
        std::wcerr << L"[-] Missing command switch.\n";
        PrintUsage();
        return 1;
    }

    bool asJson = false;
    std::vector<std::wstring> args;
    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--json") == 0) {
            asJson = true;
        } else {
            args.emplace_back(argv[i]);
        }
    }
    if (args.empty()) {
        std::wcerr << L"[-] Missing command switch.\n";
        PrintUsage();
        return 1;
    }

    const std::wstring& cmd = args[0];
    PlatformStatus host = ProbePlatform();
    if (cmd == L"--probe") {
        if (asJson) {
            btt::JsonWriter j;
            j.BeginObject();
            j.Key("firmware"); j.WStr(host.firmwareName);
            j.Key("uefi"); j.Bool(host.uefi);
            j.Key("tpm"); j.Bool(host.tpm);
            j.Key("tpm_version"); j.WStr(host.tpmVersion);
            j.EndObject();
            std::cout << j.Build() << "\n";
        } else {
            PrintPlatformProbe();
        }
        return 0;
    }

    if (!asJson) {
        btt::PrintRandomWin32Banner({34, 46, 47}, "LowLevelBootTools - ESP, BCD, NVRAM & Persistence Inspector");
        PrintPlatformProbe();
    }

    if (cmd == L"--list-root") return ListDirectoryContents(SYS_PARTITION_ROOT) ? 0 : 1;
    if (cmd == L"--list-boot") return ListDirectoryContents(BOOT_DIR_PATH) ? 0 : 1;
    if (cmd == L"--scan-esp") {
        return ScanEsp(args.size() > 1 ? args[1] : EFI_ROOT_PATH, asJson) ? 0 : 1;
    }
    if (cmd == L"--audit-boot-vars") {
        if (!host.uefi) {
            std::wcerr << L"[-] Non-UEFI boot; UEFI boot variables are unavailable.\n";
            return 1;
        }
        return AuditBootVariables(asJson) ? 0 : 1;
    }
    if (cmd == L"--audit-bcd") {
        return AuditBcd(args.size() > 1 ? args[1] : L"BCD", asJson) ? 0 : 1;
    }
    if (cmd == L"--parse-boot-file" || cmd == L"--parse") {
        return ParseBootFile(args.size() > 1 ? args[1] : BOOT_DIR_PATH + L"bootmgfw.efi", asJson) ? 0 : 1;
    }
    if (cmd == L"--extract-boot") {
        return ExtractRawBootFile(BOOT_DIR_PATH + L"bootmgfw.efi",
                                  args.size() > 1 ? args[1] : L"bootmgfw.efi") ? 0 : 1;
    }
    if (cmd == L"--extract-sig") {
        return ExtractSignature(args.size() > 1 ? args[1] : BOOT_DIR_PATH + L"bootmgfw.efi",
                                args.size() > 2 ? args[2] : L"bootmgfw_signature.p7b") ? 0 : 1;
    }
    if (cmd == L"--extract-bcd") {
        return ExtractRawBootFile(BOOT_DIR_PATH + L"BCD", args.size() > 1 ? args[1] : L"BCD") ? 0 : 1;
    }
    if (cmd == L"--inspect-bcd") {
        return InspectBcd(args.size() > 1 ? args[1] : L"BCD") ? 0 : 1;
    }
    if (cmd == L"--modify-timeout") {
        if (args.size() < 2 || args[1].empty() || args[1][0] == L'-') {
            std::wcerr << L"[-] --modify-timeout requires <seconds>.\n";
            return 1;
        }
        errno = 0;
        wchar_t* end = nullptr;
        unsigned long sec = wcstoul(args[1].c_str(), &end, 10);
        if (errno != 0 || !end || *end != L'\0' || sec > 86400UL) return 1;
        return ModifyTimeout(args.size() > 2 ? args[2] : L"BCD", static_cast<DWORD>(sec)) ? 0 : 1;
    }
    if (cmd == L"--extract-all-keys" || cmd == L"--extract-hardware-keys") {
        if (!host.uefi) return 1;
        if (!EnableFirmwarePrivilege()) {
            PrintWin32Error(L"Enable SeSystemEnvironmentPrivilege", GetLastError());
            return 1;
        }
        std::wstring dir = args.size() > 1 ? args[1] : L"nvram";
        CreateDirectoryW(dir.c_str(), nullptr);
        int extracted = 0;
        btt::JsonWriter j;
        if (asJson) {
            j.BeginObject();
            j.Key("out_dir"); j.WStr(dir);
            j.Key("variables");
            j.BeginObject();
        }
        for (const wchar_t* name : { L"PK", L"KEK", L"db", L"dbx", L"dbt" }) {
            size_t nb = 0;
            bool ok = SaveUefiVariable(name, dir + L"\\" + name + L".esl", &nb, asJson);
            if (ok) extracted++;
            if (asJson) {
                j.Key(btt::WideToUtf8(name));
                if (ok) j.Uint(nb); else j.Null();
            }
        }
        if (asJson) {
            j.EndObject();
            j.Key("extracted_count"); j.Int(extracted);
            j.EndObject();
            std::cout << j.Build() << "\n";
        }
        return extracted > 0 ? 0 : 1;
    }
    if (cmd == L"--parse-esl") return ParseEsl(args.size() > 1 ? args[1] : L"nvram\\db.esl") ? 0 : 1;
    if (cmd == L"--esl-to-cer") {
        if (args.size() < 2) return 1;
        return EslToCer(args[1], args.size() > 2 ? args[2] : L"extracted.cer") ? 0 : 1;
    }
    if (cmd == L"--dump-smbios") return DumpSmbios() ? 0 : 1;

    std::wcerr << L"[-] Unknown switch: " << cmd << L"\n";
    PrintUsage();
    return 1;
}
