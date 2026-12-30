// BootTrust Toolkit — win32/ParseSmBios.cpp
//
// Reads the live Windows RSMB (SMBIOS) firmware table via GetSystemFirmwareTable
// and decodes Type 0 (BIOS), Type 1 (System, including DMTF SMBIOS 2.6+ mixed-endian
// UUID), Type 2 (Baseboard), and Type 3 (Chassis) structures with full bounds checks.

#include <windows.h>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>
#include "PlatformProbe.h"
#include "JsonOutput.h"
#include "Banner.h"

namespace {

#pragma pack(push, 1)
struct RawSmbiosHeader {
    BYTE used20CallingMethod;
    BYTE smbiosMajorVersion;
    BYTE smbiosMinorVersion;
    BYTE dmiRevision;
    DWORD length;
};

struct SmbiosStructHeader {
    BYTE type;
    BYTE length;
    WORD handle;
};
#pragma pack(pop)

// Safely extract a 1-based string from an SMBIOS structure's trailing string pool.
// Inputs:  structStart - start of the SMBIOS structure;
//          tableEnd    - one-past-end pointer of the SMBIOS table buffer;
//          stringIndex - 1-based string number (0 means not specified).
// Outputs: Decoded ASCII string or a status label; never reads past tableEnd.
std::string GetSMBIOSString(const BYTE* structStart, const BYTE* tableEnd, BYTE stringIndex) {
    if (stringIndex == 0) return "Not Specified";
    if (!structStart || !tableEnd || structStart + sizeof(SmbiosStructHeader) > tableEnd) {
        return "Malformed Structure";
    }

    const auto* hdr = reinterpret_cast<const SmbiosStructHeader*>(structStart);
    if (hdr->length < sizeof(SmbiosStructHeader) || structStart + hdr->length >= tableEnd) {
        return "Out of Bounds";
    }

    const char* p = reinterpret_cast<const char*>(structStart + hdr->length);
    const char* end = reinterpret_cast<const char*>(tableEnd);
    int currentIdx = 1;

    // Each SMBIOS string is NUL-terminated; an empty string (*p == '\0') ends the pool.
    while (p < end && *p != '\0') {
        const char* nul = static_cast<const char*>(std::memchr(p, '\0', static_cast<size_t>(end - p)));
        if (!nul) {
            return "Unterminated String";
        }
        if (currentIdx == static_cast<int>(stringIndex)) {
            return std::string(p, static_cast<size_t>(nul - p));
        }
        p = nul + 1;
        currentIdx++;
    }
    return "Unknown String Index";
}

// Format a 16-byte SMBIOS Type 1 UUID according to DMTF SMBIOS Spec Section 7.2.1.
// SMBIOS 2.6+ encodes time_low(4), time_mid(2), time_hi_and_version(2) in little-endian.
std::string FormatSmbiosUuid(const BYTE* u, BYTE majorVer, BYTE minorVer) {
    bool mixedEndian = (majorVer > 2) || (majorVer == 2 && minorVer >= 6);
    static const int kMixedOrder[16] = { 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15 };
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (int i = 0; i < 16; i++) {
        int idx = mixedEndian ? kMixedOrder[i] : i;
        ss << std::setw(2) << static_cast<int>(u[idx]);
        if (i == 3 || i == 5 || i == 7 || i == 9) ss << "-";
    }
    return ss.str();
}

bool ParseAndDisplaySMBIOS(bool asJson) {
    if (!asJson) {
        std::wcout << L"\n=========================================================================\n";
        std::wcout << L"               LOW-LEVEL SMBIOS HARDWARE PROFILE VIEWER                  \n";
        std::wcout << L"=========================================================================\n";
    }

    constexpr DWORD kRsmbSignature = 0x52534D42; // 'RSMB'
    DWORD bytesRequired = GetSystemFirmwareTable(kRsmbSignature, 0, nullptr, 0);
    if (bytesRequired == 0) {
        PrintWin32Error(L"GetSystemFirmwareTable(RSMB)", GetLastError());
        return false;
    }
    if (bytesRequired < sizeof(RawSmbiosHeader)) {
        std::wcerr << L"[-] SMBIOS table shorter than 8-byte RawSMBIOSData header.\n";
        return false;
    }

    std::vector<BYTE> tableBuffer(bytesRequired);
    if (GetSystemFirmwareTable(kRsmbSignature, 0, tableBuffer.data(), bytesRequired) == 0) {
        PrintWin32Error(L"GetSystemFirmwareTable(RSMB) read", GetLastError());
        return false;
    }

    RawSmbiosHeader rawHdr{};
    std::memcpy(&rawHdr, tableBuffer.data(), sizeof(rawHdr));

    size_t tableLimit = sizeof(RawSmbiosHeader) + static_cast<size_t>(rawHdr.length);
    if (tableLimit > bytesRequired) tableLimit = bytesRequired;

    std::string biosVendor, biosVer, biosDate, sysMfg, sysProd, sysSer, sysUuid, bbMfg, bbProd, bbVer, chMfg;
    int chassisCode = -1;

    if (!asJson) {
        std::cout << "[*] SMBIOS Version: " << static_cast<int>(rawHdr.smbiosMajorVersion)
                  << "." << static_cast<int>(rawHdr.smbiosMinorVersion)
                  << " (" << (tableLimit - sizeof(RawSmbiosHeader)) << " table bytes)\n\n";
        std::cout << std::left << std::setw(10) << "Type"
                  << std::setw(30) << "Hardware Property Field" << "Decoded Firmware Value\n";
        std::cout << std::string(75, '-') << "\n";
    }

    const BYTE* pRawData = tableBuffer.data();
    const BYTE* tableEnd = pRawData + tableLimit;
    size_t offset = sizeof(RawSmbiosHeader);

    while (offset + sizeof(SmbiosStructHeader) <= tableLimit) {
        const BYTE* structStart = pRawData + offset;
        const auto* pHeader = reinterpret_cast<const SmbiosStructHeader*>(structStart);
        if (pHeader->length < sizeof(SmbiosStructHeader) || offset + pHeader->length > tableLimit) break;
        if (pHeader->type == 127) break;

        if (pHeader->type == 0 && pHeader->length >= 9) {
            biosVendor = GetSMBIOSString(structStart, tableEnd, structStart[4]);
            biosVer    = GetSMBIOSString(structStart, tableEnd, structStart[5]);
            biosDate   = GetSMBIOSString(structStart, tableEnd, structStart[8]);
            if (!asJson) {
                std::cout << std::setw(10) << "[Type 0]" << std::setw(30) << "BIOS Vendor" << biosVendor << "\n"
                          << std::setw(10) << "" << std::setw(30) << "BIOS Version" << biosVer << "\n"
                          << std::setw(10) << "" << std::setw(30) << "BIOS Release Date" << biosDate << "\n"
                          << std::string(75, '.') << "\n";
            }
        } else if (pHeader->type == 1 && pHeader->length >= 8) {
            sysMfg  = GetSMBIOSString(structStart, tableEnd, structStart[4]);
            sysProd = GetSMBIOSString(structStart, tableEnd, structStart[5]);
            sysSer  = GetSMBIOSString(structStart, tableEnd, structStart[7]);
            if (pHeader->length >= 24) {
                sysUuid = FormatSmbiosUuid(structStart + 8, rawHdr.smbiosMajorVersion, rawHdr.smbiosMinorVersion);
            }
            if (!asJson) {
                std::cout << std::setw(10) << "[Type 1]" << std::setw(30) << "System Manufacturer" << sysMfg << "\n"
                          << std::setw(10) << "" << std::setw(30) << "Product Name/Model" << sysProd << "\n"
                          << std::setw(10) << "" << std::setw(30) << "System Serial Number" << sysSer << "\n";
                if (!sysUuid.empty()) {
                    std::cout << std::setw(10) << "" << std::setw(30) << "Platform GUID/UUID" << sysUuid << "\n";
                }
                std::cout << std::string(75, '.') << "\n";
            }
        } else if (pHeader->type == 2 && pHeader->length >= 7) {
            bbMfg  = GetSMBIOSString(structStart, tableEnd, structStart[4]);
            bbProd = GetSMBIOSString(structStart, tableEnd, structStart[5]);
            bbVer  = GetSMBIOSString(structStart, tableEnd, structStart[6]);
            if (!asJson) {
                std::cout << std::setw(10) << "[Type 2]" << std::setw(30) << "Motherboard Manufacturer" << bbMfg << "\n"
                          << std::setw(10) << "" << std::setw(30) << "Motherboard Product" << bbProd << "\n"
                          << std::setw(10) << "" << std::setw(30) << "Motherboard Version" << bbVer << "\n"
                          << std::string(75, '.') << "\n";
            }
        } else if (pHeader->type == 3 && pHeader->length >= 6) {
            chMfg = GetSMBIOSString(structStart, tableEnd, structStart[4]);
            chassisCode = static_cast<int>(structStart[5]);
            if (!asJson) {
                std::cout << std::setw(10) << "[Type 3]" << std::setw(30) << "Chassis Manufacturer" << chMfg << "\n"
                          << std::setw(10) << "" << std::setw(30) << "Chassis Structural Type"
                          << "Code: 0x" << std::hex << chassisCode << std::dec << "\n"
                          << std::string(75, '-') << "\n";
            }
        }

        offset += pHeader->length;
        while (offset + 1 < tableLimit && !(pRawData[offset] == 0 && pRawData[offset + 1] == 0)) offset++;
        if (offset + 2 > tableLimit) break;
        offset += 2;
    }

    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("smbios_major"); j.Uint(rawHdr.smbiosMajorVersion);
        j.Key("smbios_minor"); j.Uint(rawHdr.smbiosMinorVersion);
        j.Key("bios_vendor"); j.Str(biosVendor);
        j.Key("bios_version"); j.Str(biosVer);
        j.Key("bios_date"); j.Str(biosDate);
        j.Key("system_manufacturer"); j.Str(sysMfg);
        j.Key("system_product"); j.Str(sysProd);
        j.Key("system_serial"); j.Str(sysSer);
        j.Key("system_uuid"); j.Str(sysUuid);
        j.Key("baseboard_manufacturer"); j.Str(bbMfg);
        j.Key("baseboard_product"); j.Str(bbProd);
        j.Key("baseboard_version"); j.Str(bbVer);
        j.Key("chassis_manufacturer"); j.Str(chMfg);
        j.Key("chassis_type_code"); j.Int(chassisCode);
        j.EndObject();
        std::cout << j.Build() << "\n";
    }
    return true;
}

void PrintUsage() {
    std::wcout <<
        L"ParseSmBios.exe - Decoded SMBIOS Type 0/1/2/3 hardware profile viewer\n\n"
        L"Usage:\n"
        L"  ParseSmBios.exe --parse-smbios [--json]   Walk live RSMB table (Types 0, 1, 2, 3)\n"
        L"  ParseSmBios.exe --probe [--json]          Print firmware type and TPM presence, then exit\n"
        L"  ParseSmBios.exe --help                    Show this text\n\n"
        L"Exit codes:\n"
        L"  0  Succeeded\n"
        L"  1  Usage error or RSMB query failure\n";
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    if (HasHelpFlag(argc, argv)) {
        PrintUsage();
        return 0;
    }
    bool asJson = false;
    std::wstring flag;
    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--json") == 0) {
            asJson = true;
        } else if (flag.empty()) {
            flag = argv[i];
        } else {
            std::wcerr << L"[-] Unexpected argument: " << argv[i] << L"\n";
            PrintUsage();
            return 1;
        }
    }
    if (flag.empty()) {
        PrintUsage();
        return 1;
    }
    if (!asJson && flag != L"--probe") {
        btt::PrintRandomWin32Banner({25, 42, 54}, "ParseSmBios - SMBIOS Hardware & Firmware Table Decoder");
    }
    if (!asJson) PrintPlatformProbe();
    if (flag == L"--probe") {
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
    if (flag == L"--parse-smbios") {
        return ParseAndDisplaySMBIOS(asJson) ? 0 : 1;
    }
    std::wcerr << L"[-] Unknown argument: " << flag << L"\n";
    PrintUsage();
    return 1;
}
