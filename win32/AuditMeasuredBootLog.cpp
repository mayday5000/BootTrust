// BootTrust Toolkit — win32/AuditMeasuredBootLog.cpp
//
// Reads the TCG Measured Boot event log through TPM Base Services (tbs.lib)
// or from an offline binary file (--file) and prints an attestation report.
// Supports both TPM 2.0 crypto-agile logs (TCG_EfiSpecIDEvent "Spec ID Event03"
// followed by TCG_PCR_EVENT2 records) and legacy SHA-1 TCG_PCR_EVENT logs.

#include <windows.h>
#include <tbs.h>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
#include "PlatformProbe.h"
#include "JsonOutput.h"
#include "Banner.h"

#ifdef _MSC_VER
#pragma comment(lib, "tbs.lib")
#endif

namespace {

// TCG PC Client Platform Firmware Profile (PFP) event type constants.
constexpr UINT32 kEvPrebootCert              = 0x00000000;
constexpr UINT32 kEvPostCode                 = 0x00000001;
constexpr UINT32 kEvNoAction                 = 0x00000003;
constexpr UINT32 kEvSeparator                = 0x00000004;
constexpr UINT32 kEvAction                   = 0x00000005;
constexpr UINT32 kEvEventTag                 = 0x00000006;
constexpr UINT32 kEvSCrtmContents            = 0x00000007;
constexpr UINT32 kEvSCrtmVersion             = 0x00000008;
constexpr UINT32 kEvCpuMicrocode             = 0x00000009;
constexpr UINT32 kEvPlatformConfigFlags      = 0x0000000A;
constexpr UINT32 kEvTableOfDevices           = 0x0000000B;
constexpr UINT32 kEvCompactHash              = 0x0000000C;
constexpr UINT32 kEvIpl                      = 0x0000000D;
constexpr UINT32 kEvEfiVariableDriverConfig  = 0x80000001;
constexpr UINT32 kEvEfiVariableBoot          = 0x80000002;
constexpr UINT32 kEvEfiBootServicesApp       = 0x80000003;
constexpr UINT32 kEvEfiBootServicesDriver    = 0x80000004;
constexpr UINT32 kEvEfiRuntimeServicesDriver = 0x80000005;
constexpr UINT32 kEvEfiGptEvent              = 0x80000006;
constexpr UINT32 kEvEfiAction                = 0x80000007;
constexpr UINT32 kEvEfiPlatformFwBlob        = 0x80000008;
constexpr UINT32 kEvEfiHandoffTables         = 0x80000009;
constexpr UINT32 kEvEfiPlatformFwBlob2       = 0x8000000A;
constexpr UINT32 kEvEfiHandoffTables2        = 0x8000000B;
constexpr UINT32 kEvEfiHcrtmEvent            = 0x80000010;
constexpr UINT32 kEvEfiVariableAuthority     = 0x800000E0;
constexpr UINT32 kEvEfiSpdmFwBlob            = 0x800000E1;
constexpr UINT32 kEvEfiSpdmFwConfig          = 0x800000E2;

// Standard TPM 2.0 hash algorithm IDs (TPM_ALG_ID).
constexpr UINT16 kTpmAlgSha1   = 0x0004;
constexpr UINT16 kTpmAlgSha256 = 0x000B;
constexpr UINT16 kTpmAlgSha384 = 0x000C;
constexpr UINT16 kTpmAlgSha512 = 0x000D;
constexpr UINT16 kTpmAlgSm3    = 0x0012;

// Fixed header size of legacy TCG_PCR_EVENT (PCRIndex[4] + EventType[4] + Digest[20] + EventSize[4]).
constexpr size_t kLegacyEventHeaderSize = 32;
constexpr UINT32 kMaxDigestCount = 16;

void PrintUsage() {
    std::wcout <<
        L"AuditMeasuredBootLog.exe - TCG Measured Boot event log inspector\n\n"
        L"Usage:\n"
        L"  AuditMeasuredBootLog.exe                 Focused attestation report (PCR 0, 4, 7, 11)\n"
        L"  AuditMeasuredBootLog.exe --all           Print every event across all PCRs\n"
        L"  AuditMeasuredBootLog.exe --json          Emit machine-readable JSON summary to stdout\n"
        L"  AuditMeasuredBootLog.exe --dump <path>   Save raw binary TCG event log to <path> for\n"
        L"                                           offline analysis or verify_signatures.sh pcr7-diff\n"
        L"  AuditMeasuredBootLog.exe --file <path>   Parse a saved binary TCG event log offline\n"
        L"  AuditMeasuredBootLog.exe --probe         Print firmware type and TPM presence, then exit\n"
        L"  AuditMeasuredBootLog.exe --help          Show this text\n\n"
        L"Notes:\n"
        L"  - Supports both TPM 2.0 crypto-agile (Spec ID Event03 / TCG_PCR_EVENT2)\n"
        L"    and legacy SHA-1 (TCG_PCR_EVENT) event logs.\n"
        L"  - A host without a visible TPM returns 0x8028400f (TBS_E_TPM_NOT_FOUND).\n\n"
        L"Exit codes:\n"
        L"  0  Log parsed cleanly (or --help / --probe succeeded)\n"
        L"  1  Usage error, missing TPM/TBS failure, file I/O error, or malformed log\n";
}

// Read an unaligned little-endian UINT16 safely.
UINT16 ReadU16Le(const BYTE* p) {
    return static_cast<UINT16>(p[0]) | (static_cast<UINT16>(p[1]) << 8);
}

// Read an unaligned little-endian UINT32 safely.
UINT32 ReadU32Le(const BYTE* p) {
    return static_cast<UINT32>(p[0]) |
           (static_cast<UINT32>(p[1]) << 8) |
           (static_cast<UINT32>(p[2]) << 16) |
           (static_cast<UINT32>(p[3]) << 24);
}

// Map a TCG event type constant to its specification name.
std::wstring GetTcgEventTypeName(UINT32 eventType) {
    switch (eventType) {
        case kEvPrebootCert:              return L"EV_PREBOOT_CERT";
        case kEvPostCode:                 return L"EV_POST_CODE";
        case kEvNoAction:                 return L"EV_NO_ACTION";
        case kEvSeparator:                return L"EV_SEPARATOR";
        case kEvAction:                   return L"EV_ACTION";
        case kEvEventTag:                 return L"EV_EVENT_TAG";
        case kEvSCrtmContents:            return L"EV_S_CRTM_CONTENTS";
        case kEvSCrtmVersion:             return L"EV_S_CRTM_VERSION";
        case kEvCpuMicrocode:             return L"EV_CPU_MICROCODE";
        case kEvPlatformConfigFlags:      return L"EV_PLATFORM_CONFIG_FLAGS";
        case kEvTableOfDevices:           return L"EV_TABLE_OF_DEVICES";
        case kEvCompactHash:              return L"EV_COMPACT_HASH";
        case kEvIpl:                      return L"EV_IPL";
        case kEvEfiVariableDriverConfig:  return L"EV_EFI_VARIABLE_DRIVER_CONFIG";
        case kEvEfiVariableBoot:          return L"EV_EFI_VARIABLE_BOOT";
        case kEvEfiBootServicesApp:       return L"EV_EFI_BOOT_SERVICES_APPLICATION";
        case kEvEfiBootServicesDriver:    return L"EV_EFI_BOOT_SERVICES_DRIVER";
        case kEvEfiRuntimeServicesDriver: return L"EV_EFI_RUNTIME_SERVICES_DRIVER";
        case kEvEfiGptEvent:              return L"EV_EFI_GPT_EVENT";
        case kEvEfiAction:                return L"EV_EFI_ACTION";
        case kEvEfiPlatformFwBlob:        return L"EV_EFI_PLATFORM_FIRMWARE_BLOB";
        case kEvEfiHandoffTables:         return L"EV_EFI_HANDOFF_TABLES";
        case kEvEfiPlatformFwBlob2:       return L"EV_EFI_PLATFORM_FIRMWARE_BLOB2";
        case kEvEfiHandoffTables2:        return L"EV_EFI_HANDOFF_TABLES2";
        case kEvEfiHcrtmEvent:            return L"EV_EFI_HCRTM_EVENT";
        case kEvEfiVariableAuthority:     return L"EV_EFI_VARIABLE_AUTHORITY";
        case kEvEfiSpdmFwBlob:            return L"EV_EFI_SPDM_FIRMWARE_BLOB";
        case kEvEfiSpdmFwConfig:          return L"EV_EFI_SPDM_FIRMWARE_CONFIG";
        default: {
            wchar_t buf[32];
            swprintf(buf, 32, L"EVENT_0x%08X", eventType);
            return buf;
        }
    }
}

// Map a TPM 2.0 algorithm ID to a human-readable label.
const wchar_t* GetAlgName(UINT16 algId) {
    switch (algId) {
        case kTpmAlgSha1:   return L"SHA1";
        case kTpmAlgSha256: return L"SHA256";
        case kTpmAlgSha384: return L"SHA384";
        case kTpmAlgSha512: return L"SHA512";
        case kTpmAlgSm3:    return L"SM3_256";
        default:            return L"ALG";
    }
}

// Lookup digest length in bytes for a TPM algorithm ID.
// Inputs:  algId - TPM_ALG_ID; algSizes - table parsed from Spec ID Event03.
// Outputs: digest size in bytes, or 0 if unknown.
UINT16 LookupDigestSize(UINT16 algId, const std::map<UINT16, UINT16>& algSizes) {
    auto it = algSizes.find(algId);
    if (it != algSizes.end()) return it->second;
    switch (algId) {
        case kTpmAlgSha1:   return 20;
        case kTpmAlgSha256: return 32;
        case kTpmAlgSha384: return 48;
        case kTpmAlgSha512: return 64;
        case kTpmAlgSm3:    return 32;
        default:            return 0;
    }
}

bool IsFocusPcr(UINT32 pcr) {
    return pcr == 0 || pcr == 4 || pcr == 7 || pcr == 11;
}

void PrintHex(const BYTE* data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        std::wcout << std::hex << std::setw(2) << std::setfill(L'0') << static_cast<int>(data[i]);
    }
    std::wcout << std::dec << std::setfill(L' ');
}

void PrintAsciiPreview(const BYTE* data, size_t len) {
    size_t limit = len < 80 ? len : 80;
    for (size_t i = 0; i < limit; i++) {
        unsigned char c = data[i];
        std::wcout << static_cast<wchar_t>((c >= 32 && c < 127) ? c : '.');
    }
}

// Read an entire file via CreateFileW for MSVC + MinGW UTF-16 portability.
bool ReadLogFile(const std::wstring& path, std::vector<BYTE>& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"Open TCG log file", GetLastError());
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64LL * 1024 * 1024) {
        std::wcerr << L"[-] Invalid TCG log file size.\n";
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
            std::wcerr << L"[-] Failed to read full TCG log file.\n";
            CloseHandle(h);
            return false;
        }
        offset += got;
    }
    CloseHandle(h);
    return true;
}

// Write raw binary TCG event log bytes via CreateFileW for MSVC + MinGW portability.
bool WriteLogFile(const std::wstring& path, const BYTE* data, size_t len) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"Create TCG log dump file", GetLastError());
        return false;
    }
    size_t offset = 0;
    while (offset < len) {
        DWORD chunk = static_cast<DWORD>((len - offset > 65536) ? 65536 : (len - offset));
        DWORD written = 0;
        if (!WriteFile(h, data + offset, chunk, &written, nullptr) || written != chunk) {
            PrintWin32Error(L"Write TCG log dump file", GetLastError());
            CloseHandle(h);
            return false;
        }
        offset += written;
    }
    CloseHandle(h);
    std::wcout << L"[+] Saved " << len << L" raw TCG event log bytes to: " << path << L"\n";
    return true;
}

// Parse TCG_EfiSpecIDEventStruct ("Spec ID Event03") if present in event 0.
// Inputs:  eventData/eventSize - payload of legacy event 0.
// Outputs: true if event 0 is a valid TPM 2.0 crypto-agile Spec ID header,
//          populating algSizes with every advertised (algId -> digestSize).
bool ParseSpecIdEvent03(const BYTE* eventData, size_t eventSize, std::map<UINT16, UINT16>& algSizes) {
    // Minimum size: 16-byte signature + 4 platformClass + 4 version/uintn + 4 numberOfAlgorithms = 28 bytes.
    if (eventSize < 28) return false;
    if (std::memcmp(eventData, "Spec ID Event03\0", 16) != 0) return false;

    UINT32 numAlgs = ReadU32Le(eventData + 24);
    if (numAlgs == 0 || numAlgs > kMaxDigestCount) return false;
    if (28 + static_cast<size_t>(numAlgs) * 4 > eventSize) return false;

    algSizes.clear();
    for (UINT32 i = 0; i < numAlgs; i++) {
        size_t off = 28 + static_cast<size_t>(i) * 4;
        UINT16 algId = ReadU16Le(eventData + off);
        UINT16 digSz = ReadU16Le(eventData + off + 2);
        if (digSz == 0 || digSz > 128) return false;
        algSizes[algId] = digSz;
    }
    return true;
}

// Walk and display a TCG event log buffer (TPM 2.0 crypto-agile or legacy SHA-1).
// Inputs:  logData/logSize - raw event log bytes; showAll - true to print all PCRs.
// Outputs: true if at least one event parsed cleanly without truncation errors.
bool GeneratePlatformAttestationReport(const BYTE* logData, size_t logSize, bool showAll, bool asJson) {
    if (!logData || logSize < kLegacyEventHeaderSize) {
        std::wcerr << L"[-] TCG event log is empty or shorter than a single event header.\n";
        return false;
    }

    size_t offset = 0;
    size_t totalEvents = 0;
    size_t printedEvents = 0;
    bool secureBootConfigSeen = false;
    bool authoritySeen = false;
    bool cryptoAgile = false;
    std::map<UINT16, UINT16> algSizes;

    if (!asJson) {
        std::wcout << L"=========================================================================\n";
        std::wcout << L"            BOOTTRUST TOOLKIT: PLATFORM ATTESTATION REPORT         \n";
        std::wcout << L"=========================================================================\n";
    }

    // Event 0 is always encoded with the 32-byte legacy TCG_PCR_EVENT header.
    UINT32 ev0Pcr = ReadU32Le(logData + 0);
    UINT32 ev0Type = ReadU32Le(logData + 4);
    const BYTE* ev0Digest = logData + 8;
    UINT32 ev0Size = ReadU32Le(logData + 28);
    if (ev0Size > logSize - kLegacyEventHeaderSize) {
        std::wcerr << L"[-] Event 0 size (" << ev0Size << L") exceeds log buffer (" << logSize << L").\n";
        return false;
    }
    const BYTE* ev0Payload = logData + kLegacyEventHeaderSize;

    if (ev0Pcr == 0 && ev0Type == kEvNoAction && ParseSpecIdEvent03(ev0Payload, ev0Size, algSizes)) {
        cryptoAgile = true;
        if (!asJson) {
            std::wcout << L"[*] Log format                   : TPM 2.0 Crypto-Agile (Spec ID Event03)\n";
            std::wcout << L"[*] Digest algorithms            :";
            for (const auto& kv : algSizes) {
                std::wcout << L" " << GetAlgName(kv.first) << L"(" << kv.second << L"B)";
            }
            std::wcout << L"\n";
        }
        totalEvents = 1;
        if (showAll && !asJson) {
            std::wcout << L"[" << ++printedEvents << L"] PCR 0  EV_NO_ACTION (Spec ID Event03)\n";
        }
        offset = kLegacyEventHeaderSize + ev0Size;
    } else if (!asJson) {
        std::wcout << L"[*] Log format                   : Legacy SHA-1 (TCG_PCR_EVENT)\n";
    }

    bool truncated = false;
    if (cryptoAgile) {
        while (offset < logSize) {
            // TCG_PCR_EVENT2 prefix: PCRIndex(4) + EventType(4) + DigestCount(4) = 12 bytes.
            if (logSize - offset < 12) {
                truncated = true;
                break;
            }
            UINT32 pcr = ReadU32Le(logData + offset);
            UINT32 evType = ReadU32Le(logData + offset + 4);
            UINT32 digCount = ReadU32Le(logData + offset + 8);
            size_t cur = offset + 12;

            if (digCount > kMaxDigestCount) {
                std::wcerr << L"[-] Malformed TCG_PCR_EVENT2 digest count (" << digCount
                           << L") at offset " << offset << L".\n";
                truncated = true;
                break;
            }

            struct DigestView {
                UINT16 algId;
                const BYTE* ptr;
                UINT16 len;
            };
            std::vector<DigestView> digests;
            digests.reserve(digCount);

            bool badDigest = false;
            for (UINT32 d = 0; d < digCount; d++) {
                if (logSize - cur < 2) {
                    badDigest = true;
                    break;
                }
                UINT16 algId = ReadU16Le(logData + cur);
                cur += 2;
                UINT16 digLen = LookupDigestSize(algId, algSizes);
                if (digLen == 0 || logSize - cur < digLen) {
                    std::wcerr << L"[-] Unknown or truncated digest algorithm 0x" << std::hex << algId
                               << std::dec << L" at offset " << cur << L".\n";
                    badDigest = true;
                    break;
                }
                digests.push_back({algId, logData + cur, digLen});
                cur += digLen;
            }
            if (badDigest || logSize - cur < 4) {
                truncated = true;
                break;
            }

            UINT32 evSize = ReadU32Le(logData + cur);
            cur += 4;
            if (evSize > logSize - cur) {
                std::wcerr << L"[-] Truncated TCG_PCR_EVENT2 payload at offset " << offset << L".\n";
                truncated = true;
                break;
            }
            const BYTE* evPayload = logData + cur;
            cur += evSize;

            totalEvents++;
            if (pcr == 7 && evType == kEvEfiVariableDriverConfig) secureBootConfigSeen = true;
            if (pcr == 7 && evType == kEvEfiVariableAuthority) authoritySeen = true;

            if (!asJson && (showAll || IsFocusPcr(pcr))) {
                std::wcout << L"[" << ++printedEvents << L"] PCR " << pcr
                           << L"  " << GetTcgEventTypeName(evType) << L"\n";
                for (const auto& dv : digests) {
                    std::wcout << L"    " << GetAlgName(dv.algId) << L" ";
                    PrintHex(dv.ptr, dv.len);
                    std::wcout << L"\n";
                }
                std::wcout << L"    data(" << evSize << L"B) ";
                PrintAsciiPreview(evPayload, evSize);
                std::wcout << L"\n";
            }

            offset = cur;
        }
    } else {
        // Legacy SHA-1 TCG_PCR_EVENT loop: each record is exactly 32 + EventSize bytes.
        while (offset < logSize) {
            if (logSize - offset < kLegacyEventHeaderSize) {
                truncated = true;
                break;
            }
            UINT32 pcr = ReadU32Le(logData + offset);
            UINT32 evType = ReadU32Le(logData + offset + 4);
            const BYTE* digest = logData + offset + 8;
            UINT32 evSize = ReadU32Le(logData + offset + 28);
            if (evSize > logSize - offset - kLegacyEventHeaderSize) {
                std::wcerr << L"[-] Truncated legacy TCG_PCR_EVENT at offset " << offset << L".\n";
                truncated = true;
                break;
            }
            const BYTE* evPayload = logData + offset + kLegacyEventHeaderSize;

            totalEvents++;
            if (pcr == 7 && evType == kEvEfiVariableDriverConfig) secureBootConfigSeen = true;
            if (pcr == 7 && evType == kEvEfiVariableAuthority) authoritySeen = true;

            if (!asJson && (showAll || IsFocusPcr(pcr))) {
                std::wcout << L"[" << ++printedEvents << L"] PCR " << pcr
                           << L"  " << GetTcgEventTypeName(evType) << L"\n"
                           << L"    SHA1 ";
                PrintHex(digest, 20);
                std::wcout << L"\n    data(" << evSize << L"B) ";
                PrintAsciiPreview(evPayload, evSize);
                std::wcout << L"\n";
            }

            offset += kLegacyEventHeaderSize + evSize;
        }
    }

    (void)ev0Digest;
    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("format"); j.Str(cryptoAgile ? "crypto-agile" : "legacy-sha1");
        j.Key("total_events"); j.Uint(totalEvents);
        j.Key("pcr7_secure_boot_config_seen"); j.Bool(secureBootConfigSeen);
        j.Key("pcr7_authority_seen"); j.Bool(authoritySeen);
        j.Key("truncated"); j.Bool(truncated);
        j.EndObject();
        std::cout << j.Build() << "\n";
        return totalEvents > 0 && !truncated;
    }
    std::wcout << L"-------------------------------------------------------------------------\n";
    std::wcout << L"Total events parsed              : " << totalEvents
               << L" (displayed: " << printedEvents << L")\n";
    std::wcout << L"PCR 7 Secure Boot config event   : "
               << (secureBootConfigSeen ? L"yes (EV_EFI_VARIABLE_DRIVER_CONFIG)" : L"not observed") << L"\n";
    std::wcout << L"PCR 7 db/dbx authority event     : "
               << (authoritySeen ? L"yes (EV_EFI_VARIABLE_AUTHORITY)" : L"not observed") << L"\n";
    std::wcout << L"Display filter                   : "
               << (showAll ? L"all PCRs (--all)" : L"focused PCRs 0, 4, 7, 11") << L"\n";
    if (truncated) {
        std::wcerr << L"[-] Warning: trailing bytes remained or log ended mid-record.\n";
    }
    return totalEvents > 0 && !truncated;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (HasHelpFlag(argc, argv)) {
        PrintUsage();
        return 0;
    }

    bool showAll = false;
    bool probeOnly = false;
    bool asJson = false;
    std::wstring offlineFile;
    std::wstring dumpFile;

    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--all") == 0) {
            showAll = true;
        } else if (wcscmp(argv[i], L"--probe") == 0) {
            probeOnly = true;
        } else if (wcscmp(argv[i], L"--json") == 0) {
            asJson = true;
        } else if (wcscmp(argv[i], L"--file") == 0) {
            if (i + 1 >= argc) {
                std::wcerr << L"[-] --file requires a path.\n";
                PrintUsage();
                return 1;
            }
            offlineFile = argv[++i];
        } else if (wcscmp(argv[i], L"--dump") == 0) {
            if (i + 1 >= argc) {
                std::wcerr << L"[-] --dump requires an output file path.\n";
                PrintUsage();
                return 1;
            }
            dumpFile = argv[++i];
        } else {
            std::wcerr << L"[-] Unknown argument: " << argv[i] << L"\n";
            PrintUsage();
            return 1;
        }
    }

    if (!asJson && !probeOnly) {
        btt::PrintRandomWin32Banner({3, 32, 48}, "AuditMeasuredBootLog - TPM 2.0 TCG Event Log Auditor");
    }
    if (!asJson) PrintPlatformProbe();
    if (probeOnly) {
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

    if (!offlineFile.empty()) {
        std::vector<BYTE> log;
        if (!ReadLogFile(offlineFile, log)) {
            return 1;
        }
        if (!dumpFile.empty() && !WriteLogFile(dumpFile, log.data(), log.size())) {
            return 1;
        }
        return GeneratePlatformAttestationReport(log.data(), log.size(), showAll, asJson) ? 0 : 1;
    }

    if (!ProbePlatform().tpm) {
        std::wcerr << L"[-] No TPM device is visible. Measured boot log cannot be read.\n"
                   << L"    Attempting Tbsi_Context_Create so the TBS status code is recorded.\n";
    }

    // TBS_CONTEXT_PARAMS2: version = 2, flags = includeTpm12 (0x2) | includeTpm20 (0x4).
    struct TbsParams2 {
        UINT32 version;
        UINT32 flags;
    } params{2, 0x6};

    TBS_HCONTEXT ctx = 0;
    TBS_RESULT rc = Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &ctx);
    if (rc != TBS_SUCCESS) {
        std::wcerr << L"[-] Tbsi_Context_Create failed: 0x" << std::hex << rc << std::dec << L"\n";
        if (rc == 0x8028400f) {
            std::wcerr << L"    TBS_E_TPM_NOT_FOUND: no TPM device is visible to Windows.\n";
        } else {
            std::wcerr << L"    TPM Base Services refused the context.\n";
        }
        return 1;
    }

    UINT32 size = 0;
    rc = Tbsi_Get_TCG_Log(ctx, nullptr, &size);
    if (rc != TBS_SUCCESS || size == 0) {
        std::wcerr << L"[-] Tbsi_Get_TCG_Log size query failed: 0x" << std::hex << rc << std::dec << L"\n";
        Tbsip_Context_Close(ctx);
        return 1;
    }

    std::vector<BYTE> log(size);
    rc = Tbsi_Get_TCG_Log(ctx, log.data(), &size);
    Tbsip_Context_Close(ctx);
    if (rc != TBS_SUCCESS) {
        std::wcerr << L"[-] Tbsi_Get_TCG_Log failed: 0x" << std::hex << rc << std::dec << L"\n";
        return 1;
    }

    if (!dumpFile.empty() && !WriteLogFile(dumpFile, log.data(), size)) {
        return 1;
    }
    return GeneratePlatformAttestationReport(log.data(), size, showAll, asJson) ? 0 : 1;
}
