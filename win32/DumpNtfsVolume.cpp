// BootTrust Toolkit — win32/DumpNtfsVolume.cpp
//
// Opens a raw NTFS volume (e.g. \\.\C:), queries FSCTL_GET_NTFS_VOLUME_DATA
// for BytesPerSector, BytesPerCluster, and MftStartLcn, performs a sector-aligned
// read at $MFT, and hex-dumps the requested leading bytes (expecting FILE magic).

#include <windows.h>
#include <winioctl.h>
#include <cerrno>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>
#include <vector>
#include "PlatformProbe.h"
#include "JsonOutput.h"
#include "Banner.h"

namespace {

constexpr DWORD kMaxDumpBytes = 1024 * 1024; // 1 MiB safety cap

void PrintUsage() {
    std::wcout <<
        L"DumpNtfsVolume.exe - Raw NTFS volume geometry and $MFT record-0 dumper\n\n"
        L"Usage:\n"
        L"  DumpNtfsVolume.exe --volume \\\\.\\C: [--bytes N] [--json]\n"
        L"  DumpNtfsVolume.exe --probe [--json]\n"
        L"  DumpNtfsVolume.exe --help\n\n"
        L"Options:\n"
        L"  --volume PATH   Volume device path (for example \\\\.\\C:)\n"
        L"  --bytes N       Number of leading $MFT bytes to display (1..1048576, default 256).\n"
        L"                  The underlying raw volume ReadFile is rounded up to BytesPerSector.\n"
        L"  --probe         Print firmware type and TPM presence, then exit.\n\n"
        L"Notes:\n"
        L"  - Requires an elevated Administrator token.\n"
        L"  - Expects 'FILE' (46 49 4C 45) at byte 0 of $MFT.\n\n"
        L"Exit codes:\n"
        L"  0  Read succeeded (or --help / --probe)\n"
        L"  1  Usage error, privilege/open failure, non-NTFS volume, or I/O error\n";
}

// Parse a strictly positive integer within [1, kMaxDumpBytes].
bool ParsePositiveByteCount(const wchar_t* text, DWORD* outVal) {
    if (!text || !text[0] || text[0] == L'-') return false;
    errno = 0;
    wchar_t* end = nullptr;
    unsigned long val = wcstoul(text, &end, 10);
    if (errno != 0 || !end || *end != L'\0' || val == 0 || val > kMaxDumpBytes) {
        return false;
    }
    *outVal = static_cast<DWORD>(val);
    return true;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (HasHelpFlag(argc, argv)) {
        PrintUsage();
        return 0;
    }
    if (argc < 2) {
        std::wcerr << L"[-] Missing required arguments.\n";
        PrintUsage();
        return 1;
    }

    bool probeOnly = false;
    bool asJson = false;
    std::wstring volume = L"\\\\.\\C:";
    bool volumeGiven = false;
    DWORD dumpBytes = 256;

    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--probe") == 0) {
            probeOnly = true;
        } else if (wcscmp(argv[i], L"--json") == 0) {
            asJson = true;
        } else if (wcscmp(argv[i], L"--volume") == 0) {
            if (i + 1 >= argc) {
                std::wcerr << L"[-] --volume requires a path.\n";
                PrintUsage();
                return 1;
            }
            volume = argv[++i];
            volumeGiven = true;
        } else if (wcscmp(argv[i], L"--bytes") == 0) {
            if (i + 1 >= argc || !ParsePositiveByteCount(argv[i + 1], &dumpBytes)) {
                std::wcerr << L"[-] --bytes requires an integer between 1 and " << kMaxDumpBytes << L".\n";
                return 1;
            }
            i++;
        } else {
            std::wcerr << L"[-] Unknown argument: " << argv[i] << L"\n";
            PrintUsage();
            return 1;
        }
    }

    if (!asJson && !probeOnly) {
        btt::PrintRandomWin32Banner({11, 22, 35}, "DumpNtfsVolume - Raw NTFS Volume & $MFT Inspector");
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
    if (!volumeGiven) {
        std::wcerr << L"[-] Pass --volume \\\\.\\C: (or --probe).\n";
        PrintUsage();
        return 1;
    }

    HANDLE h = CreateFileW(volume.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        PrintWin32Error(L"Open volume", GetLastError());
        return 1;
    }

    NTFS_VOLUME_DATA_BUFFER info{};
    DWORD returned = 0;
    if (!DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0,
                         &info, sizeof(info), &returned, nullptr)) {
        PrintWin32Error(L"FSCTL_GET_NTFS_VOLUME_DATA", GetLastError());
        CloseHandle(h);
        return 1;
    }

    DWORD sectorSize = info.BytesPerSector ? info.BytesPerSector : 512;
    DWORD clusterSize = info.BytesPerCluster;
    if (clusterSize == 0 || info.MftStartLcn.QuadPart < 0) {
        std::wcerr << L"[-] Invalid NTFS volume geometry reported.\n";
        CloseHandle(h);
        return 1;
    }
    if (info.MftStartLcn.QuadPart > (std::numeric_limits<LONGLONG>::max)() / clusterSize) {
        std::wcerr << L"[-] Integer overflow computing $MFT byte offset.\n";
        CloseHandle(h);
        return 1;
    }

    std::wcout << L"[*] BytesPerSector  : " << sectorSize << L"\n";
    std::wcout << L"[*] BytesPerCluster : " << clusterSize << L"\n";
    std::wcout << L"[*] MftStartLcn     : " << info.MftStartLcn.QuadPart << L"\n";

    LARGE_INTEGER offset{};
    offset.QuadPart = info.MftStartLcn.QuadPart * static_cast<LONGLONG>(clusterSize);
    if (!SetFilePointerEx(h, offset, nullptr, FILE_BEGIN)) {
        PrintWin32Error(L"SetFilePointerEx ($MFT)", GetLastError());
        CloseHandle(h);
        return 1;
    }

    // Raw Windows volume reads require lengths to be a multiple of BytesPerSector.
    DWORD alignedSize = ((dumpBytes + sectorSize - 1) / sectorSize) * sectorSize;
    std::vector<BYTE> buf(alignedSize);
    DWORD bytesRead = 0;
    if (!ReadFile(h, buf.data(), alignedSize, &bytesRead, nullptr)) {
        PrintWin32Error(L"ReadFile ($MFT)", GetLastError());
        CloseHandle(h);
        return 1;
    }
    CloseHandle(h);

    DWORD toPrint = (bytesRead < dumpBytes) ? bytesRead : dumpBytes;
    bool fileMagic = (toPrint >= 4 && buf[0] == 'F' && buf[1] == 'I' && buf[2] == 'L' && buf[3] == 'E');
    if (asJson) {
        btt::JsonWriter j;
        j.BeginObject();
        j.Key("volume"); j.WStr(volume);
        j.Key("bytes_per_sector"); j.Uint(sectorSize);
        j.Key("bytes_per_cluster"); j.Uint(clusterSize);
        j.Key("mft_start_lcn"); j.Int(info.MftStartLcn.QuadPart);
        j.Key("bytes_read"); j.Uint(bytesRead);
        j.Key("file_magic_ok"); j.Bool(fileMagic);
        j.Key("head_hex"); j.Str(btt::BytesToHex(buf.data(), toPrint < 64 ? toPrint : 64));
        j.EndObject();
        std::cout << j.Build() << "\n";
        return fileMagic ? 0 : 1;
    }

    std::wcout << L"[*] Read " << bytesRead << L" sector-aligned bytes; displaying first "
               << toPrint << L" bytes at $MFT:\n";
    for (DWORD i = 0; i < toPrint; i++) {
        std::wcout << std::hex << std::setw(2) << std::setfill(L'0')
                   << static_cast<int>(buf[i]) << L" ";
        if ((i + 1) % 16 == 0) std::wcout << L"\n";
    }
    if (toPrint % 16 != 0) std::wcout << L"\n";
    std::wcout << std::dec << std::setfill(L' ');

    if (fileMagic) {
        std::wcout << L"[+] FILE magic present. $MFT record 0 boundary confirmed.\n";
        return 0;
    }
    std::wcerr << L"[-] FILE magic not found at byte 0 of $MFT.\n";
    return 1;
}
