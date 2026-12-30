#pragma once
// BootTrust Toolkit — win32/Banner.h
//
// Zero-dependency header-only ASCII/Unicode CLI banner & legend renderer for
// all six Win32 diagnostic tools. Each tool provides 3 distinct curated logos
// (selected from the 35-logo BootTrust Toolkit set), and one is chosen randomly
// at startup with Antigravity-style ANSI truecolor gradients (gracefully
// falling back to plain text if redirected or NO_COLOR is set).
//
// Portable across MSVC (/std:c++17 /W3) and MinGW-w64 (-std=c++17 -Wall -Wextra).

#include <windows.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>

namespace btt {

inline constexpr const char* kLegend =
    "BootTrust Toolkit version 1.0 - Damian Andres Ulanowicz (2026)";

struct Rgb {
    int r;
    int g;
    int b;
};

struct BannerLogo {
    int id;
    Rgb c0;
    Rgb c1;
    Rgb c2;
    const char* lines[8];
    int lineCount;
};

// Curated logos used across the six Win32 tools (3 distinct logos per tool, chosen randomly at startup):
//   VerifyRuntimeBoundaries.exe : {39, 43, 51}
//   LowLevelBootTools.exe       : {34, 46, 47}
//   AuditMeasuredBootLog.exe    : {3, 32, 48}
//   ParseSmBios.exe             : {25, 42, 54}
//   WinVerifyTrust.exe          : {27, 44, 49}
//   DumpNtfsVolume.exe          : {11, 22, 35}
inline const BannerLogo* LookupWin32Logo(int id) {
    static const BannerLogo kLogos[] = {
        {3, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            "┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓",
            "┃  B O O T T R U S T   T O O L K I T        [ UEFI · TPM 2.0 · VBS ]    ┃",
            "┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫",
            "┃  [PK/KEK/db] ──▶ [OVMF/SMM] ──▶ [PCR 0·2·4·7] ──▶ [HVCI / VTL 1]      ┃",
            "┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛",
            nullptr, nullptr, nullptr}, 5},
        {11, {66, 220, 255}, {98, 140, 255}, {186, 104, 255}, {
            " ▄▄▄▄   ▄▄▄   ▄▄▄  ▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄  ▄   ▄  ▄▄▄  ▄▄▄▄▄ ",
            " █   █ █   █ █   █   █     █   █   █ █   █ █       █   ",
            " █▄▄▄▀ █   █ █   █   █     █   █▄▄▄▀ █   █  ▀▀▀▄   █   ",
            " █   █ █   █ █   █   █     █   █  ▀▄ █   █     █   █   ",
            " █▄▄▄▀  ▀▀▀   ▀▀▀    █     █   █   █  ▀▀▀   ▀▀▀    █   ",
            " ▀▀▀▀▀ ▀▀▀▀▀ ▀▀▀▀▀   ▀     ▀   ▀   ▀ ▀▀▀▀▀ ▀▀▀▀▀   ▀   ",
            nullptr, nullptr}, 6},
        {22, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            " ▐▀▀▄ ▐▀▀▌ ▐▀▀▌ ▀█▀ ▀█▀ ▐▀▀▄ ▐  ▌ ▐▀▀▀ ▀█▀ ",
            " ▐▀▀▄ ▐  ▌ ▐  ▌  █   █  ▐▀▀▄ ▐  ▌ ▀▀▀▄  █  ",
            " ▐▄▄▀ ▐▄▄▌ ▐▄▄▌  █   █  ▐  ▌ ▐▄▄▌ ▄▄▄▀  █  ",
            " ━━━━━━━━━━━  BOOTTRUST TOOLKIT  ━━━━━━━━━━",
            nullptr, nullptr, nullptr, nullptr}, 4},
        {25, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            "  o───┐         ╭───────────────────────────────╮         ┌───o  ",
            "  o───┤ ═══════▶│  B O O T T R U S T   v 1 . 0  │◀═══════ ├───o  ",
            "  o───┘         │  PK · KEK · db · dbx · PCR 7  │         └───o  ",
            "                ╰──────────────┬─┬──────────────╯                ",
            "                               ▼ ▼                               ",
            "                        [ OVMF ] [ VBS ]                         ",
            nullptr, nullptr}, 6},
        {27, {255, 110, 196}, {120, 115, 245}, {74, 222, 255}, {
            "       ╱╲        ╔╗ ┌─┐┌─┐┌┬┐╔╦╗┬─┐┬ ┬┌─┐┌┬┐     ",
            "     ╱ ╭╮ ╲      ╠╩╗│ ││ │ │  ║ ├┬┘│ │└─┐ │      ",
            "    ⟨  ╰╯  ⟩     ╚═╝└─┘└─┘ ┴  ╩ ┴└─└─┘└─┘ ┴      ",
            "     ╲ ▐▌ ╱      ────────────────────────────    ",
            "       ╲╱        Chain-of-Trust Audit Toolkit    ",
            nullptr, nullptr, nullptr}, 5},
        {32, {66, 220, 255}, {98, 140, 255}, {186, 104, 255}, {
            "       ╱▔▔▔▔▔╲                                          ",
            "     ╱  ╲   ╱  ╲    BootTrust Toolkit                   ",
            "    │ ╲  ╲ ╱  ╱ │   ─────────────────────────────────── ",
            "    │  ╲  ▼  ╱  │   root    : UEFI Secure Boot / Auth2  ",
            "     ╲  │ B │  ╱    measure : TPM 2.0 PCR 0·2·4·7·11    ",
            "       ╲│ T │╱      runtime : Windows VBS / HVCI / WDAC ",
            "         ╲▁╱        cli     : boottrust <subcommand>    ",
            nullptr}, 7},
        {34, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            "  5A FE 00 00 ──┬─────────────────────────────────────────┐  ",
            "  AA 55 3F 00   │  █▀▄ █▀█ █▀█ ▀█▀ ▀█▀ █▀▄ █ █ █▀▀ ▀█▀    │  ",
            "  27 00 00 00   │  █▀▄ █ █ █ █  █   █  █▀▄ █ █ ▀▀█  █     │  ",
            "  67 00 00 00   │  ▀▀  ▀▀▀ ▀▀▀  ▀   ▀  ▀ ▀ ▀▀▀ ▀▀▀  ▀     │  ",
            "  EF 0E 00 02 ──┴── UEFI · TPM 2.0 · OVMF/AAVMF · VBS ────┘  ",
            nullptr, nullptr, nullptr}, 5},
        {35, {255, 110, 196}, {120, 115, 245}, {74, 222, 255}, {
            " ╔═╗ ╔═╗ ╔═╗ ╔╦╗ ╔╦╗ ╔═╗ ╦ ╦ ╔═╗ ╔╦╗ ",
            " ╠╩╗ ║ ║ ║ ║  ║   ║  ╠╦╝ ║ ║ ╚═╗  ║  ",
            " ╚═╝ ╚═╝ ╚═╝  ╩   ╩  ╩╚═ ╚═╝ ╚═╝  ╩  ",
            " ═══════════════════════════════════ ",
            nullptr, nullptr, nullptr, nullptr}, 4},
        {39, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            "     ▄▄▄▄▄                                              ",
            "    █▀   ▀█    BOOTTRUST TOOLKIT                        ",
            "    █     █    ──────────────────────────────────────── ",
            "   █████████   ● Auth2 PKI & dbx/SBAT  ● _FVH & FMP     ",
            "   ███ ▄ ███   ● TPM 2.0 Multi-PCR     ● VBS / HVCI     ",
            "   ███ █ ███   ● x86_64 OVMF & ARM64   ● Zero-Dep CLI   ",
            "   ▀▀▀▀▀▀▀▀▀                                            ",
            nullptr}, 7},
        {42, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            " ╭▀▀▄ ╭▀▀╮ ╭▀▀╮ ▀█▀ ▀█▀ ╭▀▀▄ ╭  ╮ ╭▀▀▀ ▀█▀ ",
            " ┣━━┫ ┃  ┃ ┃  ┃  ┃   ┃  ┣━━╯ ┃  ┃ ╰━━╮  ┃  ",
            " ╰━━╯ ╰━━╯ ╰━━╯  ┻   ┻  ╰  ╰ ╰━━╯ ━━━╯  ┻  ",
            nullptr, nullptr, nullptr, nullptr, nullptr}, 3},
        {43, {255, 110, 196}, {120, 115, 245}, {74, 222, 255}, {
            "╭───────────────┬────────────────────────────────────────────╮",
            "│  ███╗ ██████╗ │  BOOTTRUST TOOLKIT                 v1.0.0  │",
            "│  █  █ ╚═██╔═╝ │  ────────────────────────────────────────  │",
            "│  ███╔╝  ██║   │  • PKI & Auth2   • _FVH / FMP Capsules     │",
            "│  █  █   ██║   │  • TPM 2.0 PCR   • x86_64 OVMF & ARM64     │",
            "│  ███╝   ╚═╝   │  • VBS / HVCI    • 10 Purple-Team Labs     │",
            "╰───────────────┴────────────────────────────────────────────╯",
            nullptr}, 7},
        {44, {250, 204, 21}, {251, 146, 60}, {56, 189, 248}, {
            "    ╭───╮                                              ",
            "    │ ○ ├══════════╦═╦   B O O T T R U S T             ",
            "    ╰───╯          ╩ ╩   UEFI PKI · TPM 2.0 · VBS/HVCI ",
            nullptr, nullptr, nullptr, nullptr, nullptr}, 3},
        {46, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            "  0x0000 │ ╔╗ ╔═╗╔═╗╔╦╗╔╦╗╦═╗╦ ╦╔═╗╔╦╗  TOOLKIT",
            "  0x0010 │ ╠╩╗║ ║║ ║ ║  ║ ╠╦╝║ ║╚═╗ ║   UEFI · SMM · Auth2",
            "  0x0020 │ ╚═╝╚═╝╚═╝ ╩  ╩ ╩╚═╚═╝╚═╝ ╩   TPM 2.0 · VBS / HVCI",
            "  0x0030 │ ▸ boottrust <audit-nvram|audit-fw|capsule|qemu|lab>",
            nullptr, nullptr, nullptr, nullptr}, 4},
        {47, {226, 232, 240}, {56, 189, 248}, {99, 102, 241}, {
            "      ╭───╮                                          ",
            "    ╭─┤╲│╱├─╮   BOOTTRUST TOOLKIT                    ",
            "    │─┤ ◉ ├─│   ──────────────────────────────────── ",
            "    ╰─┤╱│╲├─╯   Secure Boot PKI · Measured Boot Lab  ",
            "      ╰───╯     OVMF/AAVMF · Capsules · VBS / HVCI   ",
            nullptr, nullptr, nullptr}, 5},
        {48, {66, 220, 255}, {98, 140, 255}, {186, 104, 255}, {
            "  ████   ███   ███  █████  ╔╦╗ ╔═╗ ╦ ╦ ╔═╗ ╔╦╗ ",
            "  █   █ █   █ █   █   █     ║  ╠╦╝ ║ ║ ╚═╗  ║  ",
            "  ████  █   █ █   █   █     ╩  ╩╚═ ╚═╝ ╚═╝  ╩  ",
            "  █   █ █   █ █   █   █    ─────────────────── ",
            "  ████   ███   ███    █    UEFI · TPM2 · VBS   ",
            nullptr, nullptr, nullptr}, 5},
        {49, {244, 63, 94}, {168, 85, 247}, {56, 189, 248}, {
            "   ╲═══╲     ╭───────╮     ╱═══╱   ",
            "     ╲══╲   ╱  B T T  ╲   ╱══╱     ",
            "       ╲═╲  ╲  ◈ 1.0  ╱  ╱═╱       ",
            "             ╰───┬───╯             ",
            "     B O O T T R U S T   L A B     ",
            nullptr, nullptr, nullptr}, 5},
        {51, {66, 220, 255}, {98, 140, 255}, {186, 104, 255}, {
            "  ╔══════════════════════════════════════════════════════╗  ",
            "  ║  █▄▄ █▀█ █▀█ ▀█▀ ▀█▀ █▀█ █ █ █▀▀ ▀█▀   T O O L K I T ║  ",
            "  ║  █▄█ █▄█ █▄█  █   █  █▀▄ █▄█ ▄▄█  █    v 1 . 0 . 0   ║  ",
            "  ╟──────────────────────────────────────────────────────╢  ",
            "  ║  UEFI PKI  ·  TPM 2.0  ·  OVMF/AAVMF  ·  VBS / HVCI  ║  ",
            "  ╚══════════════════════════════════════════════════════╝  ",
            nullptr, nullptr}, 6},
        {54, {52, 235, 186}, {56, 189, 248}, {129, 140, 248}, {
            "  10110 │  ▄▄▄▄   ▄▄▄   ▄▄▄ ▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄  ▄  ▄  ▄▄▄ ▄▄▄▄▄ ",
            "  01001 │  █▄▄█  █   █ █   █  █     █   █▄▄▀  █  █ ▀▄▄    █   ",
            "  11010 │  █▄▄█   ▀▀▀   ▀▀▀   █     █   █  █   ▀▀  ▄▄▄▀   █   ",
            "  00101 │  ▸ UEFI PKI · TPM 2.0 · _FVH/FMP · Windows VBS/HVCI ",
            nullptr, nullptr, nullptr, nullptr}, 4},
    };
    for (const auto& entry : kLogos) {
        if (entry.id == id) return &entry;
    }
    return &kLogos[0];
}

inline bool EnableWin32VtColor() {
    wchar_t noColorBuf[4]{};
    if (GetEnvironmentVariableW(L"NO_COLOR", noColorBuf, 4) > 0) return false;
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE || hOut == nullptr) return false;
    DWORD mode = 0;
    if (!GetConsoleMode(hOut, &mode)) return false;
    SetConsoleOutputCP(CP_UTF8);
    if ((mode & 0x0004u) == 0) {
        SetConsoleMode(hOut, mode | 0x0004u); // ENABLE_VIRTUAL_TERMINAL_PROCESSING
    }
    return true;
}

inline void PrintRandomWin32Banner(const std::array<int, 3>& logoIds, const char* toolTitle) {
    wchar_t quietBuf[4]{};
    if (GetEnvironmentVariableW(L"BTT_NO_BANNER", quietBuf, 4) > 0 && quietBuf[0] == L'1') {
        return;
    }
    uint64_t seed = static_cast<uint64_t>(GetTickCount64())
                  ^ (static_cast<uint64_t>(GetCurrentProcessId()) * 2654435761ULL)
                  ^ static_cast<uint64_t>(std::time(nullptr));
    // SplitMix64 finalizer for clean distribution across the 3 logos.
    seed ^= (seed >> 30);
    seed *= 0xbf58476d1ce4e5b9ULL;
    seed ^= (seed >> 27);
    seed *= 0x94d049bb133111ebULL;
    seed ^= (seed >> 31);

    int chosenId = logoIds[static_cast<size_t>(seed % 3ULL)];
    const BannerLogo* logo = LookupWin32Logo(chosenId);
    bool vt = EnableWin32VtColor();

    for (int li = 0; li < logo->lineCount; ++li) {
        const char* ln = logo->lines[li];
        if (!ln) continue;
        if (!vt) {
            std::cout << ln << "\n";
            continue;
        }
        // Horizontal 3-stop gradient per line across UTF-8 code points.
        std::string s(ln);
        size_t totalCp = 0;
        for (unsigned char c : s) {
            if ((c & 0xC0u) != 0x80u) ++totalCp;
        }
        if (totalCp < 2) totalCp = 2;
        size_t cpIdx = 0;
        for (size_t i = 0; i < s.size(); ) {
            size_t len = 1;
            unsigned char ch = static_cast<unsigned char>(s[i]);
            if ((ch & 0xE0u) == 0xC0u) len = 2;
            else if ((ch & 0xF0u) == 0xE0u) len = 3;
            else if ((ch & 0xF8u) == 0xF0u) len = 4;
            if (i + len > s.size()) len = s.size() - i;

            if (len == 1 && ch == ' ') {
                std::cout << ' ';
            } else {
                double pos = (static_cast<double>(cpIdx) / static_cast<double>(totalCp - 1)) * 2.0;
                const Rgb& a = (pos < 1.0) ? logo->c0 : logo->c1;
                const Rgb& b = (pos < 1.0) ? logo->c1 : logo->c2;
                double t = (pos < 1.0) ? pos : (pos - 1.0);
                int r = a.r + static_cast<int>((b.r - a.r) * t);
                int g = a.g + static_cast<int>((b.g - a.g) * t);
                int bl = a.b + static_cast<int>((b.b - a.b) * t);
                char esc[32];
                std::snprintf(esc, sizeof(esc), "\x1b[38;2;%d;%d;%dm", r, g, bl);
                std::cout << esc;
                std::cout.write(s.data() + i, static_cast<std::streamsize>(len));
            }
            i += len;
            ++cpIdx;
        }
        std::cout << "\x1b[0m\n";
    }
    if (toolTitle && toolTitle[0] != '\0') {
        if (vt) {
            std::cout << "\x1b[1;36m  > " << toolTitle << "\x1b[0m\n";
        } else {
            std::cout << "  > " << toolTitle << "\n";
        }
    }
    if (vt) {
        std::cout << "\x1b[2;37m  " << kLegend << "\x1b[0m\n";
    } else {
        std::cout << "  " << kLegend << "\n";
    }
    std::cout.flush();
}

} // namespace btt
