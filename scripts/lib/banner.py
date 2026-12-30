#!/usr/bin/env python3
"""BootTrust Toolkit — Shared CLI Banner & Legend Renderer (standard library only).

Renders all 35 curated BootTrust ASCII/Unicode logos with Antigravity-inspired
24-bit ANSI RGB gradients (gracefully falling back to plain text when piped or
when NO_COLOR is set) and appends the canonical toolkit legend:
  BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)

Usage:
  banner.py <logo_id> [subtitle]
  banner.py --list
"""
from __future__ import annotations

import os
import sys

LEGEND = "BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)"

# Antigravity-inspired truecolor gradient palettes
PAL_AGY = [(66, 220, 255), (98, 140, 255), (186, 104, 255)]   # Cyan -> Electric Blue -> Violet
PAL_MNT = [(52, 235, 186), (56, 189, 248), (129, 140, 248)]   # Mint -> Sky -> Indigo
PAL_EMB = [(255, 110, 196), (120, 115, 245), (74, 222, 255)]  # Magenta -> Indigo -> Cyan
PAL_GLD = [(250, 204, 21), (251, 146, 60), (56, 189, 248)]    # Gold -> Amber -> Cyan
PAL_RED = [(244, 63, 94), (217, 70, 239), (139, 92, 246)]     # Crimson -> Magenta -> Violet
PAL_SLV = [(226, 232, 240), (56, 189, 248), (99, 102, 241)]   # Silver -> Cyan -> Electric Blue

# All 35 curated logos selected in BootTrust-Toolkit_v2_Plan.txt:
# 1, 2, 3, 4, 5, 6, 7, 8, 11, 15, 16, 17, 18, 20, 21, 22, 25, 26, 27, 29,
# 32, 34, 35, 37, 39, 40, 42, 43, 44, 46, 47, 48, 49, 51, 54
LOGOS: dict[int, tuple[list[tuple[int, int, int]], list[str]]] = {
    1: (PAL_AGY, [
        "██████╗  ██████╗  ██████╗ ████████╗████████╗██████╗ ██╗   ██╗███████╗████████╗",
        "██╔══██╗██╔═══██╗██╔═══██╗╚══██╔══╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝",
        "██████╔╝██║   ██║██║   ██║   ██║      ██║   ██████╔╝██║   ██║███████╗   ██║   ",
        "██╔══██╗██║   ██║██║   ██║   ██║      ██║   ██╔══██╗██║   ██║╚════██║   ██║   ",
        "██████╔╝╚██████╔╝╚██████╔╝   ██║      ██║   ██║  ██║╚██████╔╝███████║   ██║   ",
        "╚═════╝  ╚═════╝  ╚═════╝    ╚═╝      ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝   ",
    ]),
    2: (PAL_AGY, [
        "    ╭───────────╮   ╔╗ ┌─┐┌─┐┌┬┐╔╦╗┬─┐┬ ┬┌─┐┌┬┐",
        "   ╱   ▄▄███▄▄   ╲  ╠╩╗│ ││ │ │  ║ ├┬┘│ │└─┐ │ ",
        "  │   ███▀ ▀███   │ ╚═╝└─┘└─┘ ┴  ╩ ┴└─└─┘└─┘ ┴ ",
        "   ╲   ▀██▄██▀   ╱  ───────────────────────────",
        "    ╰───╲███╱───╯   UEFI · TPM 2.0 · VBS / HVCI",
    ]),
    3: (PAL_MNT, [
        "┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓",
        "┃  B O O T T R U S T   T O O L K I T        [ UEFI · TPM 2.0 · VBS ]    ┃",
        "┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫",
        "┃  [PK/KEK/db] ──▶ [OVMF/SMM] ──▶ [PCR 0·2·4·7] ──▶ [HVCI / VTL 1]      ┃",
        "┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛",
    ]),
    4: (PAL_EMB, [
        "   ___             __  ______                __ ",
        "  / _ )___  ___   / /_/_  __/_____ __ _____ / /_",
        " / _  / _ \\/ _ \\ / __/ / / / __/ // /(_-<  / __/",
        "/____/\\___/\\___/ \\__/ /_/ /_/  \\_,_//___/  \\__/ ",
        "  :: Firmware-to-OS Trust Boundary Toolkit ::   ",
    ]),
    5: (PAL_AGY, [
        "▛▀▖         ▐  ▀▛▘         ▐  ",
        "▙▄▘▞▀▖▞▀▖▜▀▘    ▌ ▙▀▖▌ ▌▞▀▘▜▀▘",
        "▌ ▌▌ ▌▌ ▌▐ ▖    ▌ ▌  ▌ ▌▝▀▖▐ ▖",
        "▀▀ ▝▀ ▝▀  ▀     ▘ ▘  ▝▀▘▀▀  ▀ ",
    ]),
    6: (PAL_MNT, [
        "╭────────────────────────────────────────────────────────────╮",
        "│    .---.     BOOTTRUST TOOLKIT                             │",
        "│   / .-. \\    Full-Stack Boot & Firmware Security Lab       │",
        "│  | |   | |   ───────────────────────────────────────────   │",
        "│  |┌─────┐|   ● Secure Boot PKI & Auth2   ● _FVH / FMP      │",
        "│  |│ BTT │|   ● TPM 2.0 Multi-PCR Diff    ● VBS / HVCI      │",
        "│  |└─────┘|   ● x86_64 OVMF & ARM64 AAVMF ● 10 Guided Labs  │",
        "╰────────────────────────────────────────────────────────────╯",
    ]),
    7: (PAL_AGY, [
        "      ╷ ╷ ╷ ╷ ╷ ╷                                      ",
        "   ┌──┴─┴─┴─┴─┴─┴──┐   ██████╗ ████████╗████████╗      ",
        " ──┤  TPM 2.0 CRB  ├── ██╔══██╗╚══██╔══╝╚══██╔══╝      ",
        " ──┤  PCR 0·4·7·11 ├── ██████╔╝   ██║      ██║         ",
        " ──┤  SMM / Auth2  ├── ██╔══██╗   ██║      ██║         ",
        "   └──┬─┬─┬─┬─┬─┬──┘   ██████╔╝   ██║      ██║         ",
        "      ╵ ╵ ╵ ╵ ╵ ╵      ╚═════╝    ╚═╝      ╚═╝  TOOLKIT",
    ]),
    8: (PAL_EMB, [
        "╔══════════════════════════════════════════════════════════════╗",
        "║  ░█▀▄░█▀█░█▀█░▀█▀░▀█▀░█▀▄░█░█░█▀▀░▀█▀   T O O L K I T        ║",
        "║  ░█▀▄░█░█░█░█░░█░░░█░░█▀▄░█░█░▀▀█░░█░   UEFI · TPM · VBS     ║",
        "║  ░▀▀░░▀▀▀░▀▀▀░░▀░░░▀░░▀░▀░▀▀▀░▀▀▀░░▀░   v1.0 · boottrust CLI ║",
        "╚══════════════════════════════════════════════════════════════╝",
    ]),
    11: (PAL_AGY, [
        " ▄▄▄▄   ▄▄▄   ▄▄▄  ▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄  ▄   ▄  ▄▄▄  ▄▄▄▄▄ ",
        " █   █ █   █ █   █   █     █   █   █ █   █ █       █   ",
        " █▄▄▄▀ █   █ █   █   █     █   █▄▄▄▀ █   █  ▀▀▀▄   █   ",
        " █   █ █   █ █   █   █     █   █  ▀▄ █   █     █   █   ",
        " █▄▄▄▀  ▀▀▀   ▀▀▀    █     █   █   █  ▀▀▀   ▀▀▀    █   ",
        " ▀▀▀▀▀ ▀▀▀▀▀ ▀▀▀▀▀   ▀     ▀   ▀   ▀ ▀▀▀▀▀ ▀▀▀▀▀   ▀   ",
    ]),
    15: (PAL_AGY, [
        "⣿⣉⣉⣉⠶⠀⣶⠉⠉⠉⣶⠀⣶⠉⠉⠉⣶⠀⠉⠉⣿⠉⠉⠀⠉⠉⣿⠉⠉⠀⣿⣉⣉⣉⠶⠀⣿⠀⠀⠀⣿⠀⠶⣉⣉⣉⠉⠀⠉⠉⣿⠉⠉",
        "⠿⠤⠤⠤⠛⠀⠛⠤⠤⠤⠛⠀⠛⠤⠤⠤⠛⠀⠀⠀⠿⠀⠀⠀⠀⠀⠿⠀⠀⠀⠿⠀⠉⠒⠤⠀⠛⠤⠤⠤⠛⠀⠤⠤⠤⠤⠛⠀⠀⠀⠿",
    ]),
    16: (PAL_MNT, [
        "   [ PK ]             ╔╗ ┌─┐┌─┐┌┬┐   ",
        "     └─▶ [ KEK ]      ╠╩╗│ ││ │ │    ",
        "           ├─▶ [db ]  ╚═╝└─┘└─┘ ┴    ",
        "           ├─▶ [dbx]  ╔╦╗┬─┐┬ ┬┌─┐┌┬┐",
        "           ├─▶ [dbt]   ║ ├┬┘│ │└─┐ │ ",
        "           └─▶ [VBS]   ╩ ┴└─└─┘└─┘ ┴ ",
    ]),
    17: (PAL_AGY, [
        "  ///   ▄▄▄▄   ▄▄▄   ▄▄▄ ▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄  ▄  ▄  ▄▄▄ ▄▄▄▄▄   ///",
        "  ///   █▄▄█  █   █ █   █  █     █   █▄▄▀  █  █ ▀▄▄    █     ///",
        "  ///   █▄▄█   ▀▀▀   ▀▀▀   █     █   █  █   ▀▀  ▄▄▄▀   █     ///",
    ]),
    18: (PAL_EMB, [
        "  ┌─ GATE 1: dbx Hash ────┐   ▄▀▀▄ ▄▀▀▄ ▄▀▀▄ ▀█▀ ▀█▀ █▀▀▄ █  █ █▀▀ ▀█▀ ",
        "  ├─ GATE 2: dbx Signer ──┤   █▀▀▄ █  █ █  █  █   █  █▄▄▀ █  █ ▀▀█  █  ",
        "  └─ GATE 3: db Allow ────┘   ▀▀▀   ▀▀   ▀▀   ▀   ▀  ▀  ▀  ▀▀  ▀▀▀  ▀  ",
        "        ▼ [ ENFORCED ]        BootTrust Toolkit · Red/Purple-Team Lab  ",
    ]),
    20: (PAL_AGY, [
        "    ╭───╮                                              ",
        "   ╭┤ ◈ ├╮  BootTrust Toolkit                          ",
        "   │╰───╯│  ────────────────────────────────────────── ",
        "   ╰─┰─┰─╯  UEFI PKI · TPM 2.0 · Firmware · VBS / HVCI ",
        "     ╹ ╹    Zero-Dep Auditors · x86_64 OVMF · ARM64    ",
    ]),
    21: (PAL_AGY, [
        "       ✦                                             ",
        "     ╲ │ ╱   B O O T T R U S T                       ",
        "   ── ◈ ──   ────────────────────────────────────────",
        "     ╱ │ ╲   UEFI PKI · TPM 2.0 · Firmware · VBS/HVCI",
        "       ✧     Zero-Dependency CLI & QEMU/OVMF Lab     ",
    ]),
    22: (PAL_MNT, [
        " ▐▀▀▄ ▐▀▀▌ ▐▀▀▌ ▀█▀ ▀█▀ ▐▀▀▄ ▐  ▌ ▐▀▀▀ ▀█▀ ",
        " ▐▀▀▄ ▐  ▌ ▐  ▌  █   █  ▐▀▀▄ ▐  ▌ ▀▀▀▄  █  ",
        " ▐▄▄▀ ▐▄▄▌ ▐▄▄▌  █   █  ▐  ▌ ▐▄▄▌ ▄▄▄▀  █  ",
        " ━━━━━━━━━━━  BOOTTRUST TOOLKIT  ━━━━━━━━━━",
    ]),
    25: (PAL_MNT, [
        "  o───┐         ╭───────────────────────────────╮         ┌───o  ",
        "  o───┤ ═══════▶│  B O O T T R U S T   v 1 . 0  │◀═══════ ├───o  ",
        "  o───┘         │  PK · KEK · db · dbx · PCR 7  │         └───o  ",
        "                ╰──────────────┬─┬──────────────╯                ",
        "                               ▼ ▼                               ",
        "                        [ OVMF ] [ VBS ]                         ",
    ]),
    26: (PAL_AGY, [
        "░░░░▒▒▒▒▓▓▓▓████  B O O T T R U S T   T O O L K I T  ████▓▓▓▓▒▒▒▒░░░░",
        "    ░░░░▒▒▒▒▓▓▓▓  UEFI Secure Boot · TPM 2.0 · VBS   ▓▓▓▓▒▒▒▒░░░░    ",
        "        ░░░░▒▒▒▒  boottrust <audit|qemu|capsule|lab> ▒▒▒▒░░░░        ",
    ]),
    27: (PAL_EMB, [
        "       ╱╲        ╔╗ ┌─┐┌─┐┌┬┐╔╦╗┬─┐┬ ┬┌─┐┌┬┐     ",
        "     ╱ ╭╮ ╲      ╠╩╗│ ││ │ │  ║ ├┬┘│ │└─┐ │      ",
        "    ⟨  ╰╯  ⟩     ╚═╝└─┘└─┘ ┴  ╩ ┴└─└─┘└─┘ ┴      ",
        "     ╲ ▐▌ ╱      ────────────────────────────    ",
        "       ╲╱        Chain-of-Trust Audit Toolkit    ",
    ]),
    29: (PAL_RED, [
        " ◢███◣  ◢███◣  ◢███◣  ▀███▀ ▀███▀ ◢███◣  █   █  ◢███  ▀███▀ ",
        " █▄▄▄▀  █   █  █   █    █     █   █▄▄▄▀  █   █  ▀███◣   █   ",
        " █   █  █   █  █   █    █     █   █  ▀◣  █   █     █    █   ",
        " ◥███▀  ◥███▀  ◥███▀    █     █   █   █  ◥███▀  ███◤    █   ",
        "   ◆  OFFENSIVE & DEFENSIVE BOOT-CHAIN SECURITY TOOLKIT  ◆  ",
    ]),
    32: (PAL_AGY, [
        "       ╱▔▔▔▔▔╲                                          ",
        "     ╱  ╲   ╱  ╲    BootTrust Toolkit                   ",
        "    │ ╲  ╲ ╱  ╱ │   ─────────────────────────────────── ",
        "    │  ╲  ▼  ╱  │   root    : UEFI Secure Boot / Auth2  ",
        "     ╲  │ B │  ╱    measure : TPM 2.0 PCR 0·2·4·7·11    ",
        "       ╲│ T │╱      runtime : Windows VBS / HVCI / WDAC ",
        "         ╲▁╱        cli     : boottrust <subcommand>    ",
    ]),
    34: (PAL_MNT, [
        "  5A FE 00 00 ──┬─────────────────────────────────────────┐  ",
        "  AA 55 3F 00   │  █▀▄ █▀█ █▀█ ▀█▀ ▀█▀ █▀▄ █ █ █▀▀ ▀█▀    │  ",
        "  27 00 00 00   │  █▀▄ █ █ █ █  █   █  █▀▄ █ █ ▀▀█  █     │  ",
        "  67 00 00 00   │  ▀▀  ▀▀▀ ▀▀▀  ▀   ▀  ▀ ▀ ▀▀▀ ▀▀▀  ▀     │  ",
        "  EF 0E 00 02 ──┴── UEFI · TPM 2.0 · OVMF/AAVMF · VBS ────┘  ",
    ]),
    35: (PAL_EMB, [
        " ╔═╗ ╔═╗ ╔═╗ ╔╦╗ ╔╦╗ ╔═╗ ╦ ╦ ╔═╗ ╔╦╗ ",
        " ╠╩╗ ║ ║ ║ ║  ║   ║  ╠╦╝ ║ ║ ╚═╗  ║  ",
        " ╚═╝ ╚═╝ ╚═╝  ╩   ╩  ╩╚═ ╚═╝ ╚═╝  ╩  ",
        " ═══════════════════════════════════ ",
    ]),
    37: (PAL_RED, [
        "  ▀█▀▄ ▀█▀█ ▀█▀█ ▀█▀ ▀█▀ ▀█▀▄ █  █ ▀█▀▀ ▀█▀  ",
        "  ─█▀▄─ █──█─█──█──█───█──█▀▄─█──█──▀▀█──█── ",
        "   █▄▀  █▄█  █▄█   █   █  █ █  ▀▀▀ ▄▄▄▀  █   ",
        "  ░▒▓ BOOTTRUST // FIRMWARE & BOOTKIT LAB ▓▒░",
    ]),
    39: (PAL_MNT, [
        "     ▄▄▄▄▄                                              ",
        "    █▀   ▀█    BOOTTRUST TOOLKIT                        ",
        "    █     █    ──────────────────────────────────────── ",
        "   █████████   ● Auth2 PKI & dbx/SBAT  ● _FVH & FMP     ",
        "   ███ ▄ ███   ● TPM 2.0 Multi-PCR     ● VBS / HVCI     ",
        "   ███ █ ███   ● x86_64 OVMF & ARM64   ● Zero-Dep CLI   ",
        "   ▀▀▀▀▀▀▀▀▀                                            ",
    ]),
    40: (PAL_AGY, [
        "  ▓▒░ ◈ BOOTTRUST TOOLKIT ░▒▓  [UEFI · TPM 2.0 · VBS/HVCI · v1.0]",
    ]),
    42: (PAL_MNT, [
        " ╭▀▀▄ ╭▀▀╮ ╭▀▀╮ ▀█▀ ▀█▀ ╭▀▀▄ ╭  ╮ ╭▀▀▀ ▀█▀ ",
        " ┣━━┫ ┃  ┃ ┃  ┃  ┃   ┃  ┣━━╯ ┃  ┃ ╰━━╮  ┃  ",
        " ╰━━╯ ╰━━╯ ╰━━╯  ┻   ┻  ╰  ╰ ╰━━╯ ━━━╯  ┻  ",
    ]),
    43: (PAL_EMB, [
        "╭───────────────┬────────────────────────────────────────────╮",
        "│  ███╗ ██████╗ │  BOOTTRUST TOOLKIT                 v1.0.0  │",
        "│  █  █ ╚═██╔═╝ │  ────────────────────────────────────────  │",
        "│  ███╔╝  ██║   │  • PKI & Auth2   • _FVH / FMP Capsules     │",
        "│  █  █   ██║   │  • TPM 2.0 PCR   • x86_64 OVMF & ARM64     │",
        "│  ███╝   ╚═╝   │  • VBS / HVCI    • 10 Purple-Team Labs     │",
        "╰───────────────┴────────────────────────────────────────────╯",
    ]),
    44: (PAL_GLD, [
        "    ╭───╮                                              ",
        "    │ ○ ├══════════╦═╦   B O O T T R U S T             ",
        "    ╰───╯          ╩ ╩   UEFI PKI · TPM 2.0 · VBS/HVCI ",
    ]),
    46: (PAL_MNT, [
        "  0x0000 │ ╔╗ ╔═╗╔═╗╔╦╗╔╦╗╦═╗╦ ╦╔═╗╔╦╗  TOOLKIT",
        "  0x0010 │ ╠╩╗║ ║║ ║ ║  ║ ╠╦╝║ ║╚═╗ ║   UEFI · SMM · Auth2",
        "  0x0020 │ ╚═╝╚═╝╚═╝ ╩  ╩ ╩╚═╚═╝╚═╝ ╩   TPM 2.0 · VBS / HVCI",
        "  0x0030 │ ▸ boottrust <audit-nvram|audit-fw|capsule|qemu|lab>",
    ]),
    47: (PAL_SLV, [
        "      ╭───╮                                          ",
        "    ╭─┤╲│╱├─╮   BOOTTRUST TOOLKIT                    ",
        "    │─┤ ◉ ├─│   ──────────────────────────────────── ",
        "    ╰─┤╱│╲├─╯   Secure Boot PKI · Measured Boot Lab  ",
        "      ╰───╯     OVMF/AAVMF · Capsules · VBS / HVCI   ",
    ]),
    48: (PAL_AGY, [
        "  ████   ███   ███  █████  ╔╦╗ ╔═╗ ╦ ╦ ╔═╗ ╔╦╗ ",
        "  █   █ █   █ █   █   █     ║  ╠╦╝ ║ ║ ╚═╗  ║  ",
        "  ████  █   █ █   █   █     ╩  ╩╚═ ╚═╝ ╚═╝  ╩  ",
        "  █   █ █   █ █   █   █    ─────────────────── ",
        "  ████   ███   ███    █    UEFI · TPM2 · VBS   ",
    ]),
    49: (PAL_RED, [
        "   ╲═══╲     ╭───────╮     ╱═══╱   ",
        "     ╲══╲   ╱  B T T  ╲   ╱══╱     ",
        "       ╲═╲  ╲  ◈ 1.0  ╱  ╱═╱       ",
        "             ╰───┬───╯             ",
        "     B O O T T R U S T   L A B     ",
    ]),
    51: (PAL_AGY, [
        "  ╔══════════════════════════════════════════════════════╗  ",
        "  ║  █▄▄ █▀█ █▀█ ▀█▀ ▀█▀ █▀█ █ █ █▀▀ ▀█▀   T O O L K I T ║  ",
        "  ║  █▄█ █▄█ █▄█  █   █  █▀▄ █▄█ ▄▄█  █    v 1 . 0 . 0   ║  ",
        "  ╟──────────────────────────────────────────────────────╢  ",
        "  ║  UEFI PKI  ·  TPM 2.0  ·  OVMF/AAVMF  ·  VBS / HVCI  ║  ",
        "  ╚══════════════════════════════════════════════════════╝  ",
    ]),
    54: (PAL_MNT, [
        "  10110 │  ▄▄▄▄   ▄▄▄   ▄▄▄ ▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄  ▄  ▄  ▄▄▄ ▄▄▄▄▄ ",
        "  01001 │  █▄▄█  █   █ █   █  █     █   █▄▄▀  █  █ ▀▄▄    █   ",
        "  11010 │  █▄▄█   ▀▀▀   ▀▀▀   █     █   █  █   ▀▀  ▄▄▄▀   █   ",
        "  00101 │  ▸ UEFI PKI · TPM 2.0 · _FVH/FMP · Windows VBS/HVCI ",
    ]),
}


def _lerp(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return (
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    )


def _color_line(line: str, stops: list[tuple[int, int, int]]) -> str:
    n = max(1, len(line) - 1)
    out: list[str] = []
    segs = len(stops) - 1
    for i, ch in enumerate(line):
        if ch == " ":
            out.append(" ")
            continue
        pos = (i / n) * segs
        idx = min(int(pos), segs - 1)
        r, g, b = _lerp(stops[idx], stops[idx + 1], pos - idx)
        out.append(f"\033[38;2;{r};{g};{b}m{ch}")
    out.append("\033[0m")
    return "".join(out)


def use_color() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("BTT_COLOR") == "1":
        return True
    return sys.stdout.isatty()


def render_banner(logo_id: int, subtitle: str = "", *, color: bool | None = None) -> str:
    pal, lines = LOGOS.get(logo_id, LOGOS[1])
    want_color = use_color() if color is None else color
    out_lines = [_color_line(ln, pal) if want_color else ln for ln in lines]
    if subtitle:
        if want_color:
            out_lines.append(f"\033[1;36m  ▸ {subtitle}\033[0m")
        else:
            out_lines.append(f"  ▸ {subtitle}")
    if want_color:
        out_lines.append(f"\033[2;37m  {LEGEND}\033[0m")
    else:
        out_lines.append(f"  {LEGEND}")
    return "\n".join(out_lines)


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "--list":
        print(" ".join(str(k) for k in sorted(LOGOS)))
        return 0
    if len(argv) >= 2 and argv[1] in {"-h", "--help"}:
        print("Usage: banner.py <logo_id> [subtitle] | --list")
        return 0
    if os.environ.get("BTT_NO_BANNER") == "1":
        return 0
    try:
        logo_id = int(argv[1]) if len(argv) >= 2 else 1
    except ValueError:
        logo_id = 1
    subtitle = argv[2] if len(argv) >= 3 else ""
    print(render_banner(logo_id, subtitle))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
