<#
.SYNOPSIS
    Read-only elevated Windows telemetry collector for BootTrust Toolkit.
.DESCRIPTION
    Collects UEFI Secure Boot NVRAM variables, TCG Measured Boot binary log,
    Win32 VBS/HVCI/WDAC/PaddingCheck posture JSON, BootOrder/DriverOrder & ESP
    inventory, and Windows Event Log entries (TPM-WMI, CodeIntegrity, BitLocker)
    into a single bundle directory for host-side correlation via:
      ./verify_signatures.sh correlate-telemetry <bundle_dir> [--json]
.PARAMETER OutDir
    Destination directory for the telemetry bundle (default: .\btt_telemetry_<timestamp>).
.PARAMETER ToolsDir
    Directory containing the compiled Win32 executables (default: .\release\win32 or .\workspace\win32).
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$ToolsDir = ""
)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

if (-not $OutDir) {
    $ts = Get-Date -Format "yyyyMMdd_HHmmss"
    $OutDir = Join-Path (Get-Location) "btt_telemetry_$ts"
}

if (-not $ToolsDir) {
    foreach ($cand in @(
        (Join-Path $Root "workspace\win32"),
        (Join-Path $Root "release\win32"),
        (Join-Path $Root "win32\build")
    )) {
        if (Test-Path (Join-Path $cand "VerifyRuntimeBoundaries.exe")) {
            $ToolsDir = $cand
            break
        }
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "nvram") | Out-Null

Write-Host "╭────────────────────────────────────────────────────────────╮" -ForegroundColor Cyan
Write-Host "│    .---.     BOOTTRUST TOOLKIT                             │" -ForegroundColor Cyan
Write-Host "│   / .-. \    Full-Stack Boot & Firmware Security Lab       │" -ForegroundColor Cyan
Write-Host "│  | |   | |   ───────────────────────────────────────────   │" -ForegroundColor Blue
Write-Host "│  |┌─────┐|   ● Secure Boot PKI & Auth2   ● _FVH / FMP      │" -ForegroundColor Blue
Write-Host "│  |│ BTT │|   ● TPM 2.0 Multi-PCR Diff    ● VBS / HVCI      │" -ForegroundColor Magenta
Write-Host "│  |└─────┘|   ● x86_64 OVMF & ARM64 AAVMF ● 10 Guided Labs  │" -ForegroundColor Magenta
Write-Host "╰────────────────────────────────────────────────────────────╯" -ForegroundColor Magenta
Write-Host "  BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)" -ForegroundColor Gray
Write-Host "[+] BootTrust Toolkit Telemetry Collector -> $OutDir"

if ($ToolsDir -and (Test-Path $ToolsDir)) {
    $vrb = Join-Path $ToolsDir "VerifyRuntimeBoundaries.exe"
    $amb = Join-Path $ToolsDir "AuditMeasuredBootLog.exe"
    $lbt = Join-Path $ToolsDir "LowLevelBootTools.exe"
    $smb = Join-Path $ToolsDir "ParseSmBios.exe"

    if (Test-Path $vrb) {
        & $vrb --json | Out-File -Encoding utf8 (Join-Path $OutDir "verify_runtime.json")
    }
    if (Test-Path $amb) {
        & $amb --dump (Join-Path $OutDir "tcg_log.bin") --json | Out-File -Encoding utf8 (Join-Path $OutDir "tcg_summary.json")
    }
    if (Test-Path $lbt) {
        & $lbt --extract-all-keys (Join-Path $OutDir "nvram") | Out-Null
        & $lbt --audit-boot-vars --json | Out-File -Encoding utf8 (Join-Path $OutDir "boot_vars.json")
        & $lbt --scan-esp --json | Out-File -Encoding utf8 (Join-Path $OutDir "esp_scan.json")
    }
    if (Test-Path $smb) {
        & $smb --parse-smbios --json | Out-File -Encoding utf8 (Join-Path $OutDir "smbios.json")
    }
} else {
    Write-Warning "Win32 diagnostic executables not found; skipping native Win32 collectors."
}

# Export relevant Windows Event Log records (read-only).
$collectedEvents = @()
$queries = @(
    @{ LogName = "System"; ProviderName = "Microsoft-Windows-TPM-WMI"; Id = @(1033, 1795, 1796, 1799) },
    @{ LogName = "Microsoft-Windows-CodeIntegrity/Operational"; Id = @(3076, 3077, 3089, 3099) },
    @{ LogName = "Microsoft-Windows-BitLocker/BitLocker Management"; Id = @(768, 778, 813, 846) }
)

foreach ($q in $queries) {
    try {
        $evts = Get-WinEvent -FilterHashtable $q -MaxEvents 50 -ErrorAction Stop
        foreach ($e in $evts) {
            $collectedEvents += [pscustomobject]@{
                TimeCreated  = $e.TimeCreated.ToString("o")
                LogName      = $e.LogName
                ProviderName = $e.ProviderName
                Id           = $e.Id
                LevelDisplay = $e.LevelDisplayName
                Message      = $e.Message
            }
        }
    } catch {
        # Channel may be absent or empty on minimal WinPE / clean VMs.
    }
}

$collectedEvents | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 (Join-Path $OutDir "windows_events.json")
Write-Host "[+] Telemetry bundle complete ($($collectedEvents.Count) Windows events exported)."
