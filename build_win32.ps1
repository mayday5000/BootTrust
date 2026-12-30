# BootTrust Toolkit — build_win32.ps1
# Windows PowerShell 5.1 / 7+ build script for the six Win32 diagnostic tools.
# Probes for MSVC (cl.exe / vcvars64.bat) or MinGW-w64 (g++.exe), compiles
# every tool into .\win32\build\, and stages copies in $BTT_WORKSPACE\win32\
# (default .\workspace\win32\) for the WinPE injection step.
#
# Usage:
#   .\build_win32.ps1                     # probe and compile
#   .\build_win32.ps1 -CheckOnly          # probe toolchain only; exit 0 if ready, 1 if missing
#   .\build_win32.ps1 -InstallBuildTools  # opt-in winget install of VS Build Tools if missing
#   .\build_win32.ps1 -Help | --help      # show this help
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$CheckOnly = $false
$InstallBuildTools = $false
$ShowHelp = $false

foreach ($arg in $args) {
    switch -Exact ($arg) {
        "-Help"               { $ShowHelp = $true }
        "--help"              { $ShowHelp = $true }
        "-h"                  { $ShowHelp = $true }
        "/?"                  { $ShowHelp = $true }
        "-CheckOnly"          { $CheckOnly = $true }
        "--check-only"        { $CheckOnly = $true }
        "-InstallBuildTools"  { $InstallBuildTools = $true }
        "--install-deps"      { $InstallBuildTools = $true }
        default {
            Write-Error ("Unknown argument: " + $arg)
            Write-Host "Use -Help or --help for usage."
            exit 1
        }
    }
}

if ($ShowHelp) {
    Write-Host "Usage: .\build_win32.ps1 [-CheckOnly] [-InstallBuildTools] [-Help]"
    Write-Host ""
    Write-Host "Options:"
    Write-Host "  -CheckOnly          Probe compiler and sources without building."
    Write-Host "  -InstallBuildTools  Install Visual Studio 2022 Build Tools via winget if no compiler is found."
    Write-Host "  -Help, --help, -h   Show this help and exit 0."
    Write-Host ""
    Write-Host "Environment:"
    Write-Host "  BTT_WORKSPACE       Override staging root (default: .\workspace)."
    Write-Host ""
    Write-Host "Reads:   win32\*.cpp, win32\PlatformProbe.h"
    Write-Host "Writes:  win32\build\*.obj, win32\build\*.exe, <BTT_WORKSPACE>\win32\*.exe"
    Write-Host "Exits:   0 on success / help; 1 on missing toolchain, bad args, or compile failure."
    exit 0
}

$Pass = 0
$Fail = 0
function Report([string]$State, [string]$Name, [string]$Detail) {
    if ($State -eq "ok") {
        Write-Host ("  ok    " + $Name + " " + $Detail)
        $script:Pass++
    } else {
        Write-Host ("  miss  " + $Name + " " + $Detail)
        $script:Fail++
    }
}

function Has-Command([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

$Sources = @(
    "win32\PlatformProbe.h",
    "win32\VerifyRuntimeBoundaries.cpp",
    "win32\AuditMeasuredBootLog.cpp",
    "win32\LowLevelBootTools.cpp",
    "win32\ParseSmBios.cpp",
    "win32\WinVerifyTrust.cpp",
    "win32\DumpNtfsVolume.cpp"
)

Write-Host "========================================================================="
Write-Host "╭───────────────┬────────────────────────────────────────────╮" -ForegroundColor Cyan
Write-Host "│  ███╗ ██████╗ │  BOOTTRUST TOOLKIT                 v1.0.0  │" -ForegroundColor Cyan
Write-Host "│  █  █ ╚═██╔═╝ │  ────────────────────────────────────────  │" -ForegroundColor Blue
Write-Host "│  ███╔╝  ██║   │  • PKI & Auth2   • _FVH / FMP Capsules     │" -ForegroundColor Blue
Write-Host "│  █  █   ██║   │  • TPM 2.0 PCR   • x86_64 OVMF & ARM64     │" -ForegroundColor Magenta
Write-Host "│  ███╝   ╚═╝   │  • VBS / HVCI    • 10 Purple-Team Labs     │" -ForegroundColor Magenta
Write-Host "╰───────────────┴────────────────────────────────────────────╯" -ForegroundColor Magenta
Write-Host "  BootTrust Toolkit version 1.0 — Damian Andres Ulanowicz (2026)" -ForegroundColor Gray
Write-Host "BootTrust Toolkit Win32 Build & Probe"
Write-Host "========================================================================="
Write-Host ("Repository: " + $Root)
Write-Host "Host commands"

$Cl = Get-Command cl.exe -ErrorAction SilentlyContinue
$Gpp = Get-Command g++.exe -ErrorAction SilentlyContinue
$VsWhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if ($Cl) { Report "ok" "cl.exe" $Cl.Source } else { Report "miss" "cl.exe" "" }
if ($Gpp) { Report "ok" "g++.exe" $Gpp.Source } else { Report "miss" "g++.exe" "" }
if (Test-Path $VsWhere) { Report "ok" "vswhere.exe" $VsWhere } else { Report "miss" "vswhere.exe" "" }
if (Has-Command "winget") { Report "ok" "winget" "" } else { Report "miss" "winget" "" }

Write-Host "Suite sources"
foreach ($src in $Sources) {
    if (Test-Path (Join-Path $Root $src)) { Report "ok" $src "" } else { Report "miss" $src "" }
}

function Find-VcVars {
    if (-not (Test-Path $VsWhere)) { return $null }
    $install = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if (-not $install) { return $null }
    $vcvars = Join-Path $install "VC\Auxiliary\Build\vcvars64.bat"
    if (Test-Path $vcvars) { return $vcvars }
    return $null
}

$VcVars = Find-VcVars
if ($VcVars) { Report "ok" "vcvars64.bat" $VcVars }
Write-Host ("Probe summary: " + $Pass + " present, " + $Fail + " missing")

foreach ($src in $Sources) {
    if (-not (Test-Path (Join-Path $Root $src))) {
        Write-Host ("[-] Suite source missing: " + $src)
        exit 1
    }
}

$Compiler = $null
if ($Cl -or $VcVars) { $Compiler = "msvc" }
elseif ($Gpp) { $Compiler = "g++" }

if ($CheckOnly) {
    if ($Compiler) {
        Write-Host ("[+] Compiler ready: " + $Compiler)
        exit 0
    }
    Write-Host "[-] No C++ compiler detected (cl.exe, vcvars64.bat, or g++.exe)."
    exit 1
}

if (-not $Compiler) {
    if (-not $InstallBuildTools) {
        Write-Host "[-] No C++ compiler detected (cl.exe, vcvars64.bat, or g++.exe)."
        Write-Host "    Install Visual Studio Build Tools (C++ workload) or MinGW-w64, or re-run with -InstallBuildTools."
        exit 1
    }
    if (-not (Has-Command "winget")) {
        Write-Host "[-] winget is not available; cannot install Visual Studio Build Tools automatically."
        exit 1
    }
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Host "[-] -InstallBuildTools requires an elevated Administrator PowerShell."
        exit 1
    }
    Write-Host "[*] Installing Visual Studio 2022 Build Tools via winget..."
    winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-package-agreements --accept-source-agreements --override "--wait --quiet --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    $VcVars = Find-VcVars
    if (-not $VcVars) {
        Write-Host "[-] Build Tools installed, but vcvars64.bat was not found."
        exit 1
    }
    $Compiler = "msvc"
} else {
    Write-Host ("[*] Selected compiler: " + $Compiler)
}

$WorkspaceRoot = if ($env:BTT_WORKSPACE) { $env:BTT_WORKSPACE } else { Join-Path $Root "workspace" }
$Win32StageDir = Join-Path $WorkspaceRoot "win32"
$BuildDir = Join-Path $Root "win32\build"
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
New-Item -ItemType Directory -Force -Path $Win32StageDir | Out-Null

function Compile-Msvc([string]$Src, [string]$Name, [string[]]$Libs) {
    $srcPath = Join-Path $Root $Src
    $objPath = Join-Path $BuildDir ($Name + ".obj")
    $exePath = Join-Path $BuildDir ($Name + ".exe")
    Write-Host ("Compiling " + $Name + " (MSVC)")
    if ($VcVars) {
        $libArgs = ($Libs | ForEach-Object { $_ }) -join " "
        $cmd = 'call "' + $VcVars + '" >nul && cl /nologo /std:c++17 /EHsc /MT /O2 /W3 "' + $srcPath + '" /Fo"' + $objPath + '" /Fe"' + $exePath + '" /link ' + $libArgs
        cmd /c $cmd
    } else {
        # cl.exe is already initialized on PATH without vswhere/vcvars64.bat.
        $clArgs = @("/nologo", "/std:c++17", "/EHsc", "/MT", "/O2", "/W3", $srcPath, "/Fo$objPath", "/Fe$exePath", "/link") + $Libs
        & cl.exe @clArgs
    }
    if ($LASTEXITCODE -ne 0) { throw ("cl failed on " + $Src) }
    if (-not (Test-Path $exePath)) { throw ("cl produced no executable for " + $Src) }
    Copy-Item -Force $exePath (Join-Path $Win32StageDir ($Name + ".exe"))
    Remove-Item -ErrorAction SilentlyContinue (Join-Path $Root ($Name + ".obj"))
    Write-Host ("  obj " + $objPath)
    Write-Host ("  exe " + $exePath)
}

function Compile-Gpp([string]$Src, [string]$Name, [string[]]$Libs) {
    $srcPath = Join-Path $Root $Src
    $objPath = Join-Path $BuildDir ($Name + ".obj")
    $exePath = Join-Path $BuildDir ($Name + ".exe")
    Write-Host ("Compiling " + $Name + " (MinGW g++)")
    & g++.exe -std=c++17 -O2 -Wall -Wextra -municode -c $srcPath -o $objPath
    if ($LASTEXITCODE -ne 0) { throw ("g++ compile failed on " + $Src) }
    & g++.exe -O2 -static -municode $objPath -o $exePath @Libs
    if ($LASTEXITCODE -ne 0) { throw ("g++ link failed on " + $Src) }
    Copy-Item -Force $exePath (Join-Path $Win32StageDir ($Name + ".exe"))
    Write-Host ("  obj " + $objPath)
    Write-Host ("  exe " + $exePath)
}

$Jobs = @(
    @{ Src = "win32\VerifyRuntimeBoundaries.cpp"; Name = "VerifyRuntimeBoundaries"; Msvc = @("advapi32.lib"); Gpp = @("-ladvapi32") },
    @{ Src = "win32\AuditMeasuredBootLog.cpp";    Name = "AuditMeasuredBootLog";    Msvc = @("tbs.lib"); Gpp = @("-ltbs") },
    @{ Src = "win32\LowLevelBootTools.cpp";       Name = "LowLevelBootTools";       Msvc = @("wintrust.lib", "crypt32.lib", "ole32.lib", "advapi32.lib"); Gpp = @("-lwintrust", "-lcrypt32", "-lole32", "-ladvapi32") },
    @{ Src = "win32\ParseSmBios.cpp";             Name = "ParseSmBios";             Msvc = @(); Gpp = @() },
    @{ Src = "win32\WinVerifyTrust.cpp";          Name = "WinVerifyTrust";          Msvc = @("wintrust.lib"); Gpp = @("-lwintrust") },
    @{ Src = "win32\DumpNtfsVolume.cpp";          Name = "DumpNtfsVolume";          Msvc = @(); Gpp = @() }
)

foreach ($job in $Jobs) {
    if ($Compiler -eq "msvc") {
        Compile-Msvc $job.Src $job.Name $job.Msvc
    } else {
        Compile-Gpp $job.Src $job.Name $job.Gpp
    }
}

Write-Host "========================================================================="
Write-Host "Build outputs:"
foreach ($job in $Jobs) {
    Write-Host ("  " + (Join-Path $BuildDir ($job.Name + ".exe")))
}
Write-Host ("Staged copies for WinPE injection: " + $Win32StageDir)
Write-Host "Run firmware and raw-volume diagnostics from an elevated Administrator prompt."
Write-Host "========================================================================="
