<#
.SYNOPSIS
    Builds the universal SLE release: one Android APK with every ABI the toolchain supports,
    and one Windows package that runs on both x64 and ARM64 Windows 10/11.

.DESCRIPTION
    Everything lands in dist/ together with SHA-256 files and a RELEASE-<version>.txt note.

    The script enforces universality instead of trusting it:
      * the APK is opened and its lib/<abi>/ folders are compared against the required ABI list;
        a single-ABI or partial APK fails the release.
      * the Windows package is assembled from both win-x64 and win-arm64 publishes plus a
        launcher that picks the right one at run time; a missing architecture fails the release.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-release.ps1
    powershell ... -File scripts/build-release.ps1 -Version 1.1.0 -VersionCode 2
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.8",
    [int]$VersionCode = 9,
    [switch]$SkipAndroid,
    [switch]$SkipWindows
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "src/Sle.App/Sle.App.csproj"
$dist = Join-Path $root "dist"
$stage = Join-Path $dist "stage"
$androidTfm = "net11.0-android"
$windowsTfm = "net11.0-windows10.0.19041.0"

# Every ABI this toolchain can produce. .NET 11 Android has no 32-bit x86 CoreCLR pack and
# forbids the Mono runtime, so x86 cannot be included; see AGENTS.md section 3.
$requiredAbis = @("armeabi-v7a", "arm64-v8a", "x86_64")
$requiredWindowsRids = @("win-x64", "win-arm64")

function Invoke-DotNet {
    param([string[]]$Arguments, [string]$What)
    & dotnet @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

function Get-Sha256 {
    param([string]$Path)
    (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-ApkAbis {
    param([string]$ApkPath)
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ApkPath)
    try {
        $abis = $zip.Entries |
            ForEach-Object { if ($_.FullName -match '^lib/([^/]+)/') { $Matches[1] } } |
            Sort-Object -Unique
        return @($abis)
    }
    finally { $zip.Dispose() }
}

New-Item -ItemType Directory -Force -Path $dist | Out-Null
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("SLE (Streaming Link Extractor) $Version - universal release")
$lines.Add("built $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
$lines.Add("")

# ---------------------------------------------------------------- Android
if (-not $SkipAndroid) {
    Write-Host "== Android: universal APK (arm, arm64, x64) =="
    Invoke-DotNet -What "Android Release build" -Arguments @(
        "build", $project, "-c", "Release", "-f", $androidTfm,
        "-p:ApplicationDisplayVersion=$Version",
        "-p:ApplicationVersion=$VersionCode",
        "--nologo", "-v", "q"
    )

    $apkOut = Join-Path $root "src/Sle.App/bin/Release/$androidTfm"
    $apk = Get-ChildItem -Path $apkOut -Filter "*-Signed.apk" -File | Select-Object -First 1
    if (-not $apk) { throw "no signed APK produced in $apkOut" }

    $abis = Get-ApkAbis -ApkPath $apk.FullName
    Write-Host ("   APK ABIs: " + ($abis -join ", "))
    $missing = $requiredAbis | Where-Object { $abis -notcontains $_ }
    if ($missing) {
        throw "APK is not universal - missing ABI(s): $($missing -join ', '). Release aborted."
    }
    if ($abis.Count -lt 2) {
        throw "APK contains a single ABI ($($abis -join ', ')). Release aborted."
    }

    $apkName = "SLE-$Version-android-universal.apk"
    $apkTarget = Join-Path $dist $apkName
    Copy-Item $apk.FullName $apkTarget -Force
    $apkHash = Get-Sha256 -Path $apkTarget
    Set-Content -Path "$apkTarget.sha256" -Value "$apkHash  $apkName" -Encoding ascii

    $lines.Add("Android: $apkName")
    $lines.Add("  ABIs        : $($abis -join ', ')")
    $lines.Add("  minSdk      : 24")
    $lines.Add("  signing     : Android debug key until a release keystore is configured")
    $lines.Add("  size        : {0:N1} MB" -f ((Get-Item $apkTarget).Length / 1MB))
    $lines.Add("  sha256      : $apkHash")
    $lines.Add("")
}

# ---------------------------------------------------------------- Windows
if (-not $SkipWindows) {
    Write-Host "== Windows: x64 + ARM64 package =="
    $layout = Join-Path $stage "layout"
    New-Item -ItemType Directory -Force -Path $layout | Out-Null

    foreach ($rid in $requiredWindowsRids) {
        $target = Join-Path $layout ("windows-" + $rid.Replace("win-", ""))
        Write-Host "   publishing $rid"
        Invoke-DotNet -What "Windows publish ($rid)" -Arguments @(
            "publish", $project, "-c", "Release", "-f", $windowsTfm,
            "-r", $rid,
            "-p:WindowsPackageType=None",
            "-p:WindowsAppSDKSelfContained=true",
            "-p:ApplicationDisplayVersion=$Version",
            "-p:ApplicationVersion=$VersionCode",
            "-o", $target,
            "--nologo", "-v", "q"
        )

        if (-not (Test-Path (Join-Path $target "Sle.App.exe"))) {
            throw "publish for $rid produced no Sle.App.exe. Release aborted."
        }

        # WinUI ships localized resources for ~80 cultures (about 3.8 MB per architecture).
        # SLE's UI and every string it shows are English, so the neutral/en resources are the
        # ones WinUI falls back to anyway; the other culture folders are dead weight in the zip.
        $pruned = 0
        Get-ChildItem -Path $target -Directory |
            Where-Object { $_.Name -match '^[a-z]{2,3}(-[A-Za-z]{2,4})*$' -and $_.Name -notmatch '^en(-|$)' } |
            ForEach-Object { Remove-Item -Recurse -Force $_.FullName; $pruned++ }
        Write-Host "   pruned $pruned non-English resource folders"
    }

    # One launcher for both architectures; Windows 11 ARM64 prefers the native build and falls
    # back to the x64 one under emulation if the ARM64 folder is missing.
    $launcher = @'
@echo off
setlocal
set "HERE=%~dp0"
if /I "%PROCESSOR_ARCHITECTURE%"=="ARM64" (
  if exist "%HERE%windows-arm64\Sle.App.exe" (
    start "" "%HERE%windows-arm64\Sle.App.exe"
    exit /b 0
  )
)
if exist "%HERE%windows-x64\Sle.App.exe" (
  start "" "%HERE%windows-x64\Sle.App.exe"
  exit /b 0
)
echo No runnable build found next to this launcher. 1>&2
exit /b 1
'@
    $launcher = ($launcher -split "`r?`n") -join "`r`n"
    Set-Content -Path (Join-Path $layout "Start SLE.cmd") -Value $launcher -Encoding ascii

    $zipName = "SLE-$Version-windows-universal.zip"
    $zipPath = Join-Path $dist $zipName
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }

    # Entries are written explicitly with forward slashes: Compress-Archive and tar.exe both
    # store Windows-style backslashes, which breaks extraction on anything but Explorer.
    $zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $base = (Resolve-Path $layout).Path
        Get-ChildItem -Path $layout -Recurse -File | ForEach-Object {
            $relative = $_.FullName.Substring($base.Length + 1).Replace([string][char]92, '/')
            [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip, $_.FullName, $relative, [System.IO.Compression.CompressionLevel]::Optimal)
        }
    }
    finally { $zip.Dispose() }

    $zipHash = Get-Sha256 -Path $zipPath
    Set-Content -Path "$zipPath.sha256" -Value "$zipHash  $zipName" -Encoding ascii

    $lines.Add("Windows: $zipName")
    $lines.Add("  architectures: win-x64, win-arm64 (self-contained, no .NET or Windows App SDK install)")
    $lines.Add("  minimum OS   : Windows 10 1809 (10.0.17763) and Windows 11")
    $lines.Add("  entry point  : Start SLE.cmd (picks ARM64 natively, x64 otherwise)")
    $lines.Add("  size         : {0:N1} MB" -f ((Get-Item $zipPath).Length / 1MB))
    $lines.Add("  sha256      : $zipHash")
    $lines.Add("")
}

$lines.Add("Known limits: HTTPS paths stay encrypted (host/SNI only); QUIC is not captured;")
$lines.Add("Windows apps that ignore the system proxy are not captured; Android < 10 reports Unknown app.")

$releaseNote = Join-Path $dist "RELEASE-$Version.txt"
Set-Content -Path $releaseNote -Value ($lines -join "`r`n") -Encoding utf8

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }

Write-Host ""
Write-Host "Release artifacts in $dist"
Get-ChildItem $dist -File | ForEach-Object { "   {0}  ({1:N1} MB)" -f $_.Name, ($_.Length / 1MB) }
