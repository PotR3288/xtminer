# Copyright (c) 2026 PotR3288
# SPDX-License-Identifier: BSD-3-Clause
# Assemble a public release zip for xtminer (Windows x86_64).
#
# Usage (PowerShell, from repo root after building):
#   .\packaging\package.ps1
#
# Prerequisites (build first, see README):
#   cargo build --release --target x86_64-pc-windows-msvc   # -> target\...\xtminer.exe
#
# Output: dist\xtminer-v<VERSION>-windows-x86_64.zip (+ SHA256SUMS).
# Mirrors edgecase's packaging/package.ps1 (same zip shape for both miners).

param(
    # Local smoke builds only: ship without the MSR driver instead of failing.
    [switch]$AllowMissingWinRing0
)

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$HostBin = "target\x86_64-pc-windows-msvc\release\xtminer.exe"
if (-not (Test-Path $HostBin)) { $HostBin = "target\release\xtminer.exe" }

$Version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"' |
            Select-Object -First 1).Matches[0].Groups[1].Value
$Dist  = "dist"
$Stage = Join-Path $Dist "xtminer-v$Version-windows-x86_64"

if (-not (Test-Path $HostBin)) {
    throw "ERROR: $HostBin not found - run 'cargo build --release --target x86_64-pc-windows-msvc' first."
}

New-Item -ItemType Directory -Force -Path $Stage | Out-Null
Copy-Item $HostBin (Join-Path $Stage "xtminer.exe")
Copy-Item config-sample.toml (Join-Path $Stage "config-sample.toml")
Copy-Item packaging\install.ps1 (Join-Path $Stage "install.ps1")
# install.cmd wraps install.ps1 with a per-process execution-policy bypass;
# a default Windows box has scripts disabled, so .\install.ps1 alone fails.
Copy-Item packaging\install.cmd (Join-Path $Stage "install.cmd")
# License texts travel with the binary: BSD-3 and Apache-2.0 require it, and
# install.ps1 copies both into the install prefix. Fail closed rather than
# publish an archive whose attribution is missing.
if (-not (Test-Path LICENSE)) {
    throw "ERROR: LICENSE missing - the binary cannot ship without its license text."
}
Copy-Item LICENSE (Join-Path $Stage "LICENSE")
if (-not (Test-Path THIRD_PARTY_NOTICES.md)) {
    throw "ERROR: THIRD_PARTY_NOTICES.md missing - regenerate it with scripts/gen-notices.sh."
}
Copy-Item THIRD_PARTY_NOTICES.md (Join-Path $Stage "THIRD_PARTY_NOTICES.md")
if (Test-Path README.md) { Copy-Item README.md (Join-Path $Stage "README.md") }
# WinRing0x64.sys (BSD, © 2007-2009 OpenLibSys.org); the MSR backend installs
# this as a demand-start service at runtime, so it must sit next to xtminer.exe.
# REQUIRED: a release zip without it can never do MSR tuning on any machine,
# and that failure is invisible (the miner just reports "off"). -AllowMissing
# exists only for local smoke builds that are not being published.
$Driver = "packaging\winring0\WinRing0x64.sys"
$DriverLicense = "packaging\winring0\LICENSE"
if (Test-Path $Driver) {
    # Guard against a placeholder rather than the real driver (e.g. an untracked
    # or LFS-stubbed file): a PE image starts "MZ" and is ~14 KB.
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path $Driver))
    $isPE = $bytes.Length -gt 4096 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A
    if (-not $isPE) {
        throw "ERROR: $Driver is not a PE image ($($bytes.Length) bytes) - refusing to package it."
    }
    if (-not (Test-Path $DriverLicense)) {
        throw "ERROR: $DriverLicense missing - the BSD attribution must ship with the driver."
    }
    Copy-Item $Driver (Join-Path $Stage "WinRing0x64.sys")
    Copy-Item $DriverLicense (Join-Path $Stage "WinRing0-LICENSE")
} elseif (-not $AllowMissingWinRing0) {
    throw "ERROR: $Driver not found - MSR tuning cannot work without it. " +
          "Pass -AllowMissingWinRing0 only for a local build you will not publish."
} else {
    Write-Warning "packaging WITHOUT WinRing0x64.sys (-AllowMissingWinRing0): MSR tuning will be unavailable."
}
Set-Content -Path (Join-Path $Stage "VERSION") -Value "v$Version"

if (Get-Command strip -ErrorAction SilentlyContinue) {
    $tmp = Join-Path $Stage ".xtminer.strip-tmp"
    Copy-Item (Join-Path $Stage "xtminer.exe") $tmp
    strip --strip-unneeded $tmp 2>$null
    if ($LASTEXITCODE -eq 0) { Move-Item -Force $tmp (Join-Path $Stage "xtminer.exe") }
    else { Remove-Item $tmp -ErrorAction SilentlyContinue }
}

Compress-Archive -Path $Stage -DestinationPath "$Stage.zip" -Force
# Remove the staging tree: it matches the asset glob, and a self-hosted
# runner's reused workspace would otherwise feed it to the publish step.
Remove-Item -Recurse -Force $Stage
Get-FileHash "$Stage.zip" -Algorithm SHA256 |
    ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path $_.Path -Leaf)" } |
    Out-File -Encoding ascii (Join-Path $Dist "SHA256SUMS-windows-x86_64.txt")

Write-Output ""
Write-Output "Packaged: $Stage.zip"
Get-ChildItem "$Dist\xtminer-v$Version-windows-x86_64*" | ForEach-Object { Write-Output "  $($_.Name)  $([math]::Round($_.Length/1MB,1)) MB" }
Get-Content (Join-Path $Dist "SHA256SUMS-windows-x86_64.txt") | ForEach-Object { Write-Output "  sha256: $_" }
