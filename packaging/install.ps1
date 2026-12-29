# Copyright (c) 2026 PotR3288
# SPDX-License-Identifier: BSD-3-Clause
# xtminer installer (Windows); run from inside an extracted release zip:
#   Expand-Archive xtminer-vX.Y.Z-windows-x86_64.zip; cd xtminer-vX.Y.Z-windows-x86_64
#   .\install.ps1
#
# What it does (and nothing else):
#   1. copies xtminer.exe into $env:XTMINER_PREFIX (default: $HOME\xtminer);
#   2. copies LICENSE and THIRD_PARTY_NOTICES.md beside the binary (required
#      attribution; the release zip always carries both);
#   3. copies WinRing0-LICENSE beside the driver when the driver ships;
#   4. copies config-sample.toml next to it as a reference; it is not
#      installed as config.toml, which the wizard writes (a pre-seeded file
#      makes --wizard refuse to run and no pool can use it).
#
# Mirrors edgecase's packaging/install.ps1 conventions. Uninstall:
#   Remove-Item -Recurse -Force $env:XTMINER_PREFIX (default $HOME\xtminer)

$ErrorActionPreference = "Stop"

$Prefix = if ($env:XTMINER_PREFIX) { $env:XTMINER_PREFIX } else { Join-Path $HOME "xtminer" }
$Src = $PSScriptRoot

$HostBin = Join-Path $Src "xtminer.exe"
if (-not (Test-Path $HostBin)) { throw "ERROR: $HostBin not found - run install.ps1 from inside the extracted zip." }

New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
Copy-Item $HostBin (Join-Path $Prefix "xtminer.exe") -Force

# License texts: BSD-3 and Apache-2.0 require them to accompany the binary.
# The release zip always carries both; refuse rather than install a binary
# whose attribution went missing.
foreach ($name in @("LICENSE", "THIRD_PARTY_NOTICES.md")) {
    $path = Join-Path $Src $name
    if (-not (Test-Path $path)) {
        throw "ERROR: $name not found in $Src - run install.ps1 from inside the extracted release zip."
    }
    Copy-Item $path (Join-Path $Prefix $name) -Force
}

# MSR backend driver (BSD, © OpenLibSys.org); installed as a demand-start
# service at runtime; only present in release zips, copy when it exists.
$W0 = Join-Path $Src "WinRing0x64.sys"
if (Test-Path $W0) {
    Copy-Item $W0 (Join-Path $Prefix "WinRing0x64.sys") -Force
    $W0Lic = Join-Path $Src "WinRing0-LICENSE"
    if (-not (Test-Path $W0Lic)) {
        throw "ERROR: WinRing0-LICENSE not found - the driver's BSD attribution must ship beside it."
    }
    Copy-Item $W0Lic (Join-Path $Prefix "WinRing0-LICENSE") -Force
} else {
    # Release zips carry it; a hand-built copy may not. Say so instead of
    # letting MSR tuning silently report "off" forever.
    Write-Output "note: WinRing0x64.sys not found in $Src - MSR tuning will be unavailable"
}

# The commented sample ships as a reference. It is not installed as
# config.toml: the wizard writes that, and a pre-seeded file would make
# --wizard refuse to run ("already exists").
Copy-Item (Join-Path $Src "config-sample.toml") (Join-Path $Prefix "config-sample.toml") -Force

Write-Output ""
Write-Output "Installed to $Prefix. Next steps:"
Write-Output "  1. Set-Location $Prefix; .\xtminer.exe --wizard   # asks pool + wallet, writes config.toml here"
Write-Output "  2. .\xtminer.exe --check                          # verify this machine is ready"
Write-Output "  3. .\xtminer.exe                                  # mine (elevated or with the 'Lock pages in memory' right for full hashrate)"
Write-Output "     Prefer to edit a file? copy config-sample.toml config.toml and set wallet_address."
Write-Output "     Logs land in $Prefix\logs\miner.log; the xmrig-compatible API is [api].port."
