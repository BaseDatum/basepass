#Requires -Version 7
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
<#
Package prebuilt Windows binaries into the stable, version-free GitHub Release asset
  <OutDir>/Arxiph-windows-<Arch>.zip
whose single top-level directory Arxiph/ holds arxiph-app.exe, arx.exe, LICENSE-APACHE and
LICENSE-MIT. Unsigned.

Usage:
  pwsh -NoProfile -File scripts/package-windows.ps1 -Arch x86_64|aarch64 -BinDir <dir> -OutDir <dir>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('x86_64', 'aarch64')]
    [string]$Arch,

    [Parameter(Mandatory = $true)]
    [string]$BinDir,

    [Parameter(Mandatory = $true)]
    [string]$OutDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$inputs = @(
    (Join-Path $BinDir 'arxiph-app.exe'),
    (Join-Path $BinDir 'arx.exe'),
    (Join-Path $RepoRoot 'LICENSE-APACHE'),
    (Join-Path $RepoRoot 'LICENSE-MIT')
)
foreach ($f in $inputs) {
    if (-not (Test-Path $f -PathType Leaf)) { throw "package-windows.ps1: missing input: $f" }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("arxiph-zip-" + [guid]::NewGuid())
$pkgDir = Join-Path $stageRoot 'Arxiph'
New-Item -ItemType Directory -Force -Path $pkgDir | Out-Null
try {
    foreach ($f in $inputs) { Copy-Item -Path $f -Destination $pkgDir }

    $zip = Join-Path $OutDir "Arxiph-windows-$Arch.zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # includeBaseDirectory = $true -> every entry lives under Arxiph/.
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $pkgDir, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $true)
    Write-Host "Built $zip ($((Get-Item $zip).Length) bytes)"
} finally {
    Remove-Item -Recurse -Force $stageRoot -ErrorAction SilentlyContinue
}
