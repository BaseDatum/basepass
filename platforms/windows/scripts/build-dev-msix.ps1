# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

<#
.SYNOPSIS
    Build a local, self-signed development MSIX package for BasePass on Windows 11 24H2+.

.DESCRIPTION
    DEV-ONLY PACKAGING SCRIPT. DO NOT USE FOR PRODUCTION DISTRIBUTION.
    Compiles `basepass-win-plugin.exe`, stages `platforms/windows/AppxManifest.xml` and
    canonical Faience icons from `assets/brand/out/windows/`, packs an `.msix` with
    `MakeAppx.exe`, and optionally signs it with an ephemeral local self-signed certificate
    matching `CN=BasePass-Dev-Placeholder` for local Developer Mode sideloading.

.PARAMETER Configuration
    Cargo profile (`debug` or `release`). Defaults to `debug`.

.PARAMETER Arch
    Target MSIX `ProcessorArchitecture` (`x64` or `arm64`). Defaults to `x64`.

.PARAMETER SkipBuild
    Skip `cargo build -p basepass-win-plugin` and package an already-built binary.

.PARAMETER Sign
    Generate (or reuse) a local self-signed dev certificate in `Cert:\CurrentUser\My`
    and sign the `.msix` with `signtool.exe`. Never commits any private key to git.
#>

[CmdletBinding()]
param(
    [ValidateSet("debug", "release")]
    [string]$Configuration = "debug",

    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    [switch]$SkipBuild,

    [switch]$Sign
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PlatformDir = Split-Path -Parent $ScriptDir
$RepoRoot = Resolve-Path (Join-Path $PlatformDir "..\..")
$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot "target" }
$OutDir = Join-Path $TargetDir "windows-msix\$Arch-$Configuration"
$StageDir = Join-Path $OutDir "stage"
$AssetsDir = Join-Path $StageDir "Assets"
$MsixPath = Join-Path $OutDir "BasePass-Dev-$Arch.msix"
$ManifestSrc = Join-Path $PlatformDir "AppxManifest.xml"
$BrandWinDir = Join-Path $RepoRoot "assets\brand\out\windows"

function Find-WindowsSdkTool {
    param([Parameter(Mandatory = $true)][string]$ToolName)

    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $candidates = Get-ChildItem -Path $kitsRoot -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending
        foreach ($ver in $candidates) {
            $candidate = Join-Path $ver.FullName "$Arch\$ToolName"
            if (Test-Path $candidate) {
                return $candidate
            }
            $x64Fallback = Join-Path $ver.FullName "x64\$ToolName"
            if (Test-Path $x64Fallback) {
                return $x64Fallback
            }
        }
    }

    throw "Unable to locate $ToolName. Install the Windows 11 SDK (10.0.26100.0 or newer)."
}

Write-Host "=== BasePass Windows 11 Dev MSIX Packager (DEV-ONLY) ===" -ForegroundColor Cyan
Write-Host "RepoRoot      : $RepoRoot"
Write-Host "Configuration : $Configuration"
Write-Host "Architecture  : $Arch"

if (-not $SkipBuild) {
    $env:CARGO_BUILD_JOBS = if ($env:CARGO_BUILD_JOBS) { $env:CARGO_BUILD_JOBS } else { "4" }
    $env:CARGO_TARGET_DIR = $TargetDir

    $cargoArgs = @("build", "-p", "basepass-win-plugin", "--bin", "basepass-win-plugin")
    if ($Configuration -eq "release") {
        $cargoArgs += "--release"
    }

    Write-Host "Running: cargo $($cargoArgs -join ' ')"
    Push-Location $RepoRoot
    try {
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$PluginExe = Join-Path $TargetDir "$Configuration\basepass-win-plugin.exe"
if (-not (Test-Path $PluginExe)) {
    throw "Missing built plugin binary at $PluginExe"
}

if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
New-Item -ItemType Directory -Force -Path $AssetsDir | Out-Null

# Stage binary and manifest (updating ProcessorArchitecture to match -Arch).
Copy-Item -Path $PluginExe -Destination (Join-Path $StageDir "basepass-win-plugin.exe")

[xml]$manifestXml = Get-Content -Path $ManifestSrc -Raw -Encoding UTF8
$manifestXml.Package.Identity.ProcessorArchitecture = $Arch
$manifestXml.Save((Join-Path $StageDir "AppxManifest.xml"))

# Stage canonical read-only Faience brand icons from assets/brand/out/windows/.
$sq44 = Join-Path $BrandWinDir "Square44x44Logo.png"
$sq150 = Join-Path $BrandWinDir "Square150x150Logo.png"
foreach ($icon in @($sq44, $sq150)) {
    if (-not (Test-Path $icon)) {
        throw "Required brand icon missing: $icon"
    }
}
Copy-Item -Path $sq44 -Destination (Join-Path $AssetsDir "Square44x44Logo.png")
Copy-Item -Path $sq150 -Destination (Join-Path $AssetsDir "Square150x150Logo.png")
Copy-Item -Path $sq150 -Destination (Join-Path $AssetsDir "StoreLogo.png")

$MakeAppx = Find-WindowsSdkTool -ToolName "MakeAppx.exe"
if (Test-Path $MsixPath) {
    Remove-Item -Force $MsixPath
}

Write-Host "Packing MSIX via $MakeAppx ..."
& $MakeAppx pack /d $StageDir /p $MsixPath /o
if ($LASTEXITCODE -ne 0) {
    throw "MakeAppx.exe failed with exit code $LASTEXITCODE"
}

if ($Sign) {
    $Publisher = "CN=BasePass-Dev-Placeholder"
    $SignTool = Find-WindowsSdkTool -ToolName "signtool.exe"

    $cert = Get-ChildItem -Path "Cert:\CurrentUser\My" |
        Where-Object { $_.Subject -eq $Publisher -and $_.HasPrivateKey } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1

    if (-not $cert) {
        Write-Host "Creating local self-signed dev certificate for $Publisher (never commit to git)..."
        $cert = New-SelfSignedCertificate `
            -Type Custom `
            -Subject $Publisher `
            -KeyUsage DigitalSignature `
            -FriendlyName "BasePass Dev MSIX Signing (Local Only)" `
            -CertStoreLocation "Cert:\CurrentUser\My" `
            -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
    }

    Write-Host "Signing $MsixPath with thumbprint $($cert.Thumbprint) ..."
    & $SignTool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $MsixPath
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed with exit code $LASTEXITCODE"
    }

    Write-Host ""
    Write-Host "To trust this dev cert locally (elevated PowerShell):" -ForegroundColor Yellow
    Write-Host "  Export-Certificate -Cert Cert:\CurrentUser\My\$($cert.Thumbprint) -FilePath `"$OutDir\BasePass-Dev.cer`""
    Write-Host "  Import-Certificate -FilePath `"$OutDir\BasePass-Dev.cer`" -CertStoreLocation Cert:\LocalMachine\TrustedPeople"
    Write-Host "  Add-AppxPackage -Path `"$MsixPath`""
}

Write-Host "Dev MSIX created: $MsixPath" -ForegroundColor Green
