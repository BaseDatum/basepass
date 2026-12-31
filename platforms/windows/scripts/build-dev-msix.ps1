# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

<#
.SYNOPSIS
    Build an unsigned (or optional locally self-signed) development MSIX package for
    CiphArx on Windows 11 24H2+.

.DESCRIPTION
    DEV-ONLY PACKAGING SCRIPT. DO NOT USE FOR PRODUCTION DISTRIBUTION.
    Compiles `cipharx-app.exe`, `cipharx-win-plugin.exe`, `cx.exe`, `cipharx.exe`,
    `cipharx-native-host.exe`, and `cipharx-mcp.exe` (unless `-SkipBuild` is
    passed), stages `platforms/windows/AppxManifest.xml` and canonical Faience PNG logo
    assets (copying from `assets/brand/out/windows/` when present or synthesizing valid
    minimal Faience PNGs in the staging directory without ever modifying `assets/`),
    packs an `.msix` archive via Windows 11 SDK `MakeAppx.exe`, verifies the resulting
    archive entries, and optionally signs with a local self-signed dev certificate
    matching `CN=BaseDatum Dev` for Developer Mode sideloading.

.PARAMETER Configuration
    Cargo profile (`debug` or `release`). Defaults to `debug`.

.PARAMETER Arch
    Target MSIX `ProcessorArchitecture` (`x64` or `arm64`). Defaults to `x64`.

.PARAMETER OutputPath
    Optional explicit output path for the `.msix` archive. Defaults to
    `<target_dir>\windows\Cipharx-dev-<Arch>.msix`.

.PARAMETER SkipBuild
    Skip `cargo build` and package already-built `cipharx-app.exe`,
    `cipharx-win-plugin.exe`, `cx.exe`, `cipharx.exe`, `cipharx-native-host.exe`,
    and `cipharx-mcp.exe` binaries.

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

    [string]$OutputPath = "",

    [switch]$SkipBuild,

    [switch]$Sign
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PlatformDir = Split-Path -Parent $ScriptDir
$RepoRoot = (Resolve-Path (Join-Path $PlatformDir "..\..")).Path
$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot "target" }
$WinOutDir = Join-Path $TargetDir "windows"
$StageDir = Join-Path $WinOutDir "stage-$Arch-$Configuration"
$AssetsDir = Join-Path $StageDir "Assets"
$ManifestSrc = Join-Path $PlatformDir "AppxManifest.xml"
$BrandWinDir = Join-Path $RepoRoot "assets\brand\out\windows"

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $MsixPath = Join-Path $WinOutDir "Cipharx-dev-$Arch.msix"
} elseif ([System.IO.Path]::IsPathRooted($OutputPath)) {
    $MsixPath = $OutputPath
} else {
    $MsixPath = Join-Path (Get-Location).Path $OutputPath
}

function Find-WindowsSdkTool {
    param([Parameter(Mandatory = $true)][string]$ToolName)

    $hostArch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
    $archOrder = if ($hostArch -eq "arm64") { @("arm64", "x64", "x86") } else { @("x64", "x86") }
    $minPreferredSdk = [version]"10.0.26100.0"

    $progFilesX86 = ${env:ProgramFiles(x86)}
    if (-not [string]::IsNullOrWhiteSpace($progFilesX86)) {
        $kitsRoot = Join-Path $progFilesX86 "Windows Kits\10\bin"
        if (Test-Path $kitsRoot) {
            $versions = @(
                Get-ChildItem -Path $kitsRoot -Directory |
                    Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
                    Sort-Object { [version]$_.Name } -Descending
            )

            # Prefer the highest installed Windows 11 SDK >= 10.0.26100.0 first.
            $preferred = @($versions | Where-Object { ([version]$_.Name) -ge $minPreferredSdk })
            $fallback = @($versions | Where-Object { ([version]$_.Name) -lt $minPreferredSdk })
            foreach ($ver in ($preferred + $fallback)) {
                foreach ($toolArch in $archOrder) {
                    $candidate = Join-Path $ver.FullName "$toolArch\$ToolName"
                    if (Test-Path $candidate) {
                        return $candidate
                    }
                }
            }
        }
    }

    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    throw "Unable to locate $ToolName. Install the Windows 11 SDK (10.0.26100.0 or newer)."
}

function ConvertTo-BeUInt32 {
    param([Parameter(Mandatory = $true)][uint32]$Value)
    $bytes = [System.BitConverter]::GetBytes($Value)
    if ([System.BitConverter]::IsLittleEndian) {
        [Array]::Reverse($bytes)
    }
    return ,$bytes
}

function Get-PngCrc32 {
    param([Parameter(Mandatory = $true)][byte[]]$Data)
    [uint32]$poly = 3988292384 # 0xEDB88320
    [uint32]$crc = [uint32]::MaxValue
    foreach ($b in $Data) {
        $crc = [uint32]($crc -bxor [uint32]$b)
        for ($i = 0; $i -lt 8; $i++) {
            if (($crc -band [uint32]1) -ne 0) {
                $crc = [uint32](([uint32]($crc -shr 1)) -bxor $poly)
            } else {
                $crc = [uint32]($crc -shr 1)
            }
        }
    }
    return [uint32]($crc -bxor [uint32]::MaxValue)
}

function New-PngChunk {
    param(
        [Parameter(Mandatory = $true)][string]$ChunkType,
        [Parameter(Mandatory = $true)][byte[]]$Data
    )
    $typeBytes = [System.Text.Encoding]::ASCII.GetBytes($ChunkType)
    $crcInput = New-Object byte[] ($typeBytes.Length + $Data.Length)
    [Array]::Copy($typeBytes, 0, $crcInput, 0, $typeBytes.Length)
    if ($Data.Length -gt 0) {
        [Array]::Copy($Data, 0, $crcInput, $typeBytes.Length, $Data.Length)
    }
    $lenBytes = ConvertTo-BeUInt32 -Value ([uint32]$Data.Length)
    $crcBytes = ConvertTo-BeUInt32 -Value (Get-PngCrc32 -Data $crcInput)

    $ms = New-Object System.IO.MemoryStream
    try {
        $ms.Write($lenBytes, 0, 4)
        $ms.Write($typeBytes, 0, 4)
        if ($Data.Length -gt 0) {
            $ms.Write($Data, 0, $Data.Length)
        }
        $ms.Write($crcBytes, 0, 4)
        return ,$ms.ToArray()
    } finally {
        $ms.Dispose()
    }
}

function Write-FaiencePng {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][int]$Width,
        [Parameter(Mandatory = $true)][int]$Height
    )

    # Synthesize a valid RFC 2083 24-bit RGB PNG using canonical CiphArx Faience tokens:
    # Dark Ink background (#12100e) with Faience turquoise (#44c4c0) centered emblem.
    $stride = 1 + ($Width * 3)
    $raw = New-Object byte[] ($Height * $stride)
    $marginX = [Math]::Max(2, [int]($Width / 5))
    $marginY = [Math]::Max(2, [int]($Height / 5))

    for ($y = 0; $y -lt $Height; $y++) {
        $rowStart = $y * $stride
        $raw[$rowStart] = 0 # Filter type 0 (None)
        for ($x = 0; $x -lt $Width; $x++) {
            $offset = $rowStart + 1 + ($x * 3)
            $inEmblem = ($x -ge $marginX) -and ($x -lt ($Width - $marginX)) -and
                        ($y -ge $marginY) -and ($y -lt ($Height - $marginY))
            if ($inEmblem) {
                $raw[$offset] = 0x44
                $raw[$offset + 1] = 0xC4
                $raw[$offset + 2] = 0xC0
            } else {
                $raw[$offset] = 0x12
                $raw[$offset + 1] = 0x10
                $raw[$offset + 2] = 0x0E
            }
        }
    }

    # Compute Adler-32 over raw scanline data for zlib wrapper.
    [uint64]$a = 1
    [uint64]$b = 0
    for ($i = 0; $i -lt $raw.Length; $i++) {
        $a = ($a + [uint64]$raw[$i]) % 65521
        $b = ($b + $a) % 65521
    }
    [uint32]$adler = [uint32](($b * 65536) + $a)

    $deflateMs = New-Object System.IO.MemoryStream
    try {
        $deflateStream = New-Object System.IO.Compression.DeflateStream(
            $deflateMs,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $true
        )
        try {
            $deflateStream.Write($raw, 0, $raw.Length)
        } finally {
            $deflateStream.Dispose()
        }
        $deflated = $deflateMs.ToArray()
    } finally {
        $deflateMs.Dispose()
    }

    $zlibMs = New-Object System.IO.MemoryStream
    try {
        $zlibHeader = [byte[]]@(0x78, 0x9C)
        $zlibMs.Write($zlibHeader, 0, 2)
        $zlibMs.Write($deflated, 0, $deflated.Length)
        $adlerBytes = ConvertTo-BeUInt32 -Value $adler
        $zlibMs.Write($adlerBytes, 0, 4)
        $idatData = $zlibMs.ToArray()
    } finally {
        $zlibMs.Dispose()
    }

    $ihdrMs = New-Object System.IO.MemoryStream
    try {
        $wBytes = ConvertTo-BeUInt32 -Value ([uint32]$Width)
        $hBytes = ConvertTo-BeUInt32 -Value ([uint32]$Height)
        $ihdrMs.Write($wBytes, 0, 4)
        $ihdrMs.Write($hBytes, 0, 4)
        $ihdrTail = [byte[]]@(8, 2, 0, 0, 0) # 8-bit RGB, no interlace
        $ihdrMs.Write($ihdrTail, 0, 5)
        $ihdrData = $ihdrMs.ToArray()
    } finally {
        $ihdrMs.Dispose()
    }

    $pngMs = New-Object System.IO.MemoryStream
    try {
        $sig = [byte[]]@(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        $ihdr = New-PngChunk -ChunkType "IHDR" -Data $ihdrData
        $idat = New-PngChunk -ChunkType "IDAT" -Data $idatData
        $iend = New-PngChunk -ChunkType "IEND" -Data ([byte[]]@())
        $pngMs.Write($sig, 0, $sig.Length)
        $pngMs.Write($ihdr, 0, $ihdr.Length)
        $pngMs.Write($idat, 0, $idat.Length)
        $pngMs.Write($iend, 0, $iend.Length)
        [System.IO.File]::WriteAllBytes($Path, $pngMs.ToArray())
    } finally {
        $pngMs.Dispose()
    }
}

function Stage-LogoAsset {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][int]$Width,
        [Parameter(Mandatory = $true)][int]$Height
    )

    $destPath = Join-Path $AssetsDir $FileName
    $srcPath = Join-Path $BrandWinDir $FileName
    if (Test-Path $srcPath) {
        Copy-Item -Path $srcPath -Destination $destPath
        Write-Host "Staged logo asset from assets/: $FileName"
    } else {
        Write-FaiencePng -Path $destPath -Width $Width -Height $Height
        Write-Host "Synthesized minimal ${Width}x${Height} Faience PNG in staging dir: $FileName"
    }
}

Write-Host "=== CiphArx Windows 11 Dev MSIX Packager (DEV-ONLY) ===" -ForegroundColor Cyan
Write-Host "RepoRoot      : $RepoRoot"
Write-Host "Configuration : $Configuration"
Write-Host "Architecture  : $Arch"
Write-Host "OutputPath    : $MsixPath"

if (-not (Test-Path $ManifestSrc)) {
    throw "Required MSIX manifest missing at $ManifestSrc"
}

if (-not $SkipBuild) {
    $env:CARGO_BUILD_JOBS = if ($env:CARGO_BUILD_JOBS) { $env:CARGO_BUILD_JOBS } else { "4" }
    $env:CARGO_TARGET_DIR = $TargetDir

    $cargoArgs = @(
        "build",
        "-p", "cipharx-app", "--bin", "cipharx-app",
        "-p", "cipharx-win-plugin", "--bin", "cipharx-win-plugin",
        "-p", "cipharx-cli", "--bin", "cx", "--bin", "cipharx",
        "-p", "cipharx-native-host", "--bin", "cipharx-native-host",
        "-p", "cipharx-mcp", "--bin", "cipharx-mcp"
    )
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

$StagedBinaries = @(
    "cipharx-app.exe",
    "cipharx-win-plugin.exe",
    "cx.exe",
    "cipharx.exe",
    "cipharx-native-host.exe",
    "cipharx-mcp.exe"
)
foreach ($binName in $StagedBinaries) {
    $exe = Join-Path $TargetDir "$Configuration\$binName"
    if (-not (Test-Path $exe)) {
        throw "Missing required executable at $exe"
    }
}

if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
New-Item -ItemType Directory -Force -Path $AssetsDir | Out-Null
$MsixParent = Split-Path -Parent $MsixPath
if (-not [string]::IsNullOrWhiteSpace($MsixParent)) {
    New-Item -ItemType Directory -Force -Path $MsixParent | Out-Null
}

# Stage executables and manifest (updating ProcessorArchitecture to match -Arch).
foreach ($binName in $StagedBinaries) {
    Copy-Item -Path (Join-Path $TargetDir "$Configuration\$binName") -Destination (Join-Path $StageDir $binName)
}

[xml]$manifestXml = Get-Content -Path $ManifestSrc -Raw -Encoding UTF8
$manifestXml.Package.Identity.ProcessorArchitecture = $Arch
if (-not [string]::IsNullOrWhiteSpace($env:CIPHARX_WIN_PUBLISHER)) {
    $manifestXml.Package.Identity.Publisher = $env:CIPHARX_WIN_PUBLISHER
}
$manifestXml.Save((Join-Path $StageDir "AppxManifest.xml"))

# Stage all manifest-referenced logo assets deterministically (never modifying assets/).
Stage-LogoAsset -FileName "Square44x44Logo.png" -Width 44 -Height 44
Stage-LogoAsset -FileName "Square44x44Logo.light.png" -Width 44 -Height 44
Stage-LogoAsset -FileName "Square44x44Logo.dark.png" -Width 44 -Height 44
Stage-LogoAsset -FileName "Square150x150Logo.png" -Width 150 -Height 150
Stage-LogoAsset -FileName "StoreLogo.png" -Width 50 -Height 50

$MakeAppx = Find-WindowsSdkTool -ToolName "MakeAppx.exe"
if (Test-Path $MsixPath) {
    Remove-Item -Force $MsixPath
}

Write-Host "Packing MSIX via $MakeAppx ..."
& $MakeAppx pack /d $StageDir /p $MsixPath /o
if ($LASTEXITCODE -ne 0) {
    throw "MakeAppx.exe failed with exit code $LASTEXITCODE"
}

if (-not (Test-Path $MsixPath) -or (Get-Item $MsixPath).Length -le 0) {
    throw "Packed MSIX missing or empty at $MsixPath"
}

# Verify packed MSIX archive structure and required entries.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($MsixPath)
try {
    $entries = @($zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/').ToLowerInvariant() })
    $requiredEntries = @(
        "appxmanifest.xml",
        "cipharx-app.exe",
        "cipharx-win-plugin.exe",
        "cx.exe",
        "cipharx.exe",
        "cipharx-native-host.exe",
        "cipharx-mcp.exe",
        "assets/square44x44logo.png",
        "assets/square44x44logo.light.png",
        "assets/square44x44logo.dark.png",
        "assets/square150x150logo.png",
        "assets/storelogo.png"
    )
    foreach ($req in $requiredEntries) {
        if ($entries -notcontains $req) {
            throw "Packed MSIX archive missing expected entry '$req'"
        }
    }
} finally {
    $zip.Dispose()
}

if ($Sign) {
    $Publisher = if (-not [string]::IsNullOrWhiteSpace($env:CIPHARX_WIN_PUBLISHER)) {
        $env:CIPHARX_WIN_PUBLISHER
    } else {
        "CN=CiphArx Dev"
    }
    $SignTool = Find-WindowsSdkTool -ToolName "signtool.exe"

    if (-not [string]::IsNullOrWhiteSpace($env:CIPHARX_WIN_CERT_THUMBPRINT)) {
        $signArgs = @("sign", "/fd", "SHA256", "/sha1", $env:CIPHARX_WIN_CERT_THUMBPRINT, "/s", "My")
        if (-not [string]::IsNullOrWhiteSpace($env:CIPHARX_WIN_TIMESTAMP_URL)) {
            $signArgs += @("/tr", $env:CIPHARX_WIN_TIMESTAMP_URL, "/td", "SHA256")
        }
        $signArgs += $MsixPath
        Write-Host "Signing $MsixPath with CIPHARX_WIN_CERT_THUMBPRINT..."
        & $SignTool @signArgs
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed with exit code $LASTEXITCODE"
        }
    } else {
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
                -FriendlyName "CiphArx Dev MSIX Signing (Local Only)" `
                -CertStoreLocation "Cert:\CurrentUser\My" `
                -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
        }

        Write-Host "Signing $MsixPath with thumbprint $($cert.Thumbprint) ..."
        & $SignTool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $MsixPath
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed with exit code $LASTEXITCODE"
        }

        $CertDir = Split-Path -Parent $MsixPath
        Write-Host ""
        Write-Host "To trust this dev cert locally (elevated PowerShell):" -ForegroundColor Yellow
        Write-Host "  Export-Certificate -Cert Cert:\CurrentUser\My\$($cert.Thumbprint) -FilePath `"$CertDir\Cipharx-Dev.cer`""
        Write-Host "  Import-Certificate -FilePath `"$CertDir\Cipharx-Dev.cer`" -CertStoreLocation Cert:\LocalMachine\TrustedPeople"
        Write-Host "  Add-AppxPackage -Path `"$MsixPath`""
    }
}

Write-Host "Dev MSIX created and verified ($((Get-Item $MsixPath).Length) bytes): $MsixPath" -ForegroundColor Green
