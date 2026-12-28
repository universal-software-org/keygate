<#
.SYNOPSIS
Installs or updates Keygate on Windows from GitHub Releases (or a local directory)
using the official keygate-setup.exe installer after verifying SHA256SUMS.txt.
Does not add antivirus exclusions or touch existing keys, vault, or history.

.EXAMPLE
.\install.ps1
.\install.ps1 -Version v0.1.0
.\install.ps1 -FromDir .\release-assets
.\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$Repo = "universal-software-org/keygate",
    [string]$FromDir = "",
    [string]$InstallDir = "$env:ProgramFiles\keygate",
    [switch]$NoStart,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$InstallerName = "keygate-setup.exe"
$ProgramsLink = Join-Path ([Environment]::GetFolderPath("Programs")) "Keygate.lnk"

function Get-Sha256Hex([byte[]]$Bytes) {
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($Bytes)
    ([BitConverter]::ToString($hash)).Replace("-", "").ToLowerInvariant()
}

function Parse-Checksums([string]$Text) {
    $map = @{}
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            $map[$Matches[2]] = $Matches[1].ToLowerInvariant()
        }
    }
    $map
}

if ($Uninstall) {
    $uninstaller = Join-Path $InstallDir "Uninstall.exe"
    if (Test-Path $uninstaller) {
        $p = Start-Process -Wait -PassThru -Verb RunAs -FilePath $uninstaller -ArgumentList "/S"
        if ($p.ExitCode -ne 0) { throw "Uninstaller failed (exit code $($p.ExitCode))." }
    }
    Write-Host "Keygate removed. Keys in %LOCALAPPDATA%\keygate were left untouched."
    exit 0
}

$staging = Join-Path ([IO.Path]::GetTempPath()) ("keygate-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $staging | Out-Null

try {
    $installerPath = Join-Path $staging $InstallerName
    if ($FromDir) {
        $src = (Resolve-Path $FromDir).Path
        Copy-Item (Join-Path $src $InstallerName) $installerPath
        $sumFile = Join-Path $src "SHA256SUMS.txt"
        $checksums = if (Test-Path $sumFile) { Parse-Checksums (Get-Content -Raw $sumFile) } else { $null }
    } else {
        $base = if ($Version -eq "latest") {
            "https://github.com/$Repo/releases/latest/download"
        } else {
            "https://github.com/$Repo/releases/download/$Version"
        }
        Write-Host "Downloading Keygate ($Version) from $Repo ..."
        $sumsPath = Join-Path $staging "SHA256SUMS.txt"
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $sumsPath
        $checksums = Parse-Checksums (Get-Content -Raw $sumsPath)
        if (-not $checksums.ContainsKey($InstallerName)) {
            throw "SHA256SUMS.txt does not list $InstallerName"
        }
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$InstallerName" -OutFile $installerPath
    }

    $actual = Get-Sha256Hex ([IO.File]::ReadAllBytes($installerPath))
    if ($checksums -and $checksums[$InstallerName] -ne $actual) {
        throw "SHA-256 mismatch for $InstallerName (expected $($checksums[$InstallerName]), got $actual)"
    }

    # NSIS requires /D=<path> as the last argument with no quotes around the path.
    $installArgs = if ($InstallDir -ne "$env:ProgramFiles\keygate") {
        "/S /D=$InstallDir"
    } else {
        "/S"
    }
    Write-Host "Installing Keygate to $InstallDir ..."
    $p = Start-Process -Wait -PassThru -Verb RunAs -FilePath $installerPath -ArgumentList $installArgs
    if ($p.ExitCode -ne 0) {
        throw "Installer failed (exit code $($p.ExitCode))."
    }
    Write-Host "Installed Keygate to $InstallDir."

    if (-not $NoStart) {
        if (-not (Get-Process keygate-agent -ErrorAction SilentlyContinue)) {
            Start-Process explorer.exe -ArgumentList $ProgramsLink
            for ($i = 0; $i -lt 20; $i++) {
                if (Get-Process keygate-agent -ErrorAction SilentlyContinue) { break }
                Start-Sleep -Milliseconds 500
            }
        }
        if (Get-Process keygate-agent -ErrorAction SilentlyContinue) {
            Write-Host "Keygate is running."
        } else {
            Write-Warning "Keygate did not stay running. Check Windows Security or start Keygate from the Start Menu."
        }
    }
} finally {
    Remove-Item -Recurse -Force $staging -ErrorAction SilentlyContinue
}
