<#
.SYNOPSIS
Installs or updates Keygate on Windows from GitHub Releases (or a local directory).
Verifies SHA-256 checksums against SHA256SUMS.txt before replacing binaries.
Does not add antivirus exclusions or touch existing keys, vault, or history.

.EXAMPLE
.\install.ps1
.\install.ps1 -Version v0.1.0
.\install.ps1 -FromDir .\dist
.\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$Repo = "universal-software-org/keygate",
    [string]$FromDir = "",
    [string]$InstallDir = "$env:ProgramFiles\keygate",
    [string]$Pipe = "openssh-ssh-agent",
    [switch]$NoStart,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$Files = @("keygate.exe", "keygate-agent.exe", "keygate-bridge.exe")
$StartupLink = Join-Path ([Environment]::GetFolderPath("Startup")) "Keygate.lnk"
$ProgramsLink = Join-Path ([Environment]::GetFolderPath("Programs")) "Keygate.lnk"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Stop-Keygate {
    $procs = Get-Process keygate-agent -ErrorAction SilentlyContinue
    if (-not $procs) { return }
    & taskkill /IM keygate-agent.exe 2>&1 | Out-Null
    for ($i = 0; $i -lt 10; $i++) {
        if (-not (Get-Process keygate-agent -ErrorAction SilentlyContinue)) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "keygate-agent.exe is still running. Choose Quit in its tray menu and run this again."
}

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

function Set-Shortcuts([string]$Target, [string]$PipeName) {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($link in @($StartupLink, $ProgramsLink)) {
        if (Test-Path $link) { Remove-Item -Force $link }
        $s = $shell.CreateShortcut($link)
        $s.TargetPath = $Target
        $s.Arguments = "run --pipe $PipeName"
        $s.Description = "Keygate SSH agent"
        $s.Save()
    }
}

if ($Uninstall) {
    Stop-Keygate
    foreach ($link in @($StartupLink, $ProgramsLink)) {
        if (Test-Path $link) { Remove-Item -Force $link }
    }
    if (Test-Path $InstallDir) {
        if (-not (Test-Admin)) {
            $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Uninstall -InstallDir `"$InstallDir`""
            $p = Start-Process -Wait -PassThru -Verb RunAs powershell.exe -ArgumentList $arg
            exit $p.ExitCode
        }
        Remove-Item -Recurse -Force $InstallDir
    }
    Write-Host "Keygate removed. Keys in %LOCALAPPDATA%\keygate were left untouched."
    exit 0
}

$staging = Join-Path ([IO.Path]::GetTempPath()) ("keygate-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $staging | Out-Null

try {
    if ($FromDir) {
        $src = (Resolve-Path $FromDir).Path
        foreach ($f in $Files) {
            Copy-Item (Join-Path $src $f) (Join-Path $staging $f)
        }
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
        foreach ($f in $Files) {
            if (-not $checksums.ContainsKey($f)) { throw "SHA256SUMS.txt does not list $f" }
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$f" -OutFile (Join-Path $staging $f)
        }
    }

    # Read once into memory and verify hashes before installing.
    $payload = @{}
    $expected = @{}
    foreach ($f in $Files) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $staging $f))
        $actual = Get-Sha256Hex $bytes
        if ($checksums -and $checksums[$f] -ne $actual) {
            throw "SHA-256 mismatch for $f (expected $($checksums[$f]), got $actual)"
        }
        $payload[$f] = $bytes
        $expected[$f] = $actual
    }

    $already = $true
    foreach ($f in $Files) {
        $dest = Join-Path $InstallDir $f
        if (-not (Test-Path $dest) -or (Get-Sha256Hex ([IO.File]::ReadAllBytes($dest))) -ne $expected[$f]) {
            $already = $false
        }
    }
    if ($already) {
        Write-Host "Keygate is already up to date in $InstallDir."
    } else {
        Stop-Keygate
        $backup = Join-Path $staging "previous"
        if (Test-Path $InstallDir) {
            New-Item -ItemType Directory -Force $backup | Out-Null
            foreach ($f in $Files) {
                $existing = Join-Path $InstallDir $f
                if (Test-Path $existing) { Copy-Item $existing (Join-Path $backup $f) }
            }
        }

        if (Test-Admin) {
            New-Item -ItemType Directory -Force $InstallDir | Out-Null
            foreach ($f in $Files) {
                [IO.File]::WriteAllBytes((Join-Path $InstallDir $f), $payload[$f])
            }
        } else {
            $escDir = $InstallDir.Replace("'", "''")
            $escStage = $staging.Replace("'", "''")
            $elevated = "`$ErrorActionPreference='Stop'; New-Item -ItemType Directory -Force '$escDir' | Out-Null; "
            foreach ($f in $Files) {
                $h = $expected[$f]
                $elevated += "`$b=[IO.File]::ReadAllBytes('$escStage\\$f'); `$h=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(`$b))).Replace('-','').ToLowerInvariant(); if(`$h -ne '$h'){ exit 3 }; [IO.File]::WriteAllBytes('$escDir\\$f', `$b); "
            }
            $elevated += "exit 0"
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($elevated))
            Write-Host "Requesting administrator permission to install into $InstallDir ..."
            $p = Start-Process -Wait -PassThru -WindowStyle Hidden -Verb RunAs powershell.exe -ArgumentList "-NoProfile -EncodedCommand $encoded"
            if ($p.ExitCode -ne 0) { throw "Elevated install failed (exit code $($p.ExitCode))." }
        }
        Write-Host "Installed Keygate to $InstallDir."
    }

    $agent = Join-Path $InstallDir "keygate-agent.exe"
    Set-Shortcuts -Target $agent -PipeName $Pipe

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
            Write-Warning "Keygate did not stay running. Check Windows Security or start $agent manually."
        }
    }
} finally {
    Remove-Item -Recurse -Force $staging -ErrorAction SilentlyContinue
}
