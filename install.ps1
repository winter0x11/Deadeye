# install.ps1 - Automated one-line installer for Deadeye (Windows x64)
# Usage:
#   powershell -ep bypass -c "irm https://raw.githubusercontent.com/Winter0x11/Deadeye/main/install.ps1 | iex"

[CmdletBinding()]
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Deadeye",
    [string]$SourceExe = "",
    [string]$Version = "",
    [switch]$NoLaunch
)

$ErrorActionPreference = 'Stop'

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   Deadeye - Memory Triage Scanner & Hex Viewer           " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Stop running Deadeye instance for clean update
Get-Process -Name "deadeye" -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "[*] Stopping running Deadeye instance (PID $($_.Id)) for update..." -ForegroundColor Yellow
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
}

if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$ExePath = Join-Path $InstallDir "Deadeye.exe"

# --- Helper: parse a version string like "1.1.0" or "v1.1.0" into a [System.Version] ---
function Parse-SemVer([string]$raw) {
    $clean = $raw -replace '^v', '' -replace '[^0-9.]', ''
    try { return [System.Version]$clean } catch { return $null }
}

$RepoOwner = "Winter0x11"
$RepoName  = "Deadeye"

# Ensure TLS 1.2+ is active
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# 2. Detect currently installed version (if any)
$InstalledVersion = $null
if (Test-Path $ExePath) {
    try {
        $vi = (Get-Item $ExePath).VersionInfo
        $verStr = if ($vi.ProductVersion) { $vi.ProductVersion } else { $vi.FileVersion }
        $InstalledVersion = Parse-SemVer $verStr
        if ($InstalledVersion) {
            Write-Host "[*] Installed version: $InstalledVersion" -ForegroundColor Cyan
        }
    } catch {}
}

# 3. If -SourceExe was explicitly provided, use it unconditionally (developer override)
if ($SourceExe -and (Test-Path $SourceExe)) {
    Write-Host "[+] Installing from specified source: $SourceExe" -ForegroundColor Green
    Copy-Item -Path $SourceExe -Destination $ExePath -Force
}
else {
    # 4. Query GitHub for the latest release
    $DownloadUrl   = $null
    $LatestTag     = $null
    $LatestVersion = $null

    if ($Version) {
        # User pinned a specific version
        $tagToUse = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
        $DownloadUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/$tagToUse/Deadeye-$tagToUse-windows-x64.zip"
        $LatestVersion = Parse-SemVer $tagToUse
        Write-Host "[*] Targeting specified release version: $tagToUse" -ForegroundColor Yellow
    } else {
        Write-Host "[*] Checking GitHub for latest Deadeye release..." -ForegroundColor Yellow

        try {
            $Releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoOwner/$RepoName/releases" -UseBasicParsing -TimeoutSec 15
            foreach ($rel in $Releases) {
                if ($rel.assets) {
                    $ZipAsset = $rel.assets | Where-Object { $_.name -like "*windows-x64*.zip" } | Select-Object -First 1
                    if ($ZipAsset) {
                        $DownloadUrl = $ZipAsset.browser_download_url
                        $LatestTag = $rel.tag_name
                        $LatestVersion = Parse-SemVer $LatestTag
                        Write-Host "[+] Latest release: $LatestTag ($($ZipAsset.name))" -ForegroundColor Green
                        break
                    }
                }
            }
        } catch {
            Write-Host "[!] Could not query GitHub releases API: $_" -ForegroundColor DarkGray
        }

        if (-not $DownloadUrl) {
            # Fallback: /releases/latest redirect header (rate-limit safe)
            try {
                $Req = [System.Net.HttpWebRequest]::Create("https://github.com/$RepoOwner/$RepoName/releases/latest")
                $Req.AllowAutoRedirect = $false
                $Resp = $Req.GetResponse()
                $Location = $Resp.GetResponseHeader("Location")
                $Resp.Close()
                if ($Location -match "/tag/(v[0-9\.]+)") {
                    $LatestTag = $Matches[1]
                    $LatestVersion = Parse-SemVer $LatestTag
                    $DownloadUrl = "https://github.com/$RepoOwner/$RepoName/releases/download/$LatestTag/Deadeye-$LatestTag-windows-x64.zip"
                    Write-Host "[+] Resolved latest release via redirect: $LatestTag" -ForegroundColor Green
                }
            } catch {
                Write-Host "[!] Could not resolve latest release via redirect: $_" -ForegroundColor DarkGray
            }
        }
    }

    # 5. Decide: download from GitHub, fall back to local build, or skip (already up-to-date)
    $NeedDownload = $false

    if ($DownloadUrl) {
        if ($InstalledVersion -and $LatestVersion -and ($InstalledVersion -ge $LatestVersion)) {
            Write-Host "[=] Deadeye is already up-to-date (installed $InstalledVersion >= latest $LatestVersion)" -ForegroundColor Green
        } else {
            if ($InstalledVersion -and $LatestVersion) {
                Write-Host "[*] Update available: $InstalledVersion -> $LatestVersion" -ForegroundColor Yellow
            }
            $NeedDownload = $true
        }
    } else {
        Write-Host "[!] GitHub unreachable - falling back to local build..." -ForegroundColor DarkGray
    }

    if ($NeedDownload) {
        $TempZip = Join-Path $env:TEMP "Deadeye-Setup.zip"
        if (Test-Path $TempZip) {
            Remove-Item $TempZip -Force -ErrorAction SilentlyContinue
        }

        Write-Host "[*] Downloading Deadeye $LatestTag..." -ForegroundColor Yellow
        try {
            Invoke-WebRequest -Uri $DownloadUrl -OutFile $TempZip -UseBasicParsing
        } catch {
            Write-Host "[X] Download failed from $($DownloadUrl): $_" -ForegroundColor Red
            Write-Host "[!] Falling back to local build..." -ForegroundColor DarkGray
            $NeedDownload = $false
        }

        if ($NeedDownload) {
            Write-Host "[*] Extracting binaries to $InstallDir..." -ForegroundColor Yellow
            Expand-Archive -Path $TempZip -DestinationPath $InstallDir -Force
            Remove-Item $TempZip -Force -ErrorAction SilentlyContinue
        }
    }

    # 6. Fallback to local build only if GitHub download was skipped/failed AND nothing is installed
    if (-not $NeedDownload -and -not (Test-Path $ExePath)) {
        $candidates = @(
            (Join-Path (Get-Location) "build\Deadeye.exe"),
            (Join-Path (Get-Location) "Deadeye.exe"),
            (Join-Path (Get-Location) "build\bin\Deadeye.exe"),
            (Join-Path (Get-Location) "build\Release\Deadeye.exe"),
            (Join-Path (Get-Location) "build\bin\Release\Deadeye.exe")
        )
        if ($PSScriptRoot) {
            $candidates += (Join-Path $PSScriptRoot "build\Deadeye.exe")
            $candidates += (Join-Path $PSScriptRoot "Deadeye.exe")
            $candidates += (Join-Path $PSScriptRoot "build\bin\Deadeye.exe")
            $candidates += (Join-Path $PSScriptRoot "build\Release\Deadeye.exe")
            $candidates += (Join-Path $PSScriptRoot "build\bin\Release\Deadeye.exe")
        }
        $LocalCandidate = $candidates | Where-Object { $_ -and (Test-Path $_) } | Get-Item | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
        if ($LocalCandidate) {
            Write-Host "[+] Installing from local build: $LocalCandidate" -ForegroundColor Green
            Copy-Item -Path $LocalCandidate -Destination $ExePath -Force
        } else {
            Write-Host "[X] No release found and no local build available." -ForegroundColor Red
            return
        }
    }
}

$ExePath = Join-Path $InstallDir "Deadeye.exe"
if (-not (Test-Path $ExePath)) {
    # Check lowercase fallback
    $legacyExe = Join-Path $InstallDir "deadeye.exe"
    if (Test-Path $legacyExe) {
        Copy-Item -Path $legacyExe -Destination $ExePath -Force
    } else {
        Write-Host "[X] Installation failed: Deadeye.exe not found in $InstallDir" -ForegroundColor Red
        return
    }
}

# 6. Add to user PATH if not already present
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstallDir*") {
    Write-Host "[*] Adding $InstallDir to user PATH..." -ForegroundColor Yellow
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    $env:Path = "$env:Path;$InstallDir"
}

# 7. Create Start Menu and Desktop shortcuts
try {
    $WshShell = New-Object -ComObject WScript.Shell
    $StartMenuPath = [Environment]::GetFolderPath("StartMenu")
    $ShortcutPath = Join-Path $StartMenuPath "Programs\Deadeye.lnk"
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $ExePath
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.IconLocation = "$ExePath,0"
    $Shortcut.Description = "Deadeye Windows Process Memory Triage Scanner & Hex Viewer"
    $Shortcut.Save()
    Write-Host "[+] Start Menu shortcut created: Deadeye" -ForegroundColor Green

    $DesktopPath = [Environment]::GetFolderPath("Desktop")
    if (Test-Path $DesktopPath) {
        $DesktopShortcutPath = Join-Path $DesktopPath "Deadeye.lnk"
        $DesktopShortcut = $WshShell.CreateShortcut($DesktopShortcutPath)
        $DesktopShortcut.TargetPath = $ExePath
        $DesktopShortcut.WorkingDirectory = $InstallDir
        $DesktopShortcut.IconLocation = "$ExePath,0"
        $DesktopShortcut.Description = "Deadeye Windows Process Memory Triage Scanner & Hex Viewer"
        $DesktopShortcut.Save()
        Write-Host "[+] Desktop shortcut created: Deadeye" -ForegroundColor Green
    }
} catch {
    # Non-fatal if shortcut creation fails
}

Write-Host ""
Write-Host "[SUCCESS] Deadeye installed successfully!" -ForegroundColor Green
Write-Host "Location: $ExePath" -ForegroundColor Cyan
Write-Host "You can now run 'deadeye' from any PowerShell or Command Prompt." -ForegroundColor Cyan
Write-Host ""

# 8. Launch Deadeye
if (-not $NoLaunch) {
    Write-Host "[*] Launching Deadeye..." -ForegroundColor Yellow
    Start-Process -FilePath $ExePath
}
