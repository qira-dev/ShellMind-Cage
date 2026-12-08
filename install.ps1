# ShellMind Cage (smc) — Tag-Pinned, SHA256-Verified Installer (Windows x86_64)
# Usage:
#   irm https://raw.githubusercontent.com/qira-dev/ShellMind-Cage/main/install.ps1 | iex
#   $env:SMC_VERSION = "v3.0.0"; irm https://raw.githubusercontent.com/qira-dev/ShellMind-Cage/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "qira-dev/ShellMind-Cage"
$Version = if ($env:SMC_VERSION) { $env:SMC_VERSION } else { "v3.0.0" }
$InstallDir = if ($env:SMC_INSTALL_DIR) { $env:SMC_INSTALL_DIR } else { Join-Path $HOME ".local\bin" }
$Asset = "smc-windows-x86_64.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("smc-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Asset
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading ShellMind Cage $Version ($Asset)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedLine = (Get-Content $SumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($Asset))$" }) | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Could not find checksum for $Asset in SHA256SUMS.txt"
    }
    $ExpectedSha = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    $ActualSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($ExpectedSha -ne $ActualSha) {
        throw "SHA256 mismatch for $Asset! Expected $ExpectedSha, got $ActualSha"
    }
    Write-Host "SHA256 verified: $ActualSha"

    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $TmpDir "smc.exe") -Destination (Join-Path $InstallDir "smc.exe") -Force
    Copy-Item -Path (Join-Path $TmpDir "smc.exe") -Destination (Join-Path $InstallDir "shellmind-cage.exe") -Force

    Write-Host "Installed smc.exe -> $(Join-Path $InstallDir 'smc.exe')"
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$InstallDir*") {
        Write-Host "Add $InstallDir to your User PATH to run 'smc' from any terminal."
    }
    & (Join-Path $InstallDir "smc.exe") --version
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
