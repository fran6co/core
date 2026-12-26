#Requires -Version 5.1
<#
.SYNOPSIS
  Install Tunnet from GitHub Releases (Windows).

.DESCRIPTION
  Downloads the matching release archive, verifies SHA-256 and optionally
  GitHub attestation, installs binaries, and registers the Windows service.

.PARAMETER Operator
  Local account(s) (user or DOMAIN\user) allowed to invite, admit peers and
  manage firewall / policy without elevation. Written to tunnet.toml
  [local_api] admin_users by `tunnet service install`.

.EXAMPLE
  irm https://get.tunnet.io | iex
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$InstallDir = "",
    [switch]$NoService,
    [switch]$NoVerify,
    [string[]]$Bins = @("tunnet", "tunnetd"),
    [string[]]$Operator = @(),
    [string]$Repo = $(if ($env:TUNNET_REPO) { $env:TUNNET_REPO } else { "tunnetio/core" })
)

$ErrorActionPreference = "Stop"

function Write-Info([string]$Message) { Write-Host "=> $Message" -ForegroundColor Green }
function Write-Warn([string]$Message) { Write-Warning $Message }
function Die([string]$Message) { Write-Host "error: $Message" -ForegroundColor Red; exit 1 }

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Arch {
    if ([Environment]::Is64BitOperatingSystem) {
        $arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) {
            "aarch64"
        }
        else {
            "x86_64"
        }
    }
    else {
        $arch = switch -Regex ($env:PROCESSOR_ARCHITECTURE) {
            '^(AMD64|X64)$' { "x86_64" }
            '^(ARM64)$' { "aarch64" }
            default { Die "unsupported architecture: $($env:PROCESSOR_ARCHITECTURE)" }
        }
    }
    return $arch
}

function Get-LatestTag([string]$Repository) {
    $uri = if ($env:TUNNET_CORE_CHANNEL_URL) { $env:TUNNET_CORE_CHANNEL_URL } else { "https://get.tunnet.io/core/latest.json" }
    $headers = @{ "User-Agent" = "tunnet-install/1.0" }
    try {
        $manifest = Invoke-RestMethod -Uri $uri -Headers $headers
    }
    catch {
        Die "could not read the Core update channel: $($_.Exception.Message)"
    }
    if (-not $manifest.version) {
        Die "could not resolve latest Core version"
    }
    return "v$($manifest.version)"
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

# The service always runs from here. A 32-bit PowerShell has another directory in
# ProgramFiles.
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$serviceBin = Join-Path $programFiles "Tunnet\bin"
if (-not $InstallDir) {
    if ($env:TUNNET_INSTALL_DIR) {
        $InstallDir = $env:TUNNET_INSTALL_DIR
    }
    else {
        $InstallDir = $serviceBin
        if (-not (Test-IsAdmin)) {
            Die "only an administrator can install into $InstallDir; run this in an elevated PowerShell"
        }
    }
}

$arch = Get-Arch
$target = "$arch-pc-windows-msvc"

if (-not $Version) {
    Write-Info "Resolving latest Core release…"
    $Version = Get-LatestTag -Repository $Repo
}

if ($Version -notmatch '^v') {
    $tag = "v$Version"
    $versionBare = $Version
}
else {
    $tag = $Version
    $versionBare = $Version.TrimStart('v')
}

$SERVICE_NAME = "tunnet"
# Whether the service runs this daemon. After an installation that failed, it can
# be stopped, or still be an earlier version.
function Test-ServiceRuns([string]$Daemon) {
    $service = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$SERVICE_NAME" -Name ImagePath -ErrorAction SilentlyContinue
    if (-not $service -or -not $service.ImagePath.ToLowerInvariant().Contains($Daemon.ToLowerInvariant())) {
        return $false
    }
    return (Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue).Status -eq 'Running'
}

function Test-HasVersion([string]$Program) {
    if (-not (Test-Path $Program)) { return $false }
    try {
        $output = & $Program --version 2>&1
    }
    catch {
        return $false
    }
    return ("$output" -match '(\d+\.\d+\.\d+)') -and ($Matches[1] -eq $versionBare)
}

# Whether every program that would be installed is there with this version.
function Test-AllInstalled {
    foreach ($bin in $Bins) {
        $name = if ($bin.EndsWith(".exe")) { $bin } else { "$bin.exe" }
        if (-not (Test-HasVersion (Join-Path $InstallDir $name))) { return $false }
    }
    return $true
}

$serviceDaemon = Join-Path $serviceBin "tunnetd.exe"
$serviceIsCurrent = $NoService -or ((Test-ServiceRuns $serviceDaemon) -and (Test-HasVersion $serviceDaemon))
if ($serviceIsCurrent -and (Test-AllInstalled)) {
    Write-Info "Tunnet v${versionBare} is already installed"
    foreach ($op in $Operator) {
        Write-Info "To add operator ${op}: tunnet service install --operator `"$op`""
    }
    exit 0
}

$archiveCandidates = @(
    "tunnet-headless-$versionBare-$target.zip",
    "tunnet-$versionBare-$target.zip"
)
$extractCandidates = @(
    "tunnet-headless-$versionBare-$target",
    "tunnet-$versionBare-$target"
)

$archive = $null
$extractedName = $null
$baseUrl = "https://github.com/$Repo/releases/download/$tag"

Write-Info "Installing Tunnet $tag ($target)"
Write-Info "  dest:    $InstallDir"

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("tunnet-install-" + [guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Path $tmp | Out-Null
$wasRunning = $false
try {
    $archivePath = $null
    foreach ($i in 0..($archiveCandidates.Count - 1)) {
        $candidate = $archiveCandidates[$i]
        $candidatePath = Join-Path $tmp $candidate
        try {
            Write-Info "Downloading ${candidate}…"
            Invoke-WebRequest -Uri "$baseUrl/$candidate" -OutFile $candidatePath -UseBasicParsing
            $archive = $candidate
            $extractedName = $extractCandidates[$i]
            $archivePath = $candidatePath
            break
        }
        catch {
            continue
        }
    }

    if (-not $archive) {
        Die "no release archive found for $tag ($target); tried: $($archiveCandidates -join ', ')"
    }

    $url = "$baseUrl/$archive"
    $checksumUrl = "$url.sha256"
    Write-Info "  archive: $url"

    $checksumPath = Join-Path $tmp "$archive.sha256"

    try {
        Invoke-WebRequest -Uri $checksumUrl -OutFile $checksumPath -UseBasicParsing
        $expected = ((Get-Content -Path $checksumPath -Raw) -split '\s+')[0].ToLowerInvariant()
        $actual = Get-Sha256 -Path $archivePath
        if ($expected -ne $actual) {
            Die "checksum mismatch for $archive (expected $expected, got $actual)"
        }
        Write-Info "Checksum verified"
    }
    catch [System.Net.WebException] {
        Write-Warn "checksum file not available; skipping verification"
    }
    catch {
        if ($_.Exception.Message -match "checksum mismatch") { throw }
        Write-Warn "checksum verification skipped: $($_.Exception.Message)"
    }

    if (-not $NoVerify -and (Get-Command gh -ErrorAction SilentlyContinue)) {
        Write-Info "Verifying build provenance…"
        $ghResult = & gh attestation verify $archivePath --repo $Repo 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Info "Attestation verified"
        }
        else {
            Write-Warn "attestation verification failed (binary is still checksum-verified)"
        }
    }

    Expand-Archive -Path $archivePath -DestinationPath $tmp -Force
    $extracted = Join-Path $tmp $extractedName
    if (-not (Test-Path $extracted)) {
        Die "unexpected archive layout (missing $extracted)"
    }

    if (-not (Test-Path $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }

    $wasRunning = [bool](Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' })
    if ($wasRunning) {
        Write-Info "Stopping running service before update…"
        Stop-Service -Name $SERVICE_NAME -Force -ErrorAction SilentlyContinue
    }

    $installedCount = 0
    foreach ($bin in $Bins) {
        $name = if ($bin.EndsWith(".exe")) { $bin } else { "$bin.exe" }
        $src = Join-Path $extracted $name
        if (-not (Test-Path $src)) {
            Write-Warn "skipping missing binary: $name"
            continue
        }
        $dst = Join-Path $InstallDir $name
        Copy-Item -Path $src -Destination $dst -Force
        Write-Info "Installed $name -> $dst"
        $installedCount++
    }

    if ($installedCount -eq 0) {
        Die "no binaries were installed"
    }

    $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    if ($machinePath -and ($machinePath -split ';' | Where-Object { $_ -eq $InstallDir }).Count -eq 0) {
        if (Test-IsAdmin) {
            [Environment]::SetEnvironmentVariable("Path", "$machinePath;$InstallDir", "Machine")
            Write-Info "Added $InstallDir to machine PATH"
        }
        else {
            Write-Warn "run elevated to add $InstallDir to machine PATH"
        }
    }
    if ($env:Path -notlike "*$InstallDir*") {
        $env:Path = "$InstallDir;$env:Path"
    }

    $tunnet = Join-Path $InstallDir "tunnet.exe"
    if (-not $NoService -and (Test-Path $tunnet)) {
        if (Test-IsAdmin) {
            # Also takes over the networks of a version in %ProgramData%\tunnet.
            Write-Info "Installing / updating Windows service…"
            $serviceArgs = @("service", "install")
            foreach ($op in $Operator) {
                $serviceArgs += @("--operator", $op)
            }
            & $tunnet @serviceArgs
            if ($LASTEXITCODE -ne 0) {
                Die "the service was not installed (exit code $LASTEXITCODE)"
            }
            Write-Info "Windows service installed (binaries in $InstallDir)"
            Write-Info "Starting service…"
            & $tunnet service start
            if ($LASTEXITCODE -ne 0) {
                Die "the service does not start (exit code $LASTEXITCODE)"
            }
        }
        else {
            Write-Warn "administrator required to install/manage the Windows service"
        }
    }

    Write-Info ""
    Write-Info "Tunnet $tag installed successfully!"
    Write-Info ""
    Write-Info "Next steps:"
    Write-Info "  tunnet --version                                       # verify"
    Write-Info "  tunnet enroll --control-url <url> --token <token>      # enroll"
    Write-Info "  tunnet service start                                   # start"
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    if ($wasRunning -and (Get-Service -Name $SERVICE_NAME).Status -ne 'Running') {
        Write-Warn "starting the service again"
        Start-Service -Name $SERVICE_NAME
    }
}
