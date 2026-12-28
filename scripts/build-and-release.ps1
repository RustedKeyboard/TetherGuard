<#
.SYNOPSIS
    Builds TetherGuard release artifacts locally on Windows and uploads them to GitHub Releases.

.DESCRIPTION
    Orchestrates local cross-compilation for TetherGuard matching .github/workflows/build-release.yml:
      - Stage 1: Builds available unified guard-agent templates (Windows x64/ARM64, Linux x64/ARM64
                 via WSL2 Ubuntu when available, macOS ARM64 when MacOSX*.sdk / SDKROOT is configured).
      - Stage 2: Builds single-executable guard-server release artifacts for Windows x64/ARM64,
                 Linux x64/ARM64 (via cargo-zigbuild), and macOS ARM64 (via cargo-zigbuild with
                 MACOSX_DEPLOYMENT_TARGET=13.0 when Apple SDK is present, or skipped with warning).
      - Stage 3: Generates SHA256SUMS.txt and uploads assets with `gh release create` (or
                 `gh release upload --clobber` if the release tag already exists).

    Compatible with Windows PowerShell 5.1+ and PowerShell 7+.

.PARAMETER Version
    Release tag to build and publish (for example: v0.1.0 or v1.1.0).

.PARAMETER Repo
    Optional GitHub repository in OWNER/REPO format. Defaults to the current git remote.

.PARAMETER MacSdkRoot
    Optional path to a MacOSX*.sdk directory. Falls back to $env:SDKROOT.

.PARAMETER MacDeploymentTarget
    macOS deployment target passed via MACOSX_DEPLOYMENT_TARGET. Defaults to "13.0".

.PARAMETER SkipMacOS
    Explicitly skip macOS ARM64 builds (also auto-skipped with a warning when no Apple SDK is found).

.PARAMETER ForceMacOSServer
    Attempt to build tetherguard-server-macos-arm64 with cargo-zigbuild even when SDKROOT is absent
    (note: guard-agent-macos-arm64 still requires MacOSX.sdk frameworks and will be skipped).

.PARAMETER SkipWindowsArm64
    Skip Windows ARM64 (aarch64-pc-windows-msvc) builds.

.PARAMETER SkipLinux
    Skip Linux x64 and Linux ARM64 builds.

.PARAMETER IncludeAgentTemplates
    Also upload standalone guard-agent-* binaries alongside the single-exe server binaries.

.PARAMETER SkipUpload
    Build artifacts and SHA256SUMS.txt locally without running `gh release create/upload`.

.PARAMETER Draft
    Create the GitHub release as a draft (only applies when creating a new release).

.PARAMETER Prerelease
    Mark the GitHub release as a prerelease (only applies when creating a new release).

.PARAMETER DryRun
    Print every build and upload command without executing them.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-and-release.ps1 -Version v0.1.0 -SkipUpload

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-and-release.ps1 -Version v0.1.0 -Draft
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^v?\d+\.\d+\.\d+([\-+][0-9A-Za-z\.-]+)?$')]
    [string]$Version,

    [string]$Repo,

    [string]$MacSdkRoot = $env:SDKROOT,

    [string]$MacDeploymentTarget = '13.0',

    [switch]$SkipMacOS,

    [switch]$ForceMacOSServer,

    [switch]$SkipWindowsArm64,

    [switch]$SkipLinux,

    [switch]$IncludeAgentTemplates,

    [switch]$SkipUpload,

    [switch]$Draft,

    [switch]$Prerelease,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$DistRoot = Join-Path (Join-Path $RepoRoot 'dist') $Version
$TemplatesDir = Join-Path $DistRoot 'templates'
$AssetsDir = Join-Path $DistRoot 'release-assets'

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message)
    Write-Host "  [*] $Message" -ForegroundColor Gray
}

function Write-Ok {
    param([string]$Message)
    Write-Host "  [OK] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "  [WARN] $Message" -ForegroundColor Yellow
}

function Resolve-OriginGitHubRepo {
    $git = Find-Exe 'git.exe'
    if ($null -eq $git) { return $null }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $url = (& $git -C $RepoRoot remote get-url origin 2>$null | Select-Object -First 1)
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($url)) { return $null }
        $url = $url.Trim()
        if ($url -match 'github\.com[:/]([^/]+/[^/\.]+?)(?:\.git)?$') {
            return $Matches[1]
        }
        return $null
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Find-Exe {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd) { return $cmd.Source }
    return $null
}

function Convert-WindowsPathToWslPath {
    param([string]$WinPath)
    $resolved = (Resolve-Path -Path $WinPath).Path
    if ($resolved -match '^([A-Za-z]):\\(.*)$') {
        $drive = $Matches[1].ToLowerInvariant()
        $rest = $Matches[2] -replace '\\', '/'
        return "/mnt/$drive/$rest"
    }
    return ($resolved -replace '\\', '/')
}

function Get-WslUbuntuDistro {
    $wsl = Find-Exe 'wsl.exe'
    if ($null -eq $wsl) { return $null }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & $wsl -l -q 2>&1
        $code = $LASTEXITCODE
        if ($code -ne 0 -or $null -eq $raw) { return $null }
        foreach ($item in $raw) {
            $clean = ($item.ToString() -replace "`0", "").Trim()
            if ($clean -match 'not installed|no installed distributions|WSL_E_') { return $null }
            if ($clean -match '(?i)^ubuntu') { return $clean }
        }
        return $null
    } catch {
        return $null
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Invoke-Step {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [hashtable]$EnvVars = @{},
        [string]$WorkingDirectory = $RepoRoot
    )
    $argText = ($Arguments | ForEach-Object {
        if ($_ -match '\s') { '"{0}"' -f $_ } else { $_ }
    }) -join ' '

    if ($DryRun) {
        if ($EnvVars.Count -gt 0) {
            $envText = ($EnvVars.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' '
            Write-Host "  [DRY-RUN] ($envText) $FilePath $argText" -ForegroundColor DarkCyan
        } else {
            Write-Host "  [DRY-RUN] $FilePath $argText" -ForegroundColor DarkCyan
        }
        return 0
    }

    Write-Host "  [RUN] $FilePath $argText" -ForegroundColor DarkGray
    $savedEnv = @{}
    foreach ($entry in $EnvVars.GetEnumerator()) {
        $savedEnv[$entry.Key] = [Environment]::GetEnvironmentVariable($entry.Key, 'Process')
        [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
    }

    $prevLocation = Get-Location
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        Set-Location -Path $WorkingDirectory
        & $FilePath @Arguments
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
        return $code
    } finally {
        Set-Location -Path $prevLocation
        $ErrorActionPreference = $prevEap
        foreach ($key in $savedEnv.Keys) {
            [Environment]::SetEnvironmentVariable($key, $savedEnv[$key], 'Process')
        }
    }
}

function Test-ClangAvailable {
    if (($null -ne (Find-Exe 'clang.exe')) -or ($null -ne (Find-Exe 'clang-cl.exe'))) {
        return $true
    }
    $localLlvmBin = Join-Path $env:USERPROFILE 'tools\llvm\LLVM\bin'
    if (Test-Path (Join-Path $localLlvmBin 'clang.exe')) {
        $env:PATH = "$localLlvmBin;$env:PATH"
        return $true
    }
    return $false
}

function Test-DockerRunning {
    $docker = Find-Exe 'docker.exe'
    if ($null -eq $docker) { return $false }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Invoke-WslBashScript {
    param(
        [string]$Distro,
        [string]$ScriptBody
    )
    $lfBody = ($ScriptBody -replace "`r`n", "`n").TrimEnd("`n") + "`n"
    if ($DryRun) {
        Write-Host "  [DRY-RUN] wsl.exe -d $Distro -u root -- bash -s (build linux-x64 guard-agent)" -ForegroundColor DarkCyan
        return 0
    }
    Write-Host "  [RUN] wsl.exe -d $Distro -u root -- bash -s" -ForegroundColor DarkGray
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'wsl.exe'
    $psi.Arguments = "-d $Distro -u root -- bash -s"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $writer = New-Object System.IO.StreamWriter($proc.StandardInput.BaseStream, $utf8NoBom)
        $writer.Write($lfBody)
        $writer.Flush()
        $writer.Close()
        $proc.WaitForExit()
        return $proc.ExitCode
    } finally {
        $proc.Dispose()
    }
}

function Resolve-DefaultMacSdkRoot {
    param([string]$ExplicitPath)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        return $ExplicitPath
    }
    $searchDirs = @(
        (Join-Path $env:USERPROFILE 'sdks'),
        'C:\sdks'
    )
    foreach ($dir in $searchDirs) {
        if (Test-Path -Path $dir -PathType Container) {
            $found = Get-ChildItem -Path $dir -Directory -Filter 'MacOSX*.sdk' -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                Select-Object -First 1
            if ($null -ne $found) {
                return $found.FullName
            }
        }
    }
    return $null
}

function Test-MacSdkValid {
    param([string]$SdkPath)
    if ([string]::IsNullOrWhiteSpace($SdkPath)) { return $false }
    if (-not (Test-Path -Path $SdkPath -PathType Container)) { return $false }
    $sdkSettings = Join-Path $SdkPath 'SDKSettings.json'
    $frameworksDir = Join-Path $SdkPath 'System\Library\Frameworks'
    return (Test-Path $sdkSettings) -or (Test-Path $frameworksDir)
}

function Record-Result {
    param(
        [System.Collections.Generic.List[object]]$Results,
        [string]$Target,
        [string]$Crate,
        [string]$Status,
        [string]$ArtifactPath,
        [string]$Note
    )
    $Results.Add([pscustomobject]@{
        Target   = $Target
        Crate    = $Crate
        Status   = $Status
        Artifact = $ArtifactPath
        Note     = $Note
    })
}

# ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------
Write-Section "TetherGuard Local Release Builder ($Version)"
Write-Info "Repo root   : $RepoRoot"
Write-Info "Output root : $DistRoot"

$cargoExe = Find-Exe 'cargo.exe'
$zigExe = Find-Exe 'zig.exe'
$zigbuildExe = Find-Exe 'cargo-zigbuild.exe'
$ghExe = Find-Exe 'gh.exe'

if ($null -eq $cargoExe) {
    throw "cargo.exe not found on PATH."
}
if ((-not $SkipLinux -or -not $SkipMacOS) -and (($null -eq $zigExe) -or ($null -eq $zigbuildExe))) {
    Write-Warn "zig.exe or cargo-zigbuild.exe not found on PATH. Cross-compilation targets using Zig will be skipped."
}
if ((-not $SkipUpload) -and ($null -eq $ghExe)) {
    throw "gh.exe (GitHub CLI) not found on PATH. Install gh or pass -SkipUpload."
}

if ([string]::IsNullOrWhiteSpace($Repo)) {
    $Repo = Resolve-OriginGitHubRepo
}
if (-not [string]::IsNullOrWhiteSpace($Repo)) {
    Write-Info "GitHub repo : $Repo"
}

$runningBins = @(Get-Process -Name 'guard-server', 'guard-agent' -ErrorAction SilentlyContinue)
if ($runningBins.Count -gt 0) {
    Write-Warn "Running guard-server/guard-agent process(es) detected. Stop them before rebuilding Windows binaries if cargo reports file-lock errors."
}

if (-not $DryRun) {
    New-Item -ItemType Directory -Force -Path $TemplatesDir | Out-Null
    New-Item -ItemType Directory -Force -Path $AssetsDir | Out-Null
}

$wslUbuntu = Get-WslUbuntuDistro
$dockerReady = Test-DockerRunning
$hasClang = Test-ClangAvailable
$MacSdkRoot = Resolve-DefaultMacSdkRoot -ExplicitPath $MacSdkRoot
$hasMacSdk = (-not $SkipMacOS) -and (Test-MacSdkValid -SdkPath $MacSdkRoot)
if ($hasMacSdk) {
    Write-Info "macOS SDK   : $MacSdkRoot"
}
$hasZigbuild = ($null -ne $zigExe) -and ($null -ne $zigbuildExe)

$results = New-Object System.Collections.Generic.List[object]
$templateEnv = @{}

# ---------------------------------------------------------------------------
# Stage 1: Build unified guard-agent templates
# ---------------------------------------------------------------------------
Write-Section "Stage 1: Build Unified guard-agent Templates"

# 1a. Windows x64 guard-agent
$rc = Invoke-Step -FilePath $cargoExe -Arguments @('build', '--release', '-p', 'guard-agent')
if ($rc -eq 0) {
    $src = Join-Path $RepoRoot 'target\release\guard-agent.exe'
    $dst = Join-Path $TemplatesDir 'guard-agent-windows-x64.exe'
    if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
    $templateEnv['GUARD_AGENT_TEMPLATE_WINDOWS_X64'] = $dst
    Write-Ok "windows-x64 guard-agent -> $dst"
    Record-Result $results 'x86_64-pc-windows-msvc' 'guard-agent' 'BUILT' $dst 'native MSVC'
} else {
    throw "Windows x64 guard-agent build failed (exit code $rc)."
}

# 1b. Windows ARM64 guard-agent
if ($SkipWindowsArm64) {
    Write-Warn "Skipping windows-arm64 guard-agent (-SkipWindowsArm64)."
    Record-Result $results 'aarch64-pc-windows-msvc' 'guard-agent' 'SKIPPED' '-' '-SkipWindowsArm64'
} elseif (-not $hasClang) {
    Write-Warn "Skipping windows-arm64 guard-agent: clang/clang-cl not found on PATH (required by ring for aarch64-pc-windows-msvc). Install LLVM or VS C++ Clang tools."
    Record-Result $results 'aarch64-pc-windows-msvc' 'guard-agent' 'SKIPPED' '-' 'missing clang for ring'
} else {
    $rc = Invoke-Step -FilePath $cargoExe -Arguments @('build', '--release', '--target', 'aarch64-pc-windows-msvc', '-p', 'guard-agent')
    if ($rc -eq 0) {
        $src = Join-Path $RepoRoot 'target\aarch64-pc-windows-msvc\release\guard-agent.exe'
        $dst = Join-Path $TemplatesDir 'guard-agent-windows-arm64.exe'
        if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
        $templateEnv['GUARD_AGENT_TEMPLATE_WINDOWS_ARM64'] = $dst
        Write-Ok "windows-arm64 guard-agent -> $dst"
        Record-Result $results 'aarch64-pc-windows-msvc' 'guard-agent' 'BUILT' $dst 'MSVC ARM64 + clang'
    } else {
        Write-Warn "windows-arm64 guard-agent failed (exit code $rc); continuing."
        Record-Result $results 'aarch64-pc-windows-msvc' 'guard-agent' 'FAILED' '-' "exit code $rc"
    }
}

# 1c. Linux x64 & ARM64 guard-agent (requires Linux desktop dev libraries via WSL2 Ubuntu / Docker)
if ($SkipLinux) {
    Write-Warn "Skipping linux-x64 & linux-arm64 guard-agent (-SkipLinux)."
    Record-Result $results 'x86_64-unknown-linux-gnu' 'guard-agent' 'SKIPPED' '-' '-SkipLinux'
    Record-Result $results 'aarch64-unknown-linux-gnu' 'guard-agent' 'SKIPPED' '-' '-SkipLinux'
} else {
    if ($null -ne $wslUbuntu) {
        $wslRepo = Convert-WindowsPathToWslPath -WinPath $RepoRoot
        $wslScript = @"
set -euo pipefail
export PATH="`$HOME/.cargo/bin:`$PATH"
export CARGO_TARGET_DIR="`$HOME/tetherguard-target"
cd "$wslRepo"
cargo build --release --target x86_64-unknown-linux-gnu -p guard-agent
mkdir -p "$wslRepo/target/x86_64-unknown-linux-gnu/release"
cp "`$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/guard-agent" "$wslRepo/target/x86_64-unknown-linux-gnu/release/guard-agent"
"@
        $rc = Invoke-WslBashScript -Distro $wslUbuntu -ScriptBody $wslScript
        if ($rc -eq 0) {
            $src = Join-Path $RepoRoot 'target\x86_64-unknown-linux-gnu\release\guard-agent'
            $dst = Join-Path $TemplatesDir 'guard-agent-linux-x64'
            if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
            $templateEnv['GUARD_AGENT_TEMPLATE_LINUX_X64'] = $dst
            Write-Ok "linux-x64 guard-agent -> $dst"
            Record-Result $results 'x86_64-unknown-linux-gnu' 'guard-agent' 'BUILT' $dst "WSL2 ($wslUbuntu)"
        } else {
            Write-Warn "WSL2 linux-x64 guard-agent build failed (exit code $rc). Run scripts/setup-linux-toolchain.sh inside $wslUbuntu."
            Record-Result $results 'x86_64-unknown-linux-gnu' 'guard-agent' 'FAILED' '-' "WSL2 exit code $rc"
        }
    } else {
        Write-Warn "Skipping linux-x64 guard-agent: requires Linux desktop dev headers (wayland-sys/xcap/pipewire) via WSL2 Ubuntu-24.04 or Docker."
        Record-Result $results 'x86_64-unknown-linux-gnu' 'guard-agent' 'SKIPPED' '-' 'needs WSL2 Ubuntu or Linux sysroot'
    }

    if ($dockerReady) {
        $dockerExe = Find-Exe 'docker.exe'
        $arm64Image = 'tetherguard-linux-arm64-builder:ubuntu24.04'
        $hasImage = $false
        if (-not $DryRun) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                & $dockerExe image inspect $arm64Image 2>$null | Out-Null
                $hasImage = ($LASTEXITCODE -eq 0)
            } finally {
                $ErrorActionPreference = $prevEap
            }
        } else {
            $hasImage = $true
        }

        if (-not $hasImage) {
            Write-Info "Building cached Docker ARM64 builder image '$arm64Image' (one-time setup)..."
            $dockerCtx = Join-Path $env:TEMP 'tetherguard-arm64-builder-ctx'
            New-Item -ItemType Directory -Force -Path $dockerCtx | Out-Null
            $dockerfileText = @'
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git pkg-config build-essential nasm \
    clang llvm libclang-dev \
    libxcb1-dev libxcb-randr0-dev libxcb-shm0-dev \
    libdbus-1-dev libxdo-dev libxkbcommon-dev \
    libpipewire-0.3-dev libwayland-dev libgbm-dev libdrm-dev \
    libegl-dev libgl-dev libgles-dev \
    && rm -rf /var/lib/apt/lists/*
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
ENV PATH="/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
WORKDIR /workspace
'@
            [System.IO.File]::WriteAllText((Join-Path $dockerCtx 'Dockerfile'), ($dockerfileText -replace "`r`n", "`n"))
            $imgRc = Invoke-Step -FilePath $dockerExe -Arguments @('build', '--platform', 'linux/arm64', '-t', $arm64Image, $dockerCtx)
            if ($imgRc -eq 0) { $hasImage = $true }
        }

        if ($hasImage) {
            $arm64Cmd = 'set -euo pipefail; cargo build --release --target aarch64-unknown-linux-gnu -p guard-agent; mkdir -p /workspace/target/aarch64-unknown-linux-gnu/release; cp /cargo-target/aarch64-unknown-linux-gnu/release/guard-agent /workspace/target/aarch64-unknown-linux-gnu/release/guard-agent'
            $rc = Invoke-Step -FilePath $dockerExe -Arguments @(
                'run', '--rm', '--platform', 'linux/arm64',
                '-v', "${RepoRoot}:/workspace",
                '-v', 'tetherguard-arm64-cargo:/root/.cargo/registry',
                '-v', 'tetherguard-arm64-target:/cargo-target',
                '-e', 'CARGO_TARGET_DIR=/cargo-target',
                $arm64Image,
                '/bin/bash', '-c', $arm64Cmd
            )
            if ($rc -eq 0) {
                $src = Join-Path $RepoRoot 'target\aarch64-unknown-linux-gnu\release\guard-agent'
                $dst = Join-Path $TemplatesDir 'guard-agent-linux-arm64'
                if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
                $templateEnv['GUARD_AGENT_TEMPLATE_LINUX_ARM64'] = $dst
                Write-Ok "linux-arm64 guard-agent -> $dst"
                Record-Result $results 'aarch64-unknown-linux-gnu' 'guard-agent' 'BUILT' $dst 'Docker Buildx/QEMU'
            } else {
                Write-Warn "Docker linux-arm64 guard-agent build failed (exit code $rc)."
                Record-Result $results 'aarch64-unknown-linux-gnu' 'guard-agent' 'FAILED' '-' "Docker exit code $rc"
            }
        } else {
            Write-Warn "Failed to build Docker ARM64 builder image; skipping linux-arm64 guard-agent."
            Record-Result $results 'aarch64-unknown-linux-gnu' 'guard-agent' 'FAILED' '-' 'Docker image build failed'
        }
    } else {
        Write-Warn "Skipping linux-arm64 guard-agent: requires Docker Desktop running (or an ARM64 Linux desktop sysroot)."
        Record-Result $results 'aarch64-unknown-linux-gnu' 'guard-agent' 'SKIPPED' '-' 'Docker not running'
    }
}

# 1d. macOS ARM64 guard-agent (requires Apple MacOSX*.sdk frameworks + libobjc)
if ($SkipMacOS) {
    Write-Warn "Skipping macos-arm64 guard-agent (-SkipMacOS)."
    Record-Result $results 'aarch64-apple-darwin' 'guard-agent' 'SKIPPED' '-' '-SkipMacOS'
} elseif (-not $hasMacSdk) {
    Write-Warn "Skipping macos-arm64 guard-agent: MacOSX*.sdk not found (set -MacSdkRoot or `$env:SDKROOT). Required for libobjc and Apple frameworks (ScreenCaptureKit, CoreGraphics, AppKit, Foundation, etc.)."
    Record-Result $results 'aarch64-apple-darwin' 'guard-agent' 'SKIPPED' '-' 'missing MacOSX.sdk (SDKROOT)'
} elseif (-not $hasZigbuild) {
    Write-Warn "Skipping macos-arm64 guard-agent: cargo-zigbuild / zig not found."
    Record-Result $results 'aarch64-apple-darwin' 'guard-agent' 'SKIPPED' '-' 'missing cargo-zigbuild'
} else {
    $macEnv = @{
        'MACOSX_DEPLOYMENT_TARGET' = $MacDeploymentTarget
        'SDKROOT'                  = $MacSdkRoot
    }
    $rc = Invoke-Step -FilePath $cargoExe -Arguments @('zigbuild', '--release', '--target', 'aarch64-apple-darwin', '-p', 'guard-agent') -EnvVars $macEnv
    if ($rc -eq 0) {
        $src = Join-Path $RepoRoot 'target\aarch64-apple-darwin\release\guard-agent'
        $dst = Join-Path $TemplatesDir 'guard-agent-macos-arm64'
        if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
        $templateEnv['GUARD_AGENT_TEMPLATE_MACOS_ARM64'] = $dst
        Write-Ok "macos-arm64 guard-agent -> $dst"
        Record-Result $results 'aarch64-apple-darwin' 'guard-agent' 'BUILT' $dst "cargo-zigbuild + SDKROOT"
    } else {
        Write-Warn "macos-arm64 guard-agent failed (exit code $rc); check SDKROOT / osxcross configuration."
        Record-Result $results 'aarch64-apple-darwin' 'guard-agent' 'FAILED' '-' "exit code $rc"
    }
}

# ---------------------------------------------------------------------------
# Stage 2: Build single-exe guard-server release artifacts
# ---------------------------------------------------------------------------
Write-Section "Stage 2: Build Single-Exe guard-server Release Artifacts"

$serverBaseEnv = @{}
foreach ($kv in $templateEnv.GetEnumerator()) {
    $serverBaseEnv[$kv.Key] = $kv.Value
}
# Prevent guard-server/build.rs from spawning a host-target nested cargo build when
# cross-compiling for a target whose agent template was skipped.
$serverBaseEnv['GUARD_SKIP_EMBED_AGENT'] = '1'

# 2a. Windows x64 guard-server
$rc = Invoke-Step -FilePath $cargoExe -Arguments @('build', '--release', '-p', 'guard-server') -EnvVars $serverBaseEnv
if ($rc -eq 0) {
    $src = Join-Path $RepoRoot 'target\release\guard-server.exe'
    $dst = Join-Path $AssetsDir 'tetherguard-server-windows-x64.exe'
    if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
    Write-Ok "windows-x64 guard-server -> $dst"
    Record-Result $results 'x86_64-pc-windows-msvc' 'guard-server' 'BUILT' $dst 'native MSVC'
} else {
    throw "Windows x64 guard-server build failed (exit code $rc)."
}

# 2b. Windows ARM64 guard-server
if ($SkipWindowsArm64) {
    Write-Warn "Skipping windows-arm64 guard-server (-SkipWindowsArm64)."
    Record-Result $results 'aarch64-pc-windows-msvc' 'guard-server' 'SKIPPED' '-' '-SkipWindowsArm64'
} elseif (-not $hasClang) {
    Write-Warn "Skipping windows-arm64 guard-server: clang/clang-cl not found on PATH (required by ring)."
    Record-Result $results 'aarch64-pc-windows-msvc' 'guard-server' 'SKIPPED' '-' 'missing clang for ring'
} else {
    $rc = Invoke-Step -FilePath $cargoExe -Arguments @('build', '--release', '--target', 'aarch64-pc-windows-msvc', '-p', 'guard-server') -EnvVars $serverBaseEnv
    if ($rc -eq 0) {
        $src = Join-Path $RepoRoot 'target\aarch64-pc-windows-msvc\release\guard-server.exe'
        $dst = Join-Path $AssetsDir 'tetherguard-server-windows-arm64.exe'
        if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
        Write-Ok "windows-arm64 guard-server -> $dst"
        Record-Result $results 'aarch64-pc-windows-msvc' 'guard-server' 'BUILT' $dst 'MSVC ARM64 + clang'
    } else {
        Write-Warn "windows-arm64 guard-server failed (exit code $rc)."
        Record-Result $results 'aarch64-pc-windows-msvc' 'guard-server' 'FAILED' '-' "exit code $rc"
    }
}

# 2c. Linux x64 & ARM64 guard-server (cargo-zigbuild)
if ($SkipLinux) {
    Write-Warn "Skipping linux-x64 & linux-arm64 guard-server (-SkipLinux)."
    Record-Result $results 'x86_64-unknown-linux-gnu' 'guard-server' 'SKIPPED' '-' '-SkipLinux'
    Record-Result $results 'aarch64-unknown-linux-gnu' 'guard-server' 'SKIPPED' '-' '-SkipLinux'
} elseif (-not $hasZigbuild) {
    Write-Warn "Skipping linux-x64 & linux-arm64 guard-server: cargo-zigbuild / zig not found."
    Record-Result $results 'x86_64-unknown-linux-gnu' 'guard-server' 'SKIPPED' '-' 'missing cargo-zigbuild'
    Record-Result $results 'aarch64-unknown-linux-gnu' 'guard-server' 'SKIPPED' '-' 'missing cargo-zigbuild'
} else {
    foreach ($linuxTarget in @(
        @{ Triple = 'x86_64-unknown-linux-gnu';  Asset = 'tetherguard-server-linux-x64' },
        @{ Triple = 'aarch64-unknown-linux-gnu'; Asset = 'tetherguard-server-linux-arm64' }
    )) {
        $rc = Invoke-Step -FilePath $cargoExe -Arguments @('zigbuild', '--release', '--target', $linuxTarget.Triple, '-p', 'guard-server') -EnvVars $serverBaseEnv
        if ($rc -eq 0) {
            $src = Join-Path $RepoRoot ("target\{0}\release\guard-server" -f $linuxTarget.Triple)
            $dst = Join-Path $AssetsDir $linuxTarget.Asset
            if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
            Write-Ok "$($linuxTarget.Triple) guard-server -> $dst"
            Record-Result $results $linuxTarget.Triple 'guard-server' 'BUILT' $dst 'cargo-zigbuild'
        } else {
            Write-Warn "$($linuxTarget.Triple) guard-server failed (exit code $rc)."
            Record-Result $results $linuxTarget.Triple 'guard-server' 'FAILED' '-' "exit code $rc"
        }
    }
}

# 2d. macOS ARM64 guard-server
if ($SkipMacOS) {
    Write-Warn "Skipping macos-arm64 guard-server (-SkipMacOS)."
    Record-Result $results 'aarch64-apple-darwin' 'guard-server' 'SKIPPED' '-' '-SkipMacOS'
} elseif ((-not $hasMacSdk) -and (-not $ForceMacOSServer)) {
    Write-Warn "Skipping macos-arm64 guard-server: MacOSX*.sdk not found (set -MacSdkRoot / `$env:SDKROOT, or pass -ForceMacOSServer to link guard-server using Zig stubs without Apple SDK metadata)."
    Record-Result $results 'aarch64-apple-darwin' 'guard-server' 'SKIPPED' '-' 'missing MacOSX.sdk (use -ForceMacOSServer to override)'
} elseif (-not $hasZigbuild) {
    Write-Warn "Skipping macos-arm64 guard-server: cargo-zigbuild / zig not found."
    Record-Result $results 'aarch64-apple-darwin' 'guard-server' 'SKIPPED' '-' 'missing cargo-zigbuild'
} else {
    $macServerEnv = @{}
    foreach ($kv in $serverBaseEnv.GetEnumerator()) { $macServerEnv[$kv.Key] = $kv.Value }
    $macServerEnv['MACOSX_DEPLOYMENT_TARGET'] = $MacDeploymentTarget
    if ($hasMacSdk) {
        $macServerEnv['SDKROOT'] = $MacSdkRoot
    }
    $rc = Invoke-Step -FilePath $cargoExe -Arguments @('zigbuild', '--release', '--target', 'aarch64-apple-darwin', '-p', 'guard-server') -EnvVars $macServerEnv
    if ($rc -eq 0) {
        $src = Join-Path $RepoRoot 'target\aarch64-apple-darwin\release\guard-server'
        $dst = Join-Path $AssetsDir 'tetherguard-server-macos-arm64'
        if (-not $DryRun) { Copy-Item -Path $src -Destination $dst -Force }
        $note = if ($hasMacSdk) { 'cargo-zigbuild + SDKROOT' } else { 'cargo-zigbuild (no SDKROOT)' }
        Write-Ok "macos-arm64 guard-server -> $dst"
        Record-Result $results 'aarch64-apple-darwin' 'guard-server' 'BUILT' $dst $note
    } else {
        Write-Warn "macos-arm64 guard-server failed (exit code $rc)."
        Record-Result $results 'aarch64-apple-darwin' 'guard-server' 'FAILED' '-' "exit code $rc"
    }
}

if ($IncludeAgentTemplates -and (-not $DryRun)) {
    Get-ChildItem -Path $TemplatesDir -File -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -Path $_.FullName -Destination (Join-Path $AssetsDir $_.Name) -Force
    }
}

# ---------------------------------------------------------------------------
# Stage 3: Generate SHA256SUMS.txt & Upload via gh CLI
# ---------------------------------------------------------------------------
Write-Section "Stage 3: Checksums & GitHub Release Upload"

$shaFile = Join-Path $AssetsDir 'SHA256SUMS.txt'
$uploadFiles = @()

if ($DryRun) {
    Write-Host "  [DRY-RUN] Generate $shaFile for all files in $AssetsDir" -ForegroundColor DarkCyan
    $uploadFiles = @((Join-Path $AssetsDir '*'))
} else {
    $assetFiles = @(Get-ChildItem -Path $AssetsDir -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Sort-Object Name)
    if ($assetFiles.Count -eq 0) {
        throw "No release artifacts were produced in $AssetsDir."
    }
    $checksumLines = @()
    foreach ($f in $assetFiles) {
        $hash = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $checksumLines += ("{0}  {1}" -f $hash, $f.Name)
    }
    Set-Content -Path $shaFile -Value ($checksumLines -join "`n") -Encoding ASCII
    Write-Ok "Generated $shaFile ($($assetFiles.Count) asset(s))"
    $uploadFiles = @($assetFiles | ForEach-Object { $_.FullName }) + @($shaFile)
}

if ($SkipUpload) {
    Write-Info "Skipping GitHub Release upload (-SkipUpload). Artifacts are ready in: $AssetsDir"
} else {
    $repoArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($Repo)) {
        $repoArgs = @('--repo', $Repo)
    }

    $viewRc = Invoke-Step -FilePath $ghExe -Arguments (@('release', 'view', $Version) + $repoArgs)
    if ($viewRc -eq 0) {
        Write-Info "Release '$Version' already exists; uploading assets with --clobber..."
        $uploadArgs = @('release', 'upload', $Version) + $uploadFiles + @('--clobber') + $repoArgs
        $rc = Invoke-Step -FilePath $ghExe -Arguments $uploadArgs
        if ($rc -ne 0) {
            throw "gh release upload failed with exit code $rc."
        }
        Write-Ok "Uploaded assets to existing release '$Version'."
    } else {
        Write-Info "Release '$Version' does not exist yet; creating new GitHub Release..."
        $createArgs = @('release', 'create', $Version) + $uploadFiles + @(
            '--title', "TetherGuard $Version",
            '--generate-notes'
        )
        if ($Draft) { $createArgs += '--draft' }
        if ($Prerelease) { $createArgs += '--prerelease' }
        if ((-not $Draft) -and (-not $Prerelease)) { $createArgs += '--latest' }
        $createArgs += $repoArgs

        $rc = Invoke-Step -FilePath $ghExe -Arguments $createArgs
        if ($rc -ne 0) {
            throw "gh release create failed with exit code $rc."
        }
        Write-Ok "Created GitHub Release '$Version'."
    }
}

Write-Section "Build Summary ($Version)"
$results | Format-Table -AutoSize Target, Crate, Status, Note
