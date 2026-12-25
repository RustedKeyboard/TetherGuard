<#
.SYNOPSIS
    Installs or audits all cross-OS build toolchains required by TetherGuard on Windows.

.DESCRIPTION
    Idempotently checks and installs environments for building:
      - Windows x64   (VS 2022 MSVC x64 + Rust x86_64-pc-windows-msvc)
      - Windows ARM64 (VS 2022 MSVC ARM64 + Rust aarch64-pc-windows-msvc)
      - Linux x64 / ARM64 (WSL2 Ubuntu-24.04 via scripts/setup-linux-toolchain.sh + Docker Desktop Buildx/QEMU + Zig/cargo-zigbuild)
      - macOS ARM64 / x64 (Rust target triples prepared; explains Xcode/MacOSX.sdk requirements)
      - Android APK / AAB (JDK 17-21, Android SDK cmdline-tools/platform-tools/platforms;android-36/build-tools;35.0.0, optional release keystore)

    Compatible with Windows PowerShell 5.1+ and PowerShell 7+.

.PARAMETER DryRun
    Show every command that would run without making any changes.

.PARAMETER CheckOnly
    Audit installed environments and print the target readiness matrix without installing.

.PARAMETER SkipArm64Msvc
    Skip installing the VS 2022 ARM64 MSVC C++ build tools component.

.PARAMETER SkipWsl
    Skip WSL2 / Ubuntu-24.04 installation and provisioning.

.PARAMETER SkipDocker
    Skip Docker Desktop and Buildx/QEMU setup.

.PARAMETER SkipAndroid
    Skip JDK and Android SDK setup.

.PARAMETER SkipZig
    Skip Zig, cargo-zigbuild, and cross installation.

.PARAMETER InitAndroidKeystore
    Generate a local gitignored android/tetherguard-release.jks and android/keystore.properties via keytool
    (refuses to overwrite existing files).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-cross-toolchains.ps1 -CheckOnly

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-cross-toolchains.ps1 -DryRun

.EXAMPLE
    # Run in an elevated Administrator PowerShell to install missing system toolchains:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-cross-toolchains.ps1
#>

[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$CheckOnly,
    [switch]$SkipArm64Msvc,
    [switch]$SkipWsl,
    [switch]$SkipDocker,
    [switch]$SkipAndroid,
    [switch]$SkipZig,
    [switch]$InitAndroidKeystore
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$LinuxSetupScript = Join-Path $ScriptDir 'setup-linux-toolchain.sh'
$AndroidDir = Join-Path $RepoRoot 'android'
$LocalPropertiesPath = Join-Path $AndroidDir 'local.properties'

$RequiredRustTargets = @(
    'x86_64-pc-windows-msvc',
    'aarch64-pc-windows-msvc',
    'x86_64-unknown-linux-gnu',
    'aarch64-unknown-linux-gnu',
    'aarch64-apple-darwin',
    'x86_64-apple-darwin'
)

function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan
}

function Write-StatusLine {
    param(
        [string]$Label,
        [string]$State,
        [string]$Detail
    )
    $color = 'White'
    if ($State -eq 'OK' -or $State -eq 'READY') {
        $color = 'Green'
    } elseif ($State -eq 'MISSING' -or $State -eq 'ACTION REQUIRED') {
        $color = 'Yellow'
    } elseif ($State -eq 'SKIPPED') {
        $color = 'DarkGray'
    } elseif ($State -eq 'MACOS HOST/SDK') {
        $color = 'Magenta'
    }
    $padded = $State.PadRight(15)
    Write-Host ("  [{0}] {1} - {2}" -f $padded, $Label, $Detail) -ForegroundColor $color
}

function Invoke-ExternalCommand {
    param(
        [string]$FilePath,
        [string[]]$Arguments
    )
    $argText = ($Arguments | ForEach-Object {
        if ($_ -match '\s') { '"{0}"' -f $_ } else { $_ }
    }) -join ' '
    if ($DryRun) {
        Write-Host "  [DRY-RUN] $FilePath $argText" -ForegroundColor DarkCyan
        return 0
    }
    Write-Host "  [RUN] $FilePath $argText" -ForegroundColor Gray
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $FilePath @Arguments
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
        return $code
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Get-CommandOutput {
    param(
        [string]$FilePath,
        [string[]]$Arguments
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & $FilePath @Arguments 2>&1
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
        $lines = @()
        if ($null -ne $raw) {
            foreach ($item in $raw) {
                $text = ($item.ToString() -replace "`0", "").Trim()
                if ($text.Length -gt 0) {
                    $lines += $text
                }
            }
        }
        return [pscustomobject]@{
            ExitCode = $code
            Lines    = $lines
            Text     = ($lines -join "`n")
        }
    } catch {
        return [pscustomobject]@{
            ExitCode = -1
            Lines    = @()
            Text     = $_.Exception.Message
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Find-Executable {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    return $null
}

function Find-Vs2022InstallPath {
    $candidates = @()
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $res = Get-CommandOutput -FilePath $vswhere -Arguments @('-all', '-products', '*', '-property', 'installationPath')
        if ($res.ExitCode -eq 0 -and $res.Lines.Count -gt 0) {
            foreach ($l in $res.Lines) {
                if (Test-Path $l) { $candidates += $l }
            }
        }
    }
    $fallbacks = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\2022\BuildTools'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\2022\BuildTools'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\2022\Community'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\2022\Professional'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\2022\Enterprise')
    )
    foreach ($fb in $fallbacks) {
        if ((Test-Path $fb) -and ($candidates -notcontains $fb)) {
            $candidates += $fb
        }
    }
    foreach ($c in $candidates) {
        if ($c -match '2022') { return $c }
    }
    if ($candidates.Count -gt 0) { return $candidates[0] }
    return $null
}

function Find-MsvcLinker {
    param(
        [string]$VsPath,
        [string]$Arch # 'x64' or 'arm64'
    )
    if ([string]::IsNullOrWhiteSpace($VsPath)) { return $null }
    $msvcRoot = Join-Path $VsPath 'VC\Tools\MSVC'
    if (-not (Test-Path $msvcRoot)) { return $null }
    $found = Get-ChildItem -Path $msvcRoot -Filter 'link.exe' -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\bin\\Hostx64\\$Arch\\link\.exe$" } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($null -ne $found) { return $found.FullName }
    return $null
}

function Get-InstalledWslDistros {
    $wsl = Find-Executable 'wsl.exe'
    if ($null -eq $wsl) { return @() }
    $res = Get-CommandOutput -FilePath $wsl -Arguments @('-l', '-q')
    if ($res.ExitCode -ne 0) { return @() }
    $distros = @()
    foreach ($line in $res.Lines) {
        if ($line -match 'not installed|wsl\.exe\s+--install|no installed distributions|aka\.ms/wslinstall') {
            return @()
        }
        $clean = $line.Trim()
        if ($clean.Length -gt 0) {
            $distros += $clean
        }
    }
    return $distros
}

function Get-AndroidSdkPath {
    if ($env:ANDROID_HOME -and (Test-Path $env:ANDROID_HOME)) {
        return $env:ANDROID_HOME
    }
    if ($env:ANDROID_SDK_ROOT -and (Test-Path $env:ANDROID_SDK_ROOT)) {
        return $env:ANDROID_SDK_ROOT
    }
    if (Test-Path $LocalPropertiesPath) {
        $propLine = Get-Content -Path $LocalPropertiesPath -ErrorAction SilentlyContinue |
            Where-Object { $_ -match '^\s*sdk\.dir\s*=' } |
            Select-Object -First 1
        if ($null -ne $propLine) {
            $val = ($propLine -replace '^\s*sdk\.dir\s*=\s*', '').Trim()
            $val = $val -replace '\\\\', '\'
            $val = $val -replace '\\:', ':'
            if ($val.Length -gt 0 -and (Test-Path $val)) {
                return $val
            }
        }
    }
    $defaultSdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
    if (Test-Path $defaultSdk) {
        return $defaultSdk
    }
    return $null
}

function Get-SdkManagerPath {
    param([string]$SdkPath)
    if ([string]::IsNullOrWhiteSpace($SdkPath)) { return $null }
    $candidates = @(
        (Join-Path $SdkPath 'cmdline-tools\latest\bin\sdkmanager.bat'),
        (Join-Path $SdkPath 'tools\bin\sdkmanager.bat')
    )
    $cmdlineDir = Join-Path $SdkPath 'cmdline-tools'
    if (Test-Path $cmdlineDir) {
        $sub = Get-ChildItem -Path $cmdlineDir -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending
        foreach ($d in $sub) {
            $candidates += (Join-Path $d.FullName 'bin\sdkmanager.bat')
        }
    }
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

function Get-JavaMajorVersion {
    $javaExe = Find-Executable 'java.exe'
    if ($null -eq $javaExe) { return $null }
    $res = Get-CommandOutput -FilePath $javaExe -Arguments @('-version')
    if ($res.Text -match 'version "(\d+)(?:\.(\d+))?') {
        $major = [int]$Matches[1]
        if ($major -eq 1 -and $Matches[2]) {
            return [int]$Matches[2]
        }
        return $major
    }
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

function Get-EnvironmentAudit {
    $rustupExe = Find-Executable 'rustup.exe'
    $cargoExe = Find-Executable 'cargo.exe'
    $installedTargets = @()
    if ($null -ne $rustupExe) {
        $tRes = Get-CommandOutput -FilePath $rustupExe -Arguments @('target', 'list', '--installed')
        if ($tRes.ExitCode -eq 0) {
            $installedTargets = $tRes.Lines
        }
    }

    $vsPath = Find-Vs2022InstallPath
    $linkX64 = Find-MsvcLinker -VsPath $vsPath -Arch 'x64'
    $linkArm64 = Find-MsvcLinker -VsPath $vsPath -Arch 'arm64'

    $nasmExe = Find-Executable 'nasm.exe'
    $zigExe = Find-Executable 'zig.exe'
    $zigbuildExe = Find-Executable 'cargo-zigbuild.exe'
    $crossExe = Find-Executable 'cross.exe'

    $wslDistros = @(Get-InstalledWslDistros)
    $ubuntuDistro = $wslDistros | Where-Object { $_ -match '(?i)ubuntu' } | Select-Object -First 1

    $dockerExe = Find-Executable 'docker.exe'
    $dockerRunning = $false
    $dockerBuildx = $false
    if ($null -ne $dockerExe) {
        $dInfo = Get-CommandOutput -FilePath $dockerExe -Arguments @('info', '--format', '{{.ServerVersion}}')
        if ($dInfo.ExitCode -eq 0 -and $dInfo.Lines.Count -gt 0) {
            $dockerRunning = $true
            $bx = Get-CommandOutput -FilePath $dockerExe -Arguments @('buildx', 'version')
            if ($bx.ExitCode -eq 0) { $dockerBuildx = $true }
        }
    }

    $javaMajor = Get-JavaMajorVersion
    $sdkPath = Get-AndroidSdkPath
    $sdkManager = Get-SdkManagerPath -SdkPath $sdkPath
    $hasPlatform36 = $false
    $hasBuildTools35 = $false
    $hasPlatformTools = $false
    if ($null -ne $sdkPath) {
        $hasPlatformTools = Test-Path (Join-Path $sdkPath 'platform-tools')
        $hasPlatform36 = Test-Path (Join-Path $sdkPath 'platforms\android-36')
        $hasBuildTools35 = (Test-Path (Join-Path $sdkPath 'build-tools\35.0.0')) -or (
            @(Get-ChildItem -Path (Join-Path $sdkPath 'build-tools') -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^3[5-9]\.' }).Count -gt 0
        )
    }
    $keystoreProps = Test-Path (Join-Path $AndroidDir 'keystore.properties')
    $macSdkRoot = $env:SDKROOT
    $hasMacSdk = (-not [string]::IsNullOrWhiteSpace($macSdkRoot)) -and (Test-Path $macSdkRoot)

    return [pscustomobject]@{
        IsAdmin          = Test-IsAdmin
        WingetExe        = Find-Executable 'winget.exe'
        RustupExe        = $rustupExe
        CargoExe         = $cargoExe
        InstalledTargets = $installedTargets
        NasmExe          = $nasmExe
        ZigExe           = $zigExe
        ZigbuildExe      = $zigbuildExe
        CrossExe         = $crossExe
        VsPath           = $vsPath
        LinkX64          = $linkX64
        LinkArm64        = $linkArm64
        WslExe           = Find-Executable 'wsl.exe'
        WslDistros       = $wslDistros
        UbuntuDistro     = $ubuntuDistro
        DockerExe        = $dockerExe
        DockerRunning    = $dockerRunning
        DockerBuildx     = $dockerBuildx
        JavaMajor        = $javaMajor
        AndroidSdkPath   = $sdkPath
        SdkManagerPath   = $sdkManager
        HasPlatformTools = $hasPlatformTools
        HasPlatform36    = $hasPlatform36
        HasBuildTools35  = $hasBuildTools35
        HasKeystoreProps = $keystoreProps
        HasMacSdk        = $hasMacSdk
        MacSdkRoot       = $macSdkRoot
    }
}

function Show-AuditSummary {
    param([pscustomobject]$Audit)

    Write-Section 'Component Audit'
    if ($null -ne $Audit.WingetExe) {
        Write-StatusLine 'winget' 'OK' $Audit.WingetExe
    } else {
        Write-StatusLine 'winget' 'MISSING' 'Install App Installer from Microsoft Store'
    }

    if ($null -ne $Audit.RustupExe) {
        Write-StatusLine 'rustup' 'OK' $Audit.RustupExe
    } else {
        Write-StatusLine 'rustup' 'MISSING' 'Rustlang.Rustup'
    }

    foreach ($t in $RequiredRustTargets) {
        if ($Audit.InstalledTargets -contains $t) {
            Write-StatusLine "target:$t" 'OK' 'installed'
        } else {
            Write-StatusLine "target:$t" 'MISSING' "rustup target add $t"
        }
    }

    if ($null -ne $Audit.NasmExe) {
        Write-StatusLine 'nasm' 'OK' $Audit.NasmExe
    } else {
        Write-StatusLine 'nasm' 'MISSING' 'NASM.NASM'
    }

    if ($null -ne $Audit.ZigExe) {
        Write-StatusLine 'zig' 'OK' $Audit.ZigExe
    } else {
        Write-StatusLine 'zig' 'MISSING' 'zig.zig'
    }

    if ($null -ne $Audit.ZigbuildExe) {
        Write-StatusLine 'cargo-zigbuild' 'OK' $Audit.ZigbuildExe
    } else {
        Write-StatusLine 'cargo-zigbuild' 'MISSING' 'cargo install --locked cargo-zigbuild'
    }

    if ($null -ne $Audit.CrossExe) {
        Write-StatusLine 'cross' 'OK' $Audit.CrossExe
    } else {
        Write-StatusLine 'cross' 'MISSING' 'cargo install --locked cross (requires Docker)'
    }

    if ($null -ne $Audit.LinkX64) {
        Write-StatusLine 'VS 2022 MSVC x64' 'OK' $Audit.LinkX64
    } else {
        Write-StatusLine 'VS 2022 MSVC x64' 'MISSING' 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'
    }

    if ($null -ne $Audit.LinkArm64) {
        Write-StatusLine 'VS 2022 MSVC ARM64' 'OK' $Audit.LinkArm64
    } else {
        Write-StatusLine 'VS 2022 MSVC ARM64' 'MISSING' 'Microsoft.VisualStudio.Component.VC.Tools.ARM64'
    }

    if ($null -ne $Audit.UbuntuDistro) {
        Write-StatusLine 'WSL2 Ubuntu' 'OK' $Audit.UbuntuDistro
    } else {
        Write-StatusLine 'WSL2 Ubuntu' 'MISSING' 'wsl --install -d Ubuntu-24.04'
    }

    if ($null -ne $Audit.DockerExe) {
        if ($Audit.DockerRunning -and $Audit.DockerBuildx) {
            Write-StatusLine 'Docker + Buildx' 'OK' 'daemon running with buildx'
        } elseif ($Audit.DockerRunning) {
            Write-StatusLine 'Docker + Buildx' 'ACTION REQUIRED' 'daemon running, buildx missing'
        } else {
            Write-StatusLine 'Docker + Buildx' 'ACTION REQUIRED' 'installed, start Docker Desktop to verify/setup QEMU'
        }
    } else {
        Write-StatusLine 'Docker + Buildx' 'MISSING' 'Docker.DockerDesktop'
    }

    if ($null -ne $Audit.JavaMajor -and $Audit.JavaMajor -ge 17 -and $Audit.JavaMajor -le 21) {
        Write-StatusLine 'JDK (17-21)' 'OK' "Java $($Audit.JavaMajor)"
    } elseif ($null -ne $Audit.JavaMajor) {
        Write-StatusLine 'JDK (17-21)' 'ACTION REQUIRED' "Found Java $($Audit.JavaMajor); Temurin 17 recommended"
    } else {
        Write-StatusLine 'JDK (17-21)' 'MISSING' 'EclipseAdoptium.Temurin.17.JDK'
    }

    if ($null -ne $Audit.AndroidSdkPath) {
        $sdkDetail = "$($Audit.AndroidSdkPath) (platform-tools=$($Audit.HasPlatformTools), android-36=$($Audit.HasPlatform36), build-tools>=35=$($Audit.HasBuildTools35))"
        if ($Audit.HasPlatformTools -and $Audit.HasPlatform36 -and $Audit.HasBuildTools35) {
            Write-StatusLine 'Android SDK' 'OK' $sdkDetail
        } else {
            Write-StatusLine 'Android SDK' 'ACTION REQUIRED' $sdkDetail
        }
    } else {
        Write-StatusLine 'Android SDK' 'MISSING' 'Install Android cmdline-tools into %LOCALAPPDATA%\Android\Sdk'
    }

    if ($Audit.HasKeystoreProps) {
        Write-StatusLine 'Android Keystore' 'OK' 'android\keystore.properties present'
    } else {
        Write-StatusLine 'Android Keystore' 'MISSING' 'Run with -InitAndroidKeystore to generate local signing key'
    }

    if ($Audit.HasMacSdk) {
        Write-StatusLine 'MacOSX.sdk' 'OK' $Audit.MacSdkRoot
    } else {
        Write-StatusLine 'MacOSX.sdk' 'MACOS HOST/SDK' 'Requires macOS host, GitHub Actions macos-latest, or SDKROOT pointing to MacOSX.sdk'
    }

    Write-Section 'TetherGuard Target Readiness Matrix'
    $winX64Ready = ($Audit.InstalledTargets -contains 'x86_64-pc-windows-msvc') -and ($null -ne $Audit.LinkX64)
    $winArm64Ready = ($Audit.InstalledTargets -contains 'aarch64-pc-windows-msvc') -and ($null -ne $Audit.LinkArm64)
    $linuxReady = ($null -ne $Audit.UbuntuDistro) -or ($Audit.DockerRunning -and $Audit.DockerBuildx)
    $androidReady = ($null -ne $Audit.JavaMajor -and $Audit.JavaMajor -ge 17 -and $Audit.JavaMajor -le 21) -and $Audit.HasPlatformTools -and $Audit.HasPlatform36 -and $Audit.HasBuildTools35

    Write-StatusLine 'windows-x64' $(if ($winX64Ready) { 'READY' } else { 'MISSING' }) 'guard-server.exe / guard-agent.exe'
    Write-StatusLine 'windows-arm64' $(if ($winArm64Ready) { 'READY' } else { 'MISSING' }) 'guard-agent-windows-arm64.exe'
    Write-StatusLine 'linux-x64' $(if ($linuxReady) { 'READY' } else { 'MISSING' }) 'guard-server / guard-agent via WSL2 Ubuntu or Docker Buildx'
    Write-StatusLine 'linux-arm64' $(if ($linuxReady) { 'READY' } else { 'MISSING' }) 'guard-server / guard-agent via Docker Buildx/QEMU or WSL2 ARM64 cross-compiler'
    Write-StatusLine 'macos-arm64' $(if ($Audit.HasMacSdk -and ($Audit.InstalledTargets -contains 'aarch64-apple-darwin')) { 'READY' } else { 'MACOS HOST/SDK' }) 'Requires macOS Xcode CLT, GitHub Actions macos-latest, or osxcross + MacOSX.sdk'
    Write-StatusLine 'macos-x64' $(if ($Audit.HasMacSdk -and ($Audit.InstalledTargets -contains 'x86_64-apple-darwin')) { 'READY' } else { 'MACOS HOST/SDK' }) 'Requires macOS Xcode CLT + nasm, GitHub Actions macos-latest, or osxcross + MacOSX.sdk'
    Write-StatusLine 'android-apk/aab' $(if ($androidReady) { if ($Audit.HasKeystoreProps) { 'READY' } else { 'READY' } } else { 'MISSING' }) $(if ($androidReady -and -not $Audit.HasKeystoreProps) { 'unsigned builds ready; add keystore.properties for signed releases' } elseif ($androidReady) { 'signed builds ready' } else { 'JDK 17-21 + Android SDK (android-36, build-tools >=35)' })
}

function Ensure-WingetPackage {
    param(
        [string]$WingetExe,
        [string]$PackageId,
        [string]$DisplayName
    )
    if ($null -eq $WingetExe) {
        Write-Warning "winget is unavailable; please install '$DisplayName' ($PackageId) manually."
        return $false
    }
    $rc = Invoke-ExternalCommand -FilePath $WingetExe -Arguments @(
        'install', '-e', '--id', $PackageId,
        '--accept-package-agreements', '--accept-source-agreements'
    )
    if ($rc -ne 0) {
        Write-Warning "winget install $PackageId exited with code $rc."
        return $false
    }
    return $true
}

function Ensure-AndroidSdk {
    param([pscustomobject]$Audit)

    $sdkPath = $Audit.AndroidSdkPath
    if ([string]::IsNullOrWhiteSpace($sdkPath)) {
        $sdkPath = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
    }

    $packages = @('platform-tools', 'platforms;android-36', 'build-tools;35.0.0')
    if (-not ($Audit.HasPlatformTools -and $Audit.HasPlatform36 -and $Audit.HasBuildTools35)) {
        $sdkManager = Get-SdkManagerPath -SdkPath $sdkPath
        if ($null -eq $sdkManager) {
            $cmdlineLatest = Join-Path $sdkPath 'cmdline-tools\latest'
            $zipUrl = 'https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip'
            $tempZip = Join-Path $env:TEMP 'android-commandlinetools-win.zip'
            $tempExtract = Join-Path $env:TEMP 'android-commandlinetools-extract'

            if ($DryRun) {
                Write-Host "  [DRY-RUN] Download $zipUrl -> $tempZip" -ForegroundColor DarkCyan
                Write-Host "  [DRY-RUN] Extract cmdline-tools into $cmdlineLatest" -ForegroundColor DarkCyan
                $sdkManager = Join-Path $cmdlineLatest 'bin\sdkmanager.bat'
            } else {
                Write-Host "  [*] Downloading Android command-line tools from Google..." -ForegroundColor Gray
                New-Item -ItemType Directory -Force -Path (Join-Path $sdkPath 'cmdline-tools') | Out-Null
                if (Test-Path $tempExtract) { Remove-Item -Recurse -Force $tempExtract }
                Invoke-WebRequest -Uri $zipUrl -OutFile $tempZip -UseBasicParsing
                Expand-Archive -Path $tempZip -DestinationPath $tempExtract -Force
                if (Test-Path $cmdlineLatest) { Remove-Item -Recurse -Force $cmdlineLatest }
                Move-Item -Path (Join-Path $tempExtract 'cmdline-tools') -Destination $cmdlineLatest
                Remove-Item -Force $tempZip -ErrorAction SilentlyContinue
                Remove-Item -Recurse -Force $tempExtract -ErrorAction SilentlyContinue
                $sdkManager = Join-Path $cmdlineLatest 'bin\sdkmanager.bat'
            }
        }

        $sdkArgs = @("--sdk_root=$sdkPath") + $packages
        [void](Invoke-ExternalCommand -FilePath $sdkManager -Arguments $sdkArgs)
        if ($DryRun) {
            Write-Host "  [DRY-RUN] $sdkManager --sdk_root=`"$sdkPath`" --licenses" -ForegroundColor DarkCyan
        } else {
            Write-Host "  [*] Note: run `"$sdkManager --sdk_root=$sdkPath --licenses`" if Gradle prompts for license acceptance." -ForegroundColor Gray
        }
    } else {
        Write-Host "  [OK] Android SDK packages already installed at $sdkPath" -ForegroundColor Green
    }

    if (-not (Test-Path $LocalPropertiesPath)) {
        $escaped = ($sdkPath -replace '\\', '\\') -replace ':', '\:'
        if ($DryRun) {
            Write-Host "  [DRY-RUN] Write $LocalPropertiesPath -> sdk.dir=$escaped" -ForegroundColor DarkCyan
        } else {
            Set-Content -Path $LocalPropertiesPath -Value "sdk.dir=$escaped" -Encoding ASCII
            Write-Host "  [OK] Wrote $LocalPropertiesPath" -ForegroundColor Green
        }
    }
}

function Initialize-AndroidKeystore {
    $jksPath = Join-Path $AndroidDir 'tetherguard-release.jks'
    $propsPath = Join-Path $AndroidDir 'keystore.properties'
    if ((Test-Path $jksPath) -or (Test-Path $propsPath)) {
        Write-Warning "Refusing to overwrite existing keystore files ($jksPath / $propsPath)."
        return
    }
    $keytool = Find-Executable 'keytool.exe'
    if ($null -eq $keytool -and (-not $DryRun)) {
        Write-Warning 'keytool.exe not found on PATH. Ensure JDK 17-21 bin\ is in PATH.'
        return
    }
    if ($DryRun) {
        Write-Host "  [DRY-RUN] Generate 4096-bit RSA keystore at $jksPath using keytool and CSPRNG passwords" -ForegroundColor DarkCyan
        Write-Host "  [DRY-RUN] Write gitignored $propsPath" -ForegroundColor DarkCyan
        return
    }

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes1 = New-Object byte[] 24
        $bytes2 = New-Object byte[] 24
        $rng.GetBytes($bytes1)
        $rng.GetBytes($bytes2)
        $storePass = ([Convert]::ToBase64String($bytes1) -replace '[^A-Za-z0-9]', '')
        $keyPass = ([Convert]::ToBase64String($bytes2) -replace '[^A-Za-z0-9]', '')
    } finally {
        $rng.Dispose()
    }

    $alias = 'tetherguard'
    $rc = Invoke-ExternalCommand -FilePath $keytool -Arguments @(
        '-genkeypair', '-v',
        '-keystore', $jksPath,
        '-alias', $alias,
        '-keyalg', 'RSA',
        '-keysize', '4096',
        '-validity', '10000',
        '-storepass', $storePass,
        '-keypass', $keyPass,
        '-dname', 'CN=TetherGuard, OU=Family Safety, O=RustedKeyboard, C=US'
    )
    if ($rc -ne 0) {
        Write-Warning "keytool failed with exit code $rc."
        return
    }

    $propsContent = @(
        "storeFile=tetherguard-release.jks",
        "storePassword=$storePass",
        "keyAlias=$alias",
        "keyPassword=$keyPass"
    ) -join "`r`n"
    Set-Content -Path $propsPath -Value $propsContent -Encoding ASCII
    Write-Host "  [OK] Generated gitignored $jksPath and $propsPath. Back these up offline!" -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
Write-Host "TetherGuard Cross-OS Toolchain Installer" -ForegroundColor Cyan
Write-Host "Repo root : $RepoRoot"
Write-Host "Mode      : $(if ($CheckOnly) { 'CheckOnly' } elseif ($DryRun) { 'DryRun' } else { 'Install' })"

$audit = Get-EnvironmentAudit
if ($CheckOnly) {
    Show-AuditSummary -Audit $audit
    exit 0
}

if (-not $audit.IsAdmin) {
    Write-Warning 'Not running as Administrator. Per-machine steps (VS 2022 Build Tools, WSL2, Docker Desktop) require an elevated PowerShell.'
}

# Phase 1: Rust & cross-target triples
Write-Section 'Phase 1: Rust, Targets, NASM & Zig'
if ($null -eq $audit.RustupExe) {
    [void](Ensure-WingetPackage -WingetExe $audit.WingetExe -PackageId 'Rustlang.Rustup' -DisplayName 'Rustup')
    $audit.RustupExe = Find-Executable 'rustup.exe'
}

$rustupBin = if ($null -ne $audit.RustupExe) { $audit.RustupExe } else { 'rustup' }
$missingTargets = @($RequiredRustTargets | Where-Object { $audit.InstalledTargets -notcontains $_ })
if ($missingTargets.Count -gt 0) {
    [void](Invoke-ExternalCommand -FilePath $rustupBin -Arguments (@('target', 'add') + $missingTargets))
} else {
    Write-Host '  [OK] All required Rust targets are already installed.' -ForegroundColor Green
}

if ($null -eq $audit.NasmExe) {
    [void](Ensure-WingetPackage -WingetExe $audit.WingetExe -PackageId 'NASM.NASM' -DisplayName 'NASM')
} else {
    Write-Host "  [OK] nasm already installed: $($audit.NasmExe)" -ForegroundColor Green
}

if (-not $SkipZig) {
    if ($null -eq $audit.ZigExe) {
        [void](Ensure-WingetPackage -WingetExe $audit.WingetExe -PackageId 'zig.zig' -DisplayName 'Zig')
    } else {
        Write-Host "  [OK] zig already installed: $($audit.ZigExe)" -ForegroundColor Green
    }
    $cargoBin = if ($null -ne $audit.CargoExe) { $audit.CargoExe } else { 'cargo' }
    if ($null -eq $audit.ZigbuildExe) {
        [void](Invoke-ExternalCommand -FilePath $cargoBin -Arguments @('install', '--locked', 'cargo-zigbuild'))
    } else {
        Write-Host "  [OK] cargo-zigbuild already installed: $($audit.ZigbuildExe)" -ForegroundColor Green
    }
    if ($null -eq $audit.CrossExe) {
        [void](Invoke-ExternalCommand -FilePath $cargoBin -Arguments @('install', '--locked', 'cross'))
    } else {
        Write-Host "  [OK] cross already installed: $($audit.CrossExe)" -ForegroundColor Green
    }
} else {
    Write-StatusLine 'Zig / cargo-zigbuild / cross' 'SKIPPED' '-SkipZig specified'
}

# Phase 2: VS 2022 MSVC x64 + ARM64
Write-Section 'Phase 2: Visual Studio 2022 MSVC (x64 & ARM64)'
$needX64 = ($null -eq $audit.LinkX64)
$needArm64 = (-not $SkipArm64Msvc) -and ($null -eq $audit.LinkArm64)
if ($needX64 -or $needArm64) {
    $vsInstaller = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\setup.exe'
    if ($null -ne $audit.VsPath -and (Test-Path $vsInstaller)) {
        $modifyArgs = @('modify', '--installPath', $audit.VsPath)
        if ($needX64) {
            $modifyArgs += @('--add', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64')
        }
        if ($needArm64) {
            $modifyArgs += @('--add', 'Microsoft.VisualStudio.Component.VC.Tools.ARM64')
        }
        $modifyArgs += @('--add', 'Microsoft.VisualStudio.Component.Windows11SDK.22621', '--passive', '--norestart')
        if ($audit.IsAdmin -or $DryRun) {
            [void](Invoke-ExternalCommand -FilePath $vsInstaller -Arguments $modifyArgs)
        } else {
            Write-Warning "Elevation required to add VS 2022 components. Re-run as Administrator, or execute:`n  `"$vsInstaller`" $($modifyArgs -join ' ')"
        }
    } elseif ($null -ne $audit.WingetExe) {
        $override = '--passive --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
        if (-not $SkipArm64Msvc) {
            $override += ' --add Microsoft.VisualStudio.Component.VC.Tools.ARM64'
        }
        if ($audit.IsAdmin -or $DryRun) {
            [void](Invoke-ExternalCommand -FilePath $audit.WingetExe -Arguments @(
                'install', '-e', '--id', 'Microsoft.VisualStudio.2022.BuildTools',
                '--accept-package-agreements', '--accept-source-agreements',
                '--override', $override
            ))
        } else {
            Write-Warning "Elevation required to install Microsoft.VisualStudio.2022.BuildTools. Re-run as Administrator."
        }
    }
} else {
    Write-Host '  [OK] VS 2022 MSVC x64 and ARM64 linkers already installed.' -ForegroundColor Green
}

# Phase 3: Linux x64 & ARM64 via WSL2 Ubuntu + Docker Buildx/QEMU
Write-Section 'Phase 3: Linux Toolchains (WSL2 Ubuntu & Docker Buildx/QEMU)'
if (-not $SkipWsl) {
    if ($null -eq $audit.UbuntuDistro) {
        if ($audit.IsAdmin -or $DryRun) {
            $wslBin = if ($null -ne $audit.WslExe) { $audit.WslExe } else { 'wsl.exe' }
            [void](Invoke-ExternalCommand -FilePath $wslBin -Arguments @('--install', '-d', 'Ubuntu-24.04', '--no-launch'))
            Write-Host '  [*] Note: A Windows reboot is typically required after first-time WSL2 installation. Re-run this script afterward to execute setup-linux-toolchain.sh inside Ubuntu.' -ForegroundColor Yellow
        } else {
            Write-Warning 'Elevation required to install WSL2 Ubuntu-24.04. Re-run as Administrator.'
        }
    } else {
        Write-Host "  [OK] Found WSL distro '$($audit.UbuntuDistro)'. Running scripts/setup-linux-toolchain.sh..." -ForegroundColor Green
        $wslScriptPath = Convert-WindowsPathToWslPath -WinPath $LinuxSetupScript
        $wslArgs = @('-d', $audit.UbuntuDistro, '--', 'bash', $wslScriptPath)
        if ($DryRun) {
            $wslArgs += '--dry-run'
        }
        [void](Invoke-ExternalCommand -FilePath 'wsl.exe' -Arguments $wslArgs)
    }
} else {
    Write-StatusLine 'WSL2 Ubuntu' 'SKIPPED' '-SkipWsl specified'
}

if (-not $SkipDocker) {
    if ($null -eq $audit.DockerExe) {
        if ($audit.IsAdmin -or $DryRun) {
            [void](Ensure-WingetPackage -WingetExe $audit.WingetExe -PackageId 'Docker.DockerDesktop' -DisplayName 'Docker Desktop')
            Write-Host '  [*] Note: Start Docker Desktop once after installation (reboot may be required), then re-run this script to enable QEMU binfmt for ARM64 builds.' -ForegroundColor Yellow
        } else {
            Write-Warning 'Elevation required to install Docker Desktop. Re-run as Administrator.'
        }
    } elseif ($audit.DockerRunning -or $DryRun) {
        $dockerBin = if ($null -ne $audit.DockerExe) { $audit.DockerExe } else { 'docker.exe' }
        [void](Invoke-ExternalCommand -FilePath $dockerBin -Arguments @('buildx', 'version'))
        [void](Invoke-ExternalCommand -FilePath $dockerBin -Arguments @('run', '--privileged', '--rm', 'tonistiigi/binfmt', '--install', 'arm64,amd64'))
    } else {
        Write-Warning 'Docker Desktop is installed but not running. Start Docker Desktop and re-run this script to install QEMU arm64/amd64 binfmt handlers.'
    }
} else {
    Write-StatusLine 'Docker Desktop + QEMU' 'SKIPPED' '-SkipDocker specified'
}

# Phase 4: Android SDK & Optional Keystore
Write-Section 'Phase 4: Android Build & Signing'
if (-not $SkipAndroid) {
    if ($null -eq $audit.JavaMajor -or $audit.JavaMajor -lt 17 -or $audit.JavaMajor -gt 21) {
        [void](Ensure-WingetPackage -WingetExe $audit.WingetExe -PackageId 'EclipseAdoptium.Temurin.17.JDK' -DisplayName 'Temurin JDK 17')
    } else {
        Write-Host "  [OK] JDK $($audit.JavaMajor) already installed." -ForegroundColor Green
    }
    Ensure-AndroidSdk -Audit $audit
    if ($InitAndroidKeystore) {
        Initialize-AndroidKeystore
    }
} else {
    Write-StatusLine 'Android JDK / SDK' 'SKIPPED' '-SkipAndroid specified'
}

# Phase 5: macOS notes & Final Matrix
Write-Section 'Phase 5: macOS Cross-Build Notes & Summary'
Write-Host '  macOS targets (macos-arm64 / macos-x64) link against Apple frameworks'
Write-Host '  (CoreGraphics, AppKit, IOKit, DiskArbitration) and require either:'
Write-Host '    1. A macOS host with Xcode Command Line Tools (plus "brew install nasm" on Intel x86_64),'
Write-Host '    2. GitHub Actions macos-latest runner (.github/workflows/build-release.yml), or'
Write-Host '    3. A legally obtained MacOSX.sdk configured via SDKROOT / osxcross.'

$finalAudit = if ($DryRun) { $audit } else { Get-EnvironmentAudit }
Show-AuditSummary -Audit $finalAudit

Write-Section 'Example Build Commands'
Write-Host '  # Windows x64:'
Write-Host '  cargo build --release -p guard-agent; cargo build --release -p guard-server'
Write-Host '  # Windows ARM64 (from VS ARM64 / Developer PowerShell):'
Write-Host '  cargo build --release --target aarch64-pc-windows-msvc -p guard-agent'
Write-Host '  # Linux x64 / ARM64 (inside WSL2 Ubuntu or Docker buildx):'
Write-Host '  cargo build --release -p guard-agent; cargo build --release -p guard-server'
Write-Host '  # Android APK / AAB:'
Write-Host '  Push-Location android; .\gradlew.bat :app:assembleRelease :app:bundleRelease "-PtetherguardVersionName=1.2.0" "-PtetherguardVersionCode=10200"; Pop-Location'
