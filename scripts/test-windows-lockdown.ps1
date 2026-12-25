<#
.SYNOPSIS
    Non-destructive automated verification suite for scripts/windows-lockdown.ps1.
    Runs safely without Administrator privileges and makes ZERO changes to host registry,
    accounts, services, or Windows Firewall.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Path $MyInvocation.MyCommand.Path -Parent
$lockdownScript = Join-Path $scriptRoot 'windows-lockdown.ps1'
$selfScript = $MyInvocation.MyCommand.Path

$passed = 0
$failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        $script:passed++
        Write-Output "  [PASS] $Message"
    } else {
        $script:failed++
        Write-Error "  [FAIL] $Message" -ErrorAction Continue
    }
}

Write-Output '=== 1. PowerShell AST & PSParser Syntax Check ==='
foreach ($file in @($lockdownScript, $selfScript)) {
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$parseErrors)
    Assert-True ($parseErrors.Count -eq 0) "AST parse succeeded with 0 errors: $(Split-Path -Leaf $file)"

    $rawText = Get-Content -LiteralPath $file -Raw
    $psParserErrors = $null
    $null = [System.Management.Automation.PSParser]::Tokenize($rawText, [ref]$psParserErrors)
    Assert-True ($psParserErrors.Count -eq 0) "PSParser::Tokenize succeeded with 0 errors: $(Split-Path -Leaf $file)"
}

Write-Output '=== 2. Pure Helper Unit Tests (Dot-Sourced via -LoadFunctionsOnly) ==='
. $lockdownScript -LoadFunctionsOnly

# Helper to test if a given IPv4 string falls inside any returned range ("a-b" or "a")
function Test-IpInRangeList {
    param([string]$Ip, [string[]]$Ranges)
    $val = ConvertTo-Ipv4UInt64 -IpAddress $Ip
    foreach ($r in $Ranges) {
        if ($r.Contains('-')) {
            $parts = $r.Split('-')
            $s = ConvertTo-Ipv4UInt64 -IpAddress $parts[0]
            $e = ConvertTo-Ipv4UInt64 -IpAddress $parts[1]
            if ($val -ge $s -and $val -le $e) { return $true }
        } else {
            $s = ConvertTo-Ipv4UInt64 -IpAddress $r
            if ($val -eq $s) { return $true }
        }
    }
    return $false
}

$defaultUpstream = @('94.140.14.15', '94.140.15.16', '1.1.1.3', '1.0.0.3')
$rangesDefault = Get-ExcludedIpv4Ranges -ExcludeIpsOrCidrs $defaultUpstream

Assert-True ($rangesDefault.Count -ge 5) "Get-ExcludedIpv4Ranges produces multiple carved public ranges ($($rangesDefault.Count))"
Assert-True (-not (Test-IpInRangeList -Ip '127.0.0.1' -Ranges $rangesDefault)) 'Loopback 127.0.0.1 is NEVER included in blocked DNS ranges'
Assert-True (-not (Test-IpInRangeList -Ip '169.254.1.1' -Ranges $rangesDefault)) 'Link-local 169.254.1.1 is excluded'
foreach ($upIp in $defaultUpstream) {
    Assert-True (-not (Test-IpInRangeList -Ip $upIp -Ranges $rangesDefault)) "Protected upstream/failsafe DNS IP $upIp is NEVER blocked"
}
Assert-True (Test-IpInRangeList -Ip '8.8.8.8' -Ranges $rangesDefault) 'Public resolver 8.8.8.8 IS covered by external DNS block'
Assert-True (Test-IpInRangeList -Ip '1.1.1.1' -Ranges $rangesDefault) 'Unfiltered Cloudflare 1.1.1.1 IS covered by external DNS block'
Assert-True (Test-IpInRangeList -Ip '192.168.1.1' -Ranges $rangesDefault) 'LAN 192.168.1.1 is blocked when -AllowLanDns is NOT set'

$rangesLan = Get-ExcludedIpv4Ranges -ExcludeIpsOrCidrs $defaultUpstream -IncludeLanExclusions
Assert-True (-not (Test-IpInRangeList -Ip '192.168.1.1' -Ranges $rangesLan)) 'LAN 192.168.1.1 is excluded when -AllowLanDns IS set'
Assert-True (-not (Test-IpInRangeList -Ip '10.0.0.1' -Ranges $rangesLan)) 'LAN 10.0.0.1 is excluded when -AllowLanDns IS set'
Assert-True (-not (Test-IpInRangeList -Ip '172.16.5.5' -Ranges $rangesLan)) 'LAN 172.16.5.5 is excluded when -AllowLanDns IS set'
Assert-True (Test-IpInRangeList -Ip '8.8.8.8' -Ranges $rangesLan) 'Public 8.8.8.8 remains blocked even with -AllowLanDns'

# Verify Get-PublicDohBypassIps never intersects protected upstream IPs
$bypassDefault = Get-PublicDohBypassIps -ProtectedUpstreamIps $defaultUpstream
Assert-True ($bypassDefault -contains '8.8.8.8' -and $bypassDefault -contains '1.1.1.1') 'Public DoH bypass list covers Google & unfiltered Cloudflare'
foreach ($upIp in $defaultUpstream) {
    Assert-True (-not ($bypassDefault -contains $upIp)) "Public DoH bypass list never blocks protected IP $upIp"
}
$bypassCustom = Get-PublicDohBypassIps -ProtectedUpstreamIps @('9.9.9.9')
Assert-True (-not ($bypassCustom -contains '9.9.9.9')) 'Custom protected upstream IP 9.9.9.9 is automatically removed from DoH bypass block list'

# Verify declarative registry spec invariants
$specDefault = Get-LockdownRegistrySpec
$uacAdmin = $specDefault | Where-Object { $_.Name -eq 'ConsentPromptBehaviorAdmin' } | Select-Object -First 1
$uacUser = $specDefault | Where-Object { $_.Name -eq 'ConsentPromptBehaviorUser' } | Select-Object -First 1
$msiDisable = $specDefault | Where-Object { $_.Name -eq 'DisableMSI' } | Select-Object -First 1
$edgeDoh = $specDefault | Where-Object { $_.Section -eq 'Edge' -and $_.Name -eq 'DnsOverHttpsMode' } | Select-Object -First 1
$chromeDoh = $specDefault | Where-Object { $_.Section -eq 'Chrome' -and $_.Name -eq 'DnsOverHttpsMode' } | Select-Object -First 1
$chromeDl = $specDefault | Where-Object { $_.Section -eq 'Chrome' -and $_.Name -eq 'DownloadRestrictions' } | Select-Object -First 1
$ffDohEnabled = $specDefault | Where-Object { $_.Section -eq 'Firefox' -and $_.Path -like '*\DNSOverHTTPS' -and $_.Name -eq 'Enabled' } | Select-Object -First 1
$ffDohLocked = $specDefault | Where-Object { $_.Section -eq 'Firefox' -and $_.Path -like '*\DNSOverHTTPS' -and $_.Name -eq 'Locked' } | Select-Object -First 1
$ffPrivate = $specDefault | Where-Object { $_.Section -eq 'Firefox' -and $_.Name -eq 'DisablePrivateBrowsing' } | Select-Object -First 1

Assert-True ($uacAdmin.Value -eq 2) 'Admin UAC remains enabled with secure consent prompt (ConsentPromptBehaviorAdmin = 2)'
Assert-True ($uacUser.Value -eq 1) 'Standard User UAC prompts for Admin credentials (ConsentPromptBehaviorUser = 1)'
Assert-True ($msiDisable.Value -eq 1) 'DisableMSI = 1 blocks Standard Users while allowing Administrators'
Assert-True ($edgeDoh.Value -eq 'off') 'Edge DoH is forced off so DNS flows through guard-agent'
Assert-True ($chromeDoh.Value -eq 'off') 'Chrome DoH is forced off so DNS flows through guard-agent'
Assert-True ($chromeDl.Value -eq 1) 'Default browser DownloadRestrictions = 1 (blocks dangerous downloads)'
Assert-True ($null -ne $ffDohEnabled -and $ffDohEnabled.Value -eq 0) 'Firefox DNSOverHTTPS\Enabled = 0 disables browser DoH bypass'
Assert-True ($null -ne $ffDohLocked -and $ffDohLocked.Value -eq 1) 'Firefox DNSOverHTTPS\Locked = 1 locks DoH setting against user changes'
Assert-True ($null -ne $ffPrivate -and $ffPrivate.Value -eq 1) 'Firefox DisablePrivateBrowsing = 1 disables private browsing'

$specAutoDeny = Get-LockdownRegistrySpec -AutoDenyStandardUserUac
$uacUserDeny = $specAutoDeny | Where-Object { $_.Name -eq 'ConsentPromptBehaviorUser' } | Select-Object -First 1
Assert-True ($uacUserDeny.Value -eq 0) '-AutoDenyStandardUserUac sets ConsentPromptBehaviorUser = 0'

$specStrictDl = Get-LockdownRegistrySpec -BlockAllDownloads
$chromeStrictDl = $specStrictDl | Where-Object { $_.Section -eq 'Chrome' -and $_.Name -eq 'DownloadRestrictions' } | Select-Object -First 1
Assert-True ($chromeStrictDl.Value -eq 3) '-BlockAllDownloads raises DownloadRestrictions to 3'

# Verify kid Standard User role verification helper
$roleOk = Test-KidAccountRoles -KidAccountNames @('Leo', 'DESKTOP\Maya') -AdminAccountNames @('DESKTOP\Administrator', 'DESKTOP\ParentDad')
Assert-True ($roleOk.Valid -and $roleOk.Violations.Count -eq 0) 'Test-KidAccountRoles passes when kid accounts are Standard Users'

$roleBad = Test-KidAccountRoles -KidAccountNames @('Leo', 'ParentDad') -AdminAccountNames @('DESKTOP\Administrator', 'DESKTOP\ParentDad')
Assert-True ((-not $roleBad.Valid) -and ($roleBad.Violations -contains 'ParentDad')) 'Test-KidAccountRoles flags any kid account found in Administrators (S-1-5-32-544)'

# Verify idempotent first-run baseline backup preservation in isolated temp folder
$tmpDir = Join-Path $env:TEMP ('tg-lockdown-test-' + [guid]::NewGuid().ToString('N'))
try {
    $backupFile = Join-Path $tmpDir 'lockdown-backup.json'
    $firstSaved = Save-LockdownBackup -BackupPath $backupFile -RegistrySpecs $specDefault
    Assert-True $firstSaved 'First Save-LockdownBackup creates baseline JSON file'
    $firstContent = Get-Content -LiteralPath $backupFile -Raw
    $secondSaved = Save-LockdownBackup -BackupPath $backupFile -RegistrySpecs @()
    Assert-True (-not $secondSaved) 'Second Save-LockdownBackup refuses to overwrite original baseline'
    $parsedBackup = Read-LockdownBackup -BackupPath $backupFile
    Assert-True ($parsedBackup.SchemaVersion -eq 1 -and $parsedBackup.Registry.Count -eq $specDefault.Count) 'Read-LockdownBackup round-trips all registry baseline entries'
    Assert-True ((Get-Content -LiteralPath $backupFile -Raw) -eq $firstContent) 'Baseline JSON remained byte-identical after second Apply'
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output '=== 3. Non-Destructive -WhatIf, -Revert & -Mode Verify Smoke Checks ==='
$applyWhatIf = (& $lockdownScript -Mode Apply -ServerHost '192.168.1.10' -KidAccounts 'Leo','Maya' -WhatIf 2>&1) -join "`n"
Assert-True ($applyWhatIf -match 'TetherGuard Windows hardening \(Apply\) completed\.') 'windows-lockdown.ps1 -Mode Apply -WhatIf completed cleanly'

$revertWhatIf = (& $lockdownScript -Mode Revert -WhatIf 2>&1) -join "`n"
Assert-True ($revertWhatIf -match 'TetherGuard Windows hardening \(Revert\) completed\.') 'windows-lockdown.ps1 -Mode Revert -WhatIf completed cleanly'

$revertSwitchWhatIf = (& $lockdownScript -Revert -WhatIf 2>&1) -join "`n"
Assert-True ($revertSwitchWhatIf -match 'TetherGuard Windows hardening \(Revert\) completed\.') 'windows-lockdown.ps1 -Revert -WhatIf direct switch completed cleanly'

# Verify mode exits 0 or 1 cleanly without crashing or mutating anything
$verifyProc = Start-Process -FilePath 'powershell.exe' `
    -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $lockdownScript, '-Mode', 'Verify') `
    -Wait -PassThru -NoNewWindow
Assert-True ($verifyProc.ExitCode -eq 0 -or $verifyProc.ExitCode -eq 1) "windows-lockdown.ps1 -Mode Verify exited cleanly with compliance status code $($verifyProc.ExitCode)"

Write-Output "=== Summary: $passed passed, $failed failed ==="
if ($failed -gt 0) {
    exit 1
}
exit 0
