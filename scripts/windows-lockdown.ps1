<#
.SYNOPSIS
    TetherGuard one-shot Windows SYSTEM hardening, provisioning, compliance verification,
    and rollback script.

.DESCRIPTION
    Hardens a Windows 10/11 family PC against common kid-account bypasses while strictly
    preserving Windows Administrator (S-1-5-32-544) access and TetherGuard agent connectivity:
      1. UAC & MSI anti-privilege-escalation (Standard User UAC credential prompt = 1; Admins unaffected)
      2. Microsoft Store & AppX side-load blocking
      3. Kid Standard User role verification, built-in Guest account disablement, anonymous restriction,
         and system-clock protection
      4. Microsoft Edge, Google Chrome, and Mozilla Firefox machine-wide policies (DoH off/locked,
         QUIC off, SafeSearch, YouTube Strict Restricted Mode, Private/Incognito/Guest disabled,
         Extension blocklist, Proxy direct, DownloadRestrictions)
      5. Windows Defender Firewall DNS/DoT/DoQ/DoH-bypass prevention (Group: "TetherGuard") blocking
         external UDP/TCP 53 & 853 using exact IPv4 range exclusion so guard-agent.exe's loopback,
         upstream DoH/DoT, and failsafe IPs are NEVER blocked
      6. NTFS ACL hardening for C:\ProgramData\TetherGuard and C:\Program Files\TetherGuard,
         TetherGuardAgent Windows service recovery + hardened SDDL, and TetherGuardHelper logon task

    Supports -Mode Apply (idempotent with automatic first-run baseline backup),
    -Revert / -Mode Revert (restores baseline backup & removes TetherGuard firewall/task artifacts),
    -Mode Verify (read-only compliance report), and standard PowerShell -WhatIf preview.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Mode Apply -ServerHost 192.168.1.10 -KidAccounts Leo,Maya -WhatIf

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Mode Apply -ServerHost 192.168.1.10 -KidAccounts Leo,Maya

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Mode Verify -KidAccounts Leo,Maya

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Revert
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Apply', 'Revert', 'Verify')]
    [string]$Mode = 'Apply',

    [switch]$Revert,

    [string]$DataDir = 'C:\ProgramData\TetherGuard',

    [string]$BinDir = 'C:\Program Files\TetherGuard',

    [string]$ServiceName = 'TetherGuardAgent',

    [string]$AgentBinaryPath = '',

    [string]$HelperBinaryPath = '',

    [string]$ServerHost = '',

    [ValidateRange(1, 65535)]
    [int]$ServerTunnelPort = 9443,

    [string[]]$UpstreamDnsIps = @('94.140.14.15', '94.140.15.16', '1.1.1.3', '1.0.0.3'),

    [string[]]$KidAccounts = @(),

    [string[]]$ExemptAdminAccounts = @(),

    [string[]]$AllowedExtensionIds = @(),

    [switch]$MachineWideBrowserPolicies,

    [switch]$AllowLanDns,

    [switch]$BlockAllDownloads,

    [switch]$AutoDenyStandardUserUac,

    [switch]$SkipFirewall,

    [switch]$SkipBrowserPolicies,

    [switch]$SkipAccountHardening,

    [switch]$SkipServiceSetup,

    [switch]$LoadFunctionsOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Numerics

$script:FirewallGroup = 'TetherGuard'
$script:HelperTaskFolder = '\TetherGuard\'
$script:HelperTaskName = 'TetherGuardHelper'
$script:ServiceHardenedSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWLOCRRC;;;IU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)'

# ---------------------------------------------------------------------------
# Pure Helper Functions (Dot-sourceable via -LoadFunctionsOnly for unit tests)
# ---------------------------------------------------------------------------

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return (
        $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        $identity.User.Value -eq 'S-1-5-18'
    )
}

function ConvertTo-Ipv4UInt64 {
    param([Parameter(Mandatory = $true)][string]$IpAddress)

    $trimmed = $IpAddress.Trim()
    $parts = $trimmed.Split('.')
    if ($parts.Count -ne 4) {
        throw "Invalid IPv4 address: '$IpAddress'"
    }
    [uint64]$acc = 0
    foreach ($p in $parts) {
        $octet = 0
        if (-not [int]::TryParse($p, [ref]$octet) -or $octet -lt 0 -or $octet -gt 255) {
            throw "Invalid IPv4 octet '$p' in '$IpAddress'"
        }
        $acc = ($acc * 256) + [uint64]$octet
    }
    return $acc
}

function ConvertFrom-Ipv4UInt64 {
    param([Parameter(Mandatory = $true)][uint64]$Value)

    if ($Value -gt [uint64]4294967295) {
        throw "IPv4 integer out of range: $Value"
    }
    $a = [int]([math]::Floor($Value / 16777216) % 256)
    $b = [int]([math]::Floor($Value / 65536) % 256)
    $c = [int]([math]::Floor($Value / 256) % 256)
    $d = [int]($Value % 256)
    return "$a.$b.$c.$d"
}

function Test-IsIpv4Address {
    param([string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    try {
        $null = ConvertTo-Ipv4UInt64 -IpAddress $Candidate
        return $true
    } catch {
        return $false
    }
}

function Convert-CidrToInterval {
    param([Parameter(Mandatory = $true)][string]$CidrOrIp)

    $trimmed = $CidrOrIp.Trim()
    $prefix = 32
    $ipPart = $trimmed
    if ($trimmed.Contains('/')) {
        $split = $trimmed.Split('/')
        if ($split.Count -ne 2) {
            throw "Invalid CIDR notation: '$CidrOrIp'"
        }
        $ipPart = $split[0]
        if (-not [int]::TryParse($split[1], [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 32) {
            throw "Invalid CIDR prefix in '$CidrOrIp'"
        }
    }

    [uint64]$ipVal = ConvertTo-Ipv4UInt64 -IpAddress $ipPart
    if ($prefix -eq 0) {
        return [PSCustomObject]@{ Start = [uint64]0; End = [uint64]4294967295 }
    }
    [uint64]$hostBits = [uint64]32 - [uint64]$prefix
    [uint64]$blockSize = [uint64]1
    for ($i = 0; $i -lt $hostBits; $i++) {
        $blockSize = $blockSize * 2
    }
    [uint64]$start = [uint64]([math]::Floor($ipVal / $blockSize) * $blockSize)
    [uint64]$end = $start + $blockSize - [uint64]1
    return [PSCustomObject]@{ Start = $start; End = $end }
}

<#
.SYNOPSIS
    Computes exact non-overlapping IPv4 address ranges covering all public IPv4 space
    EXCEPT loopback, link-local, multicast/reserved, configured upstream DNS IPs,
    optional server IP, and optional RFC1918 LAN subnets.
    Ensures Windows Defender Firewall Block rules NEVER block guard-agent's own upstream/failsafe IPs.
#>
function Get-ExcludedIpv4Ranges {
    param(
        [string[]]$ExcludeIpsOrCidrs = @(),
        [switch]$IncludeLanExclusions
    )

    $exclusions = New-Object System.Collections.Generic.List[string]
    # Always exclude non-routable/local/multicast/reserved ranges so loopback (127.0.0.1:53) is never blocked.
    foreach ($base in @('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4')) {
        $exclusions.Add($base)
    }
    if ($IncludeLanExclusions) {
        foreach ($lan in @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')) {
            $exclusions.Add($lan)
        }
    }
    foreach ($item in $ExcludeIpsOrCidrs) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        $clean = $item.Trim()
        # Skip IPv6 entries; IPv4 subtraction only processes IPv4/CIDR.
        if ($clean.Contains(':')) { continue }
        $exclusions.Add($clean)
    }

    $intervals = @()
    foreach ($ex in $exclusions) {
        $intervals += Convert-CidrToInterval -CidrOrIp $ex
    }
    $sorted = $intervals | Sort-Object Start, End

    $merged = New-Object System.Collections.Generic.List[object]
    foreach ($iv in $sorted) {
        if ($merged.Count -eq 0) {
            $merged.Add([PSCustomObject]@{ Start = [uint64]$iv.Start; End = [uint64]$iv.End })
        } else {
            $last = $merged[$merged.Count - 1]
            if ($iv.Start -le ($last.End + [uint64]1)) {
                if ($iv.End -gt $last.End) {
                    $last.End = [uint64]$iv.End
                }
            } else {
                $merged.Add([PSCustomObject]@{ Start = [uint64]$iv.Start; End = [uint64]$iv.End })
            }
        }
    }

    $ranges = New-Object System.Collections.Generic.List[string]
    [uint64]$cursor = 0
    [uint64]$maxIp = 4294967295

    foreach ($ex in $merged) {
        if ($ex.Start -gt $cursor) {
            [uint64]$rStart = $cursor
            [uint64]$rEnd = $ex.Start - [uint64]1
            if ($rStart -eq $rEnd) {
                $ranges.Add((ConvertFrom-Ipv4UInt64 -Value $rStart))
            } else {
                $ranges.Add("$(ConvertFrom-Ipv4UInt64 -Value $rStart)-$(ConvertFrom-Ipv4UInt64 -Value $rEnd)")
            }
        }
        if ($ex.End -ge $maxIp) {
            $cursor = $maxIp + [uint64]1
            break
        }
        $cursor = $ex.End + [uint64]1
    }

    if ($cursor -le $maxIp) {
        if ($cursor -eq $maxIp) {
            $ranges.Add((ConvertFrom-Ipv4UInt64 -Value $cursor))
        } else {
            $ranges.Add("$(ConvertFrom-Ipv4UInt64 -Value $cursor)-$(ConvertFrom-Ipv4UInt64 -Value $maxIp)")
        }
    }

    return ,$ranges.ToArray()
}

function ConvertTo-Ipv6BigInt {
    param([Parameter(Mandatory = $true)][string]$IpAddress)

    $addr = [System.Net.IPAddress]::Parse($IpAddress.Trim())
    if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        throw "Not an IPv6 address: '$IpAddress'"
    }
    $be = $addr.GetAddressBytes()
    $le = New-Object byte[] 17
    for ($i = 0; $i -lt 16; $i++) {
        $le[$i] = $be[15 - $i]
    }
    $le[16] = 0
    return [System.Numerics.BigInteger]::new($le)
}

function ConvertFrom-Ipv6BigInt {
    param([Parameter(Mandatory = $true)][System.Numerics.BigInteger]$Value)

    if ($Value -lt [System.Numerics.BigInteger]::Zero) {
        throw "IPv6 BigInteger cannot be negative"
    }
    $le = $Value.ToByteArray()
    $be = New-Object byte[] 16
    $copyLen = [Math]::Min(16, $le.Length)
    for ($i = 0; $i -lt $copyLen; $i++) {
        $be[15 - $i] = $le[$i]
    }
    return ([System.Net.IPAddress]::new($be)).ToString()
}

function Convert-Ipv6CidrToInterval {
    param([Parameter(Mandatory = $true)][string]$CidrOrIp)

    $trimmed = $CidrOrIp.Trim()
    $prefix = 128
    $ipPart = $trimmed
    if ($trimmed.Contains('/')) {
        $split = $trimmed.Split('/')
        if ($split.Count -ne 2) {
            throw "Invalid IPv6 CIDR notation: '$CidrOrIp'"
        }
        $ipPart = $split[0]
        if (-not [int]::TryParse($split[1], [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 128) {
            throw "Invalid IPv6 CIDR prefix in '$CidrOrIp'"
        }
    }

    $ipVal = ConvertTo-Ipv6BigInt -IpAddress $ipPart
    $maxV6 = ConvertTo-Ipv6BigInt -IpAddress 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    if ($prefix -eq 0) {
        return [PSCustomObject]@{ Start = [System.Numerics.BigInteger]::Zero; End = $maxV6 }
    }
    $hostBits = 128 - $prefix
    $blockSize = [System.Numerics.BigInteger]::Pow([System.Numerics.BigInteger]2, $hostBits)
    $start = ($ipVal / $blockSize) * $blockSize
    $end = $start + $blockSize - [System.Numerics.BigInteger]::One
    return [PSCustomObject]@{ Start = $start; End = $end }
}

function Get-ExcludedIpv6Ranges {
    param(
        [string[]]$ExcludeIpsOrCidrs = @(),
        [switch]$IncludeLanExclusions
    )

    $exclusions = New-Object System.Collections.Generic.List[string]
    foreach ($base in @('::/128', '::1/128', 'fe80::/10', 'ff00::/8')) {
        $exclusions.Add($base)
    }
    if ($IncludeLanExclusions) {
        $exclusions.Add('fc00::/7')
    }
    foreach ($item in $ExcludeIpsOrCidrs) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        $clean = $item.Trim()
        if (-not $clean.Contains(':')) { continue }
        $exclusions.Add($clean)
    }

    $intervals = @()
    foreach ($ex in $exclusions) {
        $intervals += Convert-Ipv6CidrToInterval -CidrOrIp $ex
    }
    $sorted = $intervals | Sort-Object Start, End

    $one = [System.Numerics.BigInteger]::One
    $merged = New-Object System.Collections.Generic.List[object]
    foreach ($iv in $sorted) {
        if ($merged.Count -eq 0) {
            $merged.Add([PSCustomObject]@{ Start = $iv.Start; End = $iv.End })
        } else {
            $last = $merged[$merged.Count - 1]
            if ($iv.Start -le ($last.End + $one)) {
                if ($iv.End -gt $last.End) {
                    $last.End = $iv.End
                }
            } else {
                $merged.Add([PSCustomObject]@{ Start = $iv.Start; End = $iv.End })
            }
        }
    }

    $ranges = New-Object System.Collections.Generic.List[string]
    $cursor = [System.Numerics.BigInteger]::Zero
    $maxIp = ConvertTo-Ipv6BigInt -IpAddress 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'

    foreach ($ex in $merged) {
        if ($ex.Start -gt $cursor) {
            $rStart = $cursor
            $rEnd = $ex.Start - $one
            if ($rStart -eq $rEnd) {
                $ranges.Add((ConvertFrom-Ipv6BigInt -Value $rStart))
            } else {
                $ranges.Add("$(ConvertFrom-Ipv6BigInt -Value $rStart)-$(ConvertFrom-Ipv6BigInt -Value $rEnd)")
            }
        }
        if ($ex.End -ge $maxIp) {
            $cursor = $maxIp + $one
            break
        }
        $cursor = $ex.End + $one
    }

    if ($cursor -le $maxIp) {
        if ($cursor -eq $maxIp) {
            $ranges.Add((ConvertFrom-Ipv6BigInt -Value $cursor))
        } else {
            $ranges.Add("$(ConvertFrom-Ipv6BigInt -Value $cursor)-$(ConvertFrom-Ipv6BigInt -Value $maxIp)")
        }
    }

    return ,$ranges.ToArray()
}

<#
.SYNOPSIS
    Returns known third-party public DoH/DoT bypass resolver IPs (Google, Cloudflare unfiltered,
    Quad9, OpenDNS) strictly filtered so no configured guard-agent upstream/failsafe IP is ever included.
#>
function Get-PublicDohBypassIps {
    param([string[]]$ProtectedUpstreamIps = @())

    $knownBypass = @(
        '8.8.8.8',
        '8.8.4.4',
        '1.1.1.1',
        '1.0.0.1',
        '9.9.9.9',
        '149.112.112.112',
        '208.67.222.222',
        '208.67.220.220',
        '2001:4860:4860::8888',
        '2001:4860:4860::8844',
        '2606:4700:4700::1111',
        '2606:4700:4700::1001',
        '2620:fe::fe',
        '2620:fe::9',
        '2620:119:35::35',
        '2620:119:53::53'
    )

    $protectedSet = @{}
    foreach ($p in $ProtectedUpstreamIps) {
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            $protectedSet[$p.Trim().ToLowerInvariant()] = $true
        }
    }

    $result = New-Object System.Collections.Generic.List[string]
    foreach ($ip in $knownBypass) {
        if (-not $protectedSet.ContainsKey($ip.ToLowerInvariant())) {
            $result.Add($ip)
        }
    }
    return ,$result.ToArray()
}

<#
.SYNOPSIS
    Normalizes a Windows username (stripping optional COMPUTERNAME\ or DOMAIN\ prefix)
    and verifies none of the specified kid accounts belong to Administrators (S-1-5-32-544).
#>
function Test-KidAccountRoles {
    param(
        [string[]]$KidAccountNames = @(),
        [string[]]$AdminAccountNames = @()
    )

    $adminSet = @{}
    foreach ($a in $AdminAccountNames) {
        if ([string]::IsNullOrWhiteSpace($a)) { continue }
        $leaf = $a.Trim()
        if ($leaf.Contains('\')) {
            $leaf = $leaf.Split('\')[-1]
        }
        $adminSet[$leaf.ToLowerInvariant()] = $true
    }

    $violations = New-Object System.Collections.Generic.List[string]
    foreach ($k in $KidAccountNames) {
        if ([string]::IsNullOrWhiteSpace($k)) { continue }
        $leaf = $k.Trim()
        if ($leaf.Contains('\')) {
            $leaf = $leaf.Split('\')[-1]
        }
        if ($adminSet.ContainsKey($leaf.ToLowerInvariant())) {
            $violations.Add($leaf)
        }
    }

    return [PSCustomObject]@{
        Valid      = ($violations.Count -eq 0)
        Violations = $violations.ToArray()
    }
}

<#
.SYNOPSIS
    Resolves verified non-admin kid account names to their immutable Windows SIDs (`S-1-5-21-...`).
    Strictly excludes Windows Administrators (`S-1-5-32-544`) and built-in system SIDs.
#>
function Resolve-KidAccountSids {
    param(
        [string[]]$KidAccountNames = @(),
        [hashtable]$MockSidMap = $null
    )

    $sids = New-Object System.Collections.Generic.List[string]
    if ($null -eq $KidAccountNames -or $KidAccountNames.Count -eq 0) {
        return ,$sids.ToArray()
    }

    foreach ($k in $KidAccountNames) {
        if ([string]::IsNullOrWhiteSpace($k)) { continue }
        $leaf = $k.Trim()
        if ($leaf.Contains('\')) {
            $leaf = $leaf.Split('\')[-1]
        }
        $resolved = $null
        if ($null -ne $MockSidMap) {
            foreach ($mk in $MockSidMap.Keys) {
                if ($mk.ToLowerInvariant() -eq $leaf.ToLowerInvariant()) {
                    $resolved = "$($MockSidMap[$mk])".Trim()
                    break
                }
            }
        } else {
            $WhatIfPreference = $false
            try {
                $localUser = Get-LocalUser -Name $leaf -ErrorAction Stop
                if ($localUser -and $localUser.SID) {
                    $resolved = $localUser.SID.Value
                }
            } catch {
                try {
                    $nt = New-Object System.Security.Principal.NTAccount($leaf)
                    $resolved = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
                } catch {
                    $resolved = $null
                }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($resolved) -and $resolved -like 'S-1-5-21-*' -and -not ($resolved -like '*-500') -and -not ($resolved -like '*-501')) {
            if (-not $sids.Contains($resolved)) {
                $sids.Add($resolved)
            }
        }
    }
    return ,$sids.ToArray()
}

<#
.SYNOPSIS
    Returns the declarative list of registry policy entries enforced by TetherGuard hardening.
    Every entry preserves Administrator access while blocking Standard User bypass vectors.
    When -KidSids is supplied (without -MachineWideBrowserPolicies), browser policies are scoped
    strictly per-SID under Registry::HKEY_USERS\<SID>\SOFTWARE\Policies\... so Administrators are unaffected.
#>
function Get-LockdownRegistrySpec {
    param(
        [switch]$BlockAllDownloads,
        [switch]$AutoDenyStandardUserUac,
        [switch]$SkipBrowserPolicies,
        [switch]$SkipAccountHardening,
        [string[]]$KidSids = @(),
        [string[]]$AllowedExtensionIds = @(),
        [switch]$MachineWideBrowserPolicies
    )

    $entries = New-Object System.Collections.Generic.List[object]

    function Add-Spec {
        param([string]$Section, [string]$Path, [string]$Name, [string]$Type, $Value, [bool]$SafeToDeleteIfNoBackup = $true)
        $entries.Add([PSCustomObject]@{
            Section                = $Section
            Path                   = $Path
            Name                   = $Name
            Type                   = $Type
            Value                  = $Value
            SafeToDeleteIfNoBackup = $SafeToDeleteIfNoBackup
        })
    }

    # 1. UAC & MSI Anti-Privilege-Escalation (Standard User prompts for Admin credentials = 1; optional 0 via -AutoDenyStandardUserUac)
    $uacUserBehavior = if ($AutoDenyStandardUserUac) { 0 } else { 1 }
    $uacKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Add-Spec 'UAC' $uacKey 'EnableLUA' 'DWord' 1 $false
    Add-Spec 'UAC' $uacKey 'ConsentPromptBehaviorAdmin' 'DWord' 2 $false
    Add-Spec 'UAC' $uacKey 'ConsentPromptBehaviorUser' 'DWord' $uacUserBehavior $false
    Add-Spec 'UAC' $uacKey 'PromptOnSecureDesktop' 'DWord' 1 $false
    Add-Spec 'UAC' $uacKey 'FilterAdministratorToken' 'DWord' 1 $false

    $msiMachineKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
    Add-Spec 'MSI' $msiMachineKey 'DisableMSI' 'DWord' 1 $true
    Add-Spec 'MSI' $msiMachineKey 'AlwaysInstallElevated' 'DWord' 0 $true

    $msiUserKey = 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer'
    Add-Spec 'MSI' $msiUserKey 'AlwaysInstallElevated' 'DWord' 0 $true

    # 2. Microsoft Store & AppX Side-Load Hardening
    $storeKey = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore'
    Add-Spec 'Store' $storeKey 'RemoveWindowsStore' 'DWord' 1 $true
    Add-Spec 'Store' $storeKey 'AutoDownload' 'DWord' 2 $true

    $appxKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx'
    Add-Spec 'AppX' $appxKey 'AllowAllTrustedApps' 'DWord' 0 $true
    Add-Spec 'AppX' $appxKey 'AllowDevelopmentWithoutDevLicense' 'DWord' 0 $true

    $cloudKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
    Add-Spec 'Store' $cloudKey 'DisableWindowsConsumerFeatures' 'DWord' 1 $true

    # 3. Local Account Anonymous Hardening
    if (-not $SkipAccountHardening) {
        $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        Add-Spec 'Accounts' $lsaKey 'RestrictAnonymous' 'DWord' 1 $false
    }

    # 4. Approved Browser Enterprise Policies (Edge, Chrome, and Firefox)
    #    When non-admin kid SIDs are provided (default), apply per-SID under HKEY_USERS\<SID> so
    #    Windows Administrator accounts (S-1-5-32-544) retain unrestricted browsers.
    if (-not $SkipBrowserPolicies) {
        $dlRestriction = if ($BlockAllDownloads) { 3 } else { 1 }
        $cleanAllowedExts = @($AllowedExtensionIds | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })

        $policyRoots = New-Object System.Collections.Generic.List[string]
        if (-not $MachineWideBrowserPolicies -and $null -ne $KidSids -and $KidSids.Count -gt 0) {
            foreach ($sid in $KidSids) {
                $trimmedSid = "$sid".Trim()
                if ($trimmedSid -like 'S-1-5-21-*') {
                    $policyRoots.Add("Registry::HKEY_USERS\$trimmedSid\SOFTWARE\Policies")
                }
            }
        }
        if ($policyRoots.Count -eq 0) {
            $policyRoots.Add('HKLM:\SOFTWARE\Policies')
        }

        # Build Firefox ExtensionSettings JSON (block all except explicitly allowed extension IDs).
        $ffExtObj = [ordered]@{ '*' = [ordered]@{ installation_mode = 'blocked' } }
        foreach ($extId in $cleanAllowedExts) {
            $ffExtObj[$extId] = [ordered]@{ installation_mode = 'allowed' }
        }
        $ffExtJson = ($ffExtObj | ConvertTo-Json -Compress)

        foreach ($root in $policyRoots) {
            $edgeKey = "$root\Microsoft\Edge"
            Add-Spec 'Edge' $edgeKey 'DnsOverHttpsMode' 'String' 'off' $true
            Add-Spec 'Edge' $edgeKey 'BuiltInDnsClientEnabled' 'DWord' 0 $true
            Add-Spec 'Edge' $edgeKey 'QuicAllowed' 'DWord' 0 $true
            Add-Spec 'Edge' $edgeKey 'InPrivateModeAvailability' 'DWord' 1 $true
            Add-Spec 'Edge' $edgeKey 'BrowserGuestModeEnabled' 'DWord' 0 $true
            Add-Spec 'Edge' $edgeKey 'BrowserAddPersonEnabled' 'DWord' 0 $true
            Add-Spec 'Edge' $edgeKey 'ForceGoogleSafeSearch' 'DWord' 1 $true
            Add-Spec 'Edge' $edgeKey 'ForceYouTubeRestrict' 'DWord' 2 $true
            Add-Spec 'Edge' $edgeKey 'DownloadRestrictions' 'DWord' $dlRestriction $true
            Add-Spec 'Edge' $edgeKey 'DeveloperToolsAvailability' 'DWord' 2 $true
            Add-Spec 'Edge' $edgeKey 'ProxyMode' 'String' 'direct' $true
            Add-Spec 'Edge' "$edgeKey\ExtensionInstallBlocklist" '1' 'String' '*' $true
            for ($i = 0; $i -lt $cleanAllowedExts.Count; $i++) {
                Add-Spec 'Edge' "$edgeKey\ExtensionInstallAllowlist" "$($i + 1)" 'String' $cleanAllowedExts[$i] $true
            }

            $chromeKey = "$root\Google\Chrome"
            Add-Spec 'Chrome' $chromeKey 'DnsOverHttpsMode' 'String' 'off' $true
            Add-Spec 'Chrome' $chromeKey 'BuiltInDnsClientEnabled' 'DWord' 0 $true
            Add-Spec 'Chrome' $chromeKey 'QuicAllowed' 'DWord' 0 $true
            Add-Spec 'Chrome' $chromeKey 'IncognitoModeAvailability' 'DWord' 1 $true
            Add-Spec 'Chrome' $chromeKey 'BrowserGuestModeEnabled' 'DWord' 0 $true
            Add-Spec 'Chrome' $chromeKey 'BrowserAddPersonEnabled' 'DWord' 0 $true
            Add-Spec 'Chrome' $chromeKey 'ForceGoogleSafeSearch' 'DWord' 1 $true
            Add-Spec 'Chrome' $chromeKey 'ForceYouTubeRestrict' 'DWord' 2 $true
            Add-Spec 'Chrome' $chromeKey 'DownloadRestrictions' 'DWord' $dlRestriction $true
            Add-Spec 'Chrome' $chromeKey 'DeveloperToolsAvailability' 'DWord' 2 $true
            Add-Spec 'Chrome' $chromeKey 'ProxyMode' 'String' 'direct' $true
            Add-Spec 'Chrome' "$chromeKey\ExtensionInstallBlocklist" '1' 'String' '*' $true
            for ($i = 0; $i -lt $cleanAllowedExts.Count; $i++) {
                Add-Spec 'Chrome' "$chromeKey\ExtensionInstallAllowlist" "$($i + 1)" 'String' $cleanAllowedExts[$i] $true
            }

            $firefoxKey = "$root\Mozilla\Firefox"
            Add-Spec 'Firefox' "$firefoxKey\DNSOverHTTPS" 'Enabled' 'DWord' 0 $true
            Add-Spec 'Firefox' "$firefoxKey\DNSOverHTTPS" 'Locked' 'DWord' 1 $true
            Add-Spec 'Firefox' $firefoxKey 'DisablePrivateBrowsing' 'DWord' 1 $true
            Add-Spec 'Firefox' $firefoxKey 'BlockAboutConfig' 'DWord' 1 $true
            Add-Spec 'Firefox' $firefoxKey 'ExtensionSettings' 'String' $ffExtJson $true
        }
    }

    return ,$entries.ToArray()
}

function Save-LockdownBackup {
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$RegistrySpecs
    )

    # Preserve original pre-hardening baseline across idempotent re-runs of Apply.
    if (Test-Path -LiteralPath $BackupPath) {
        return $false
    }

    $parent = Split-Path -Path $BackupPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    $captured = New-Object System.Collections.Generic.List[object]
    foreach ($spec in $RegistrySpecs) {
        $existed = $false
        $origVal = $null
        $origType = $spec.Type

        if (Test-Path -LiteralPath $spec.Path) {
            try {
                $item = Get-Item -LiteralPath $spec.Path -ErrorAction Stop
                $names = $item.GetValueNames()
                if ($names -contains $spec.Name) {
                    $existed = $true
                    $origVal = $item.GetValue($spec.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $origType = $item.GetValueKind($spec.Name).ToString()
                }
            } catch {
                $existed = $false
            }
        }

        $captured.Add([PSCustomObject]@{
            Path          = $spec.Path
            Name          = $spec.Name
            Existed       = $existed
            OriginalValue = $origVal
            OriginalType  = $origType
        })
    }

    $payload = [PSCustomObject]@{
        SchemaVersion = 1
        CreatedAtUtc  = (Get-Date).ToUniversalTime().ToString('o')
        Registry      = $captured.ToArray()
    }

    $json = $payload | ConvertTo-Json -Depth 6
    Set-Content -LiteralPath $BackupPath -Value $json -Encoding UTF8
    return $true
}

function Read-LockdownBackup {
    param([Parameter(Mandatory = $true)][string]$BackupPath)

    if (-not (Test-Path -LiteralPath $BackupPath)) {
        return $null
    }
    $raw = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8
    return ($raw | ConvertFrom-Json)
}

# ---------------------------------------------------------------------------
# System Operations (All mutations guarded by $PSCmdlet.ShouldProcess)
# ---------------------------------------------------------------------------

function Normalize-LockdownAccountName {
    param([string]$Raw)
    if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
    $trimmed = $Raw.Trim()
    if ($trimmed.Contains('\')) {
        $parts = $trimmed.Split('\')
        return $parts[$parts.Length - 1].Trim().ToLowerInvariant()
    }
    return $trimmed.ToLowerInvariant()
}

function Test-AdminMembersSatisfyLockdown {
    param(
        [object[]]$Members = @(),
        [string[]]$ExemptAdminAccounts = @()
    )

    $exemptNorm = @{}
    if ($null -ne $ExemptAdminAccounts) {
        foreach ($ea in $ExemptAdminAccounts) {
            if ([string]::IsNullOrWhiteSpace($ea)) { continue }
            $exemptNorm[$ea.Trim().ToLowerInvariant()] = $true
            $short = Normalize-LockdownAccountName -Raw $ea
            if (-not [string]::IsNullOrWhiteSpace($short)) {
                $exemptNorm[$short] = $true
            }
        }
    }

    $acceptedSources = @('Local', 'MicrosoftAccount', 'AzureAD', 'ActiveDirectory', 'Unknown', '')
    foreach ($m in @($Members)) {
        if ($null -eq $m) { continue }
        $objClass = if ($m.PSObject.Properties['ObjectClass']) { "$($m.ObjectClass)" } else { 'User' }
        if ($objClass -ne '' -and $objClass -ne 'User') { continue }

        $enabledProp = $m.PSObject.Properties['Enabled']
        $isExplicitlyDisabled = ($null -ne $enabledProp -and $null -ne $enabledProp.Value -and $enabledProp.Value -eq $false)
        if ($isExplicitlyDisabled) { continue }

        $source = if ($m.PSObject.Properties['PrincipalSource']) { "$($m.PrincipalSource)" } else { '' }
        $sidVal = if ($m.PSObject.Properties['SID'] -and $null -ne $m.SID) {
            if ($m.SID.PSObject.Properties['Value']) { "$($m.SID.Value)" } else { "$($m.SID)" }
        } else { '' }
        $nameVal = if ($m.PSObject.Properties['Name']) { "$($m.Name)" } else { '' }

        $isExemptMatch = $false
        if ($exemptNorm.Count -gt 0) {
            if (-not [string]::IsNullOrWhiteSpace($sidVal) -and $exemptNorm.ContainsKey($sidVal.Trim().ToLowerInvariant())) {
                $isExemptMatch = $true
            } elseif (-not [string]::IsNullOrWhiteSpace($nameVal)) {
                $shortName = Normalize-LockdownAccountName -Raw $nameVal
                if ($exemptNorm.ContainsKey($nameVal.Trim().ToLowerInvariant()) -or $exemptNorm.ContainsKey($shortName)) {
                    $isExemptMatch = $true
                }
            }
        }

        if ($isExemptMatch) {
            return $true
        }

        if ($acceptedSources -contains $source) {
            # Local accounts must be confirmed enabled (Enabled=$true or unknown);
            # MicrosoftAccount / AzureAD / ActiveDirectory admins are not in Get-LocalUser
            # and are considered active unless explicitly marked Enabled=$false.
            if ($source -eq 'Local') {
                if ($null -eq $enabledProp -or $enabledProp.Value -eq $true) {
                    return $true
                }
            } else {
                return $true
            }
        }
    }

    return $false
}

function Test-ResolvableNonLocalAccount {
    param([Parameter(Mandatory = $true)][string]$AccountName)

    $trimmed = $AccountName.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) { return $false }
    try {
        if ($trimmed -match '^S-1-(5-21|12-1)-') {
            $sid = New-Object System.Security.Principal.SecurityIdentifier($trimmed)
            $null = $sid.Translate([System.Security.Principal.NTAccount])
            return $true
        }
        if ($trimmed.Contains('\')) {
            $nt = New-Object System.Security.Principal.NTAccount($trimmed)
            $null = $nt.Translate([System.Security.Principal.SecurityIdentifier])
            return $true
        }
        return $false
    } catch {
        return $false
    }
}

function Test-HasEnabledLocalAdmin {
    param(
        [string[]]$ExemptAdminAccounts = @(),
        [string[]]$KidAccountNames = @()
    )

    $kidNorm = @{}
    foreach ($ka in @($KidAccountNames)) {
        if ([string]::IsNullOrWhiteSpace($ka)) { continue }
        $kidNorm[$ka.Trim().ToLowerInvariant()] = $true
        $shortK = Normalize-LockdownAccountName -Raw $ka
        if (-not [string]::IsNullOrWhiteSpace($shortK)) {
            $kidNorm[$shortK] = $true
        }
    }

    # Pure read-only query; suppress inherited -WhatIf so module autoloading works cleanly.
    $WhatIfPreference = $false
    $resolvedMembers = New-Object System.Collections.Generic.List[object]
    $enumerated = $false
    try {
        $members = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop
        $enumerated = $true
        foreach ($m in $members) {
            $src = if ($m.PSObject.Properties['PrincipalSource']) { "$($m.PrincipalSource)" } else { '' }
            $enabled = $null
            if ($m.ObjectClass -eq 'User' -and $src -eq 'Local') {
                $user = Get-LocalUser -SID $m.SID.Value -ErrorAction SilentlyContinue
                if ($null -ne $user) {
                    $enabled = [bool]$user.Enabled
                }
            }
            $resolvedMembers.Add([PSCustomObject]@{
                ObjectClass     = "$($m.ObjectClass)"
                PrincipalSource = $src
                Name            = "$($m.Name)"
                SID             = if ($null -ne $m.SID) { "$($m.SID.Value)" } else { '' }
                Enabled         = $enabled
            })
        }
        if (Test-AdminMembersSatisfyLockdown -Members $resolvedMembers.ToArray() -ExemptAdminAccounts $ExemptAdminAccounts) {
            return $true
        }
    } catch {
        # Fallback to CIM/WMI Win32_GroupUser query when LocalAccounts cmdlets are unavailable.
        try {
            $group = Get-CimInstance -ClassName Win32_Group -Filter "SID='S-1-5-32-544'" -ErrorAction Stop | Select-Object -First 1
            if ($null -ne $group) {
                $links = Get-CimAssociatedInstance -InputObject $group -ResultClassName Win32_UserAccount -Association Win32_GroupUser -ErrorAction Stop
                $enumerated = $true
                foreach ($u in $links) {
                    $resolvedMembers.Add([PSCustomObject]@{
                        ObjectClass     = 'User'
                        PrincipalSource = if ($u.LocalAccount) { 'Local' } else { 'ActiveDirectory' }
                        Name            = "$($u.Caption)"
                        SID             = "$($u.SID)"
                        Enabled         = (-not [bool]$u.Disabled)
                    })
                }
                if (Test-AdminMembersSatisfyLockdown -Members $resolvedMembers.ToArray() -ExemptAdminAccounts $ExemptAdminAccounts) {
                    return $true
                }
            }
        } catch {
            # Continue to ExemptAdminAccounts & elevated token fallback below.
        }
    }

    # Honor explicit parent-configured -ExemptAdminAccounts (e.g. Microsoft/cloud admins or manually exempted accounts).
    if ($null -ne $ExemptAdminAccounts -and $ExemptAdminAccounts.Count -gt 0) {
        foreach ($ea in $ExemptAdminAccounts) {
            if ([string]::IsNullOrWhiteSpace($ea)) { continue }
            $trimmed = $ea.Trim()
            $short = Normalize-LockdownAccountName -Raw $trimmed
            if ($kidNorm.ContainsKey($trimmed.ToLowerInvariant()) -or $kidNorm.ContainsKey($short)) {
                continue
            }
            $localUser = $null
            try {
                if ($trimmed -match '^S-1-') {
                    $localUser = Get-LocalUser -SID $trimmed -ErrorAction SilentlyContinue
                } else {
                    $localUser = Get-LocalUser -Name $short -ErrorAction SilentlyContinue
                }
            } catch {
                $localUser = $null
            }
            if ($null -ne $localUser) {
                if ($localUser.Enabled) { return $true }
            } elseif (Test-ResolvableNonLocalAccount -AccountName $trimmed) {
                return $true
            }
        }
    }

    if (-not $enumerated -and (Test-IsAdministrator)) {
        return $true
    }
    return $false
}

function Get-GuestAccountObject {
    $WhatIfPreference = $false
    try {
        return (Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1)
    } catch {
        return $null
    }
}

function New-KidPolicyRegistryAcl {
    param([Parameter(Mandatory = $true)][string]$KidSid)

    if (-not ($KidSid -like 'S-1-5-21-*')) {
        throw "Refusing to build kid policy registry ACL for non-user SID '$KidSid'"
    }
    $acl = New-Object System.Security.AccessControl.RegistrySecurity
    $acl.SetAccessRuleProtection($true, $false)

    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.RegistryRights]::FullControl
    $read = [System.Security.AccessControl.RegistryRights]::ReadKey

    $sysSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $admSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $userSid = New-Object System.Security.Principal.SecurityIdentifier($KidSid)

    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($sysSid, $full, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($admSid, $full, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($userSid, $read, $inherit, $prop, $allow)))
    return $acl
}

function Invoke-HardenKidPolicyRegistryAcls {
    param([string[]]$KidSids = @())

    if ($null -eq $KidSids -or $KidSids.Count -eq 0) { return }
    foreach ($sid in $KidSids) {
        $trimmed = "$sid".Trim()
        if (-not ($trimmed -like 'S-1-5-21-*')) { continue }
        $targets = @(
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies",
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies\Microsoft\Edge",
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies\Google\Chrome",
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies\Mozilla\Firefox"
        )
        $acl = New-KidPolicyRegistryAcl -KidSid $trimmed
        foreach ($keyPath in $targets) {
            if (Test-Path -LiteralPath $keyPath) {
                if ($PSCmdlet.ShouldProcess($keyPath, 'Lock registry ACL (SYSTEM/Admins FullControl, Kid ReadKey only)')) {
                    Set-Acl -LiteralPath $keyPath -AclObject $acl
                }
            }
        }
    }
}

function Invoke-RevertKidPolicyRegistryAcls {
    param([string[]]$KidSids = @())

    if ($null -eq $KidSids -or $KidSids.Count -eq 0) { return }
    foreach ($sid in $KidSids) {
        $trimmed = "$sid".Trim()
        if (-not ($trimmed -like 'S-1-5-21-*')) { continue }
        $targets = @(
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies",
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies\Microsoft\Edge",
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies\Google\Chrome",
            "Registry::HKEY_USERS\$trimmed\SOFTWARE\Policies\Mozilla\Firefox"
        )
        foreach ($keyPath in $targets) {
            if (Test-Path -LiteralPath $keyPath) {
                if ($PSCmdlet.ShouldProcess($keyPath, 'Restore inherited registry ACL')) {
                    try {
                        $acl = Get-Acl -LiteralPath $keyPath -ErrorAction Stop
                        $acl.SetAccessRuleProtection($false, $false)
                        Set-Acl -LiteralPath $keyPath -AclObject $acl
                    } catch {
                        Write-Warning "Could not restore registry ACL on ${keyPath}: $($_.Exception.Message)"
                    }
                }
            }
        }
    }
}

function Invoke-ApplyRegistrySpecs {
    param([object[]]$Specs)

    foreach ($spec in $Specs) {
        if ($PSCmdlet.ShouldProcess("$($spec.Path)\$($spec.Name)", "Set $($spec.Type) = $($spec.Value)")) {
            if (-not (Test-Path -LiteralPath $spec.Path)) {
                New-Item -Path $spec.Path -Force | Out-Null
            }
            $propType = switch ($spec.Type) {
                'DWord'  { 'DWord' }
                'QWord'  { 'QWord' }
                'String' { 'String' }
                default  { 'String' }
            }
            New-ItemProperty -LiteralPath $spec.Path -Name $spec.Name -Value $spec.Value -PropertyType $propType -Force | Out-Null
        }
    }
}

function Invoke-RevertRegistrySpecs {
    param(
        [string]$BackupPath,
        [object[]]$Specs
    )

    $backup = Read-LockdownBackup -BackupPath $BackupPath
    if ($null -ne $backup -and $null -ne $backup.Registry) {
        foreach ($entry in $backup.Registry) {
            if ($entry.Existed) {
                if ($PSCmdlet.ShouldProcess("$($entry.Path)\$($entry.Name)", "Restore original value ($($entry.OriginalValue))")) {
                    if (-not (Test-Path -LiteralPath $entry.Path)) {
                        New-Item -Path $entry.Path -Force | Out-Null
                    }
                    New-ItemProperty -LiteralPath $entry.Path -Name $entry.Name -Value $entry.OriginalValue -PropertyType $entry.OriginalType -Force | Out-Null
                }
            } else {
                if (Test-Path -LiteralPath $entry.Path) {
                    if ($PSCmdlet.ShouldProcess("$($entry.Path)\$($entry.Name)", 'Remove TetherGuard registry value')) {
                        Remove-ItemProperty -LiteralPath $entry.Path -Name $entry.Name -ErrorAction SilentlyContinue
                    }
                }
            }
        }
        return
    }

    # No backup file present: only remove safe policy values without touching core UAC keys.
    foreach ($spec in $Specs) {
        if ($spec.SafeToDeleteIfNoBackup -and (Test-Path -LiteralPath $spec.Path)) {
            if ($PSCmdlet.ShouldProcess("$($spec.Path)\$($spec.Name)", 'Remove TetherGuard policy value')) {
                Remove-ItemProperty -LiteralPath $spec.Path -Name $spec.Name -ErrorAction SilentlyContinue
            }
        }
    }
}

function Get-LocalAdministratorNames {
    $WhatIfPreference = $false
    $names = New-Object System.Collections.Generic.List[string]
    try {
        $members = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop
        foreach ($m in $members) {
            if (-not [string]::IsNullOrWhiteSpace($m.Name)) {
                $names.Add($m.Name)
            }
        }
    } catch {
        # Best-effort fallback when LocalAccounts cmdlets are restricted
    }
    return ,$names.ToArray()
}

function Invoke-ApplyAccountHardening {
    param(
        [string[]]$KidAccountNames = @(),
        [string[]]$ExemptAdminAccounts = @()
    )

    if (-not (Test-HasEnabledLocalAdmin -ExemptAdminAccounts $ExemptAdminAccounts -KidAccountNames $KidAccountNames)) {
        if ($WhatIfPreference) {
            Write-Warning '[WHATIF] Could not verify an enabled Administrator (local, Microsoft Account, Entra ID, or AD) or -ExemptAdminAccounts entry in preview context; real Apply requires at least one exempt admin.'
        } else {
            throw 'Safety abort: could not verify an enabled Administrator (local, Microsoft Account, Entra ID, or AD) in S-1-5-32-544 or -ExemptAdminAccounts.'
        }
    }

    if ($KidAccountNames.Count -gt 0) {
        $adminNames = Get-LocalAdministratorNames
        $roleCheck = Test-KidAccountRoles -KidAccountNames $KidAccountNames -AdminAccountNames $adminNames
        if (-not $roleCheck.Valid) {
            $badList = $roleCheck.Violations -join ', '
            if ($WhatIfPreference) {
                Write-Warning "[WHATIF] Kid account(s) [$badList] are members of local Administrators (S-1-5-32-544). Demote them to Standard Users before running Apply."
            } else {
                throw "Safety abort: kid account(s) [$badList] are members of local Administrators (S-1-5-32-544). Demote them to Standard Users before applying lockdown."
            }
        }
    }

    $guest = Get-GuestAccountObject
    if ($guest -and $guest.Enabled) {
        if ($PSCmdlet.ShouldProcess("LocalUser $($guest.Name) ($($guest.SID.Value))", 'Disable built-in Guest account')) {
            Disable-LocalUser -SID $guest.SID.Value -ErrorAction Stop
        }
    }

    # Restrict SeSystemtimePrivilege strictly to Administrators (S-1-5-32-544) and LOCAL SERVICE (S-1-5-19)
    # so standard kid accounts cannot alter the system clock to evade curfews/budgets.
    if ($PSCmdlet.ShouldProcess('Local Security Policy (SeSystemtimePrivilege)', 'Restrict system time change privilege to Administrators and LOCAL SERVICE')) {
        $tmpInf = Join-Path $env:TEMP ("tg-time-" + [guid]::NewGuid().ToString('N') + '.inf')
        $tmpSdb = Join-Path $env:TEMP ("tg-time-" + [guid]::NewGuid().ToString('N') + '.sdb')
        try {
            $infContent = @(
                '[Unicode]',
                'Unicode=yes',
                '[Version]',
                'signature="$CHICAGO$"',
                'Revision=1',
                '[Privilege Rights]',
                'SeSystemtimePrivilege = *S-1-5-32-544,*S-1-5-19'
            ) -join "`r`n"
            Set-Content -LiteralPath $tmpInf -Value $infContent -Encoding Unicode
            $proc = Start-Process -FilePath 'secedit.exe' -ArgumentList @('/configure', '/db', $tmpSdb, '/cfg', $tmpInf, '/areas', 'USER_RIGHTS', '/quiet') -Wait -PassThru -NoNewWindow
            if ($proc.ExitCode -ne 0) {
                Write-Warning "secedit returned exit code $($proc.ExitCode) while hardening SeSystemtimePrivilege."
            }
        } finally {
            Remove-Item -LiteralPath $tmpInf -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $tmpSdb -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-ApplyFirewallRules {
    param(
        [string]$ResolvedAgentPath,
        [string]$ServerHostValue,
        [int]$TunnelPort,
        [string[]]$ProtectedUpstreamIps,
        [switch]$LanDnsAllowed
    )

    if (-not (Get-Command -Name 'New-NetFirewallRule' -ErrorAction SilentlyContinue)) {
        Write-Warning 'NetSecurity PowerShell module not available; skipping Firewall configuration.'
        return
    }

    # Clear existing TetherGuard rules first for strict idempotency.
    if ($PSCmdlet.ShouldProcess("Windows Firewall Group '$($script:FirewallGroup)'", 'Refresh TetherGuard firewall rules')) {
        Get-NetFirewallRule -Group $script:FirewallGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

        $excludeForDns = New-Object System.Collections.Generic.List[string]
        foreach ($ip in $ProtectedUpstreamIps) {
            if (-not [string]::IsNullOrWhiteSpace($ip)) { $excludeForDns.Add($ip.Trim()) }
        }
        if (Test-IsIpv4Address -Candidate $ServerHostValue) {
            $excludeForDns.Add($ServerHostValue.Trim())
        } elseif (-not [string]::IsNullOrWhiteSpace($ServerHostValue)) {
            Write-Warning "ServerHost '$($ServerHostValue.Trim())' is a DNS hostname rather than an IPv4 literal. The TetherGuard-Allow-Agent-Tunnel rule will allow guard-agent.exe outbound TCP on port $TunnelPort without a fixed IPv4 RemoteAddress. If this is a private/LAN-only hostname, pass -AllowLanDns or configure the server's LAN IP as a fallback address."
        }

        $blockedExternalDnsRanges = Get-ExcludedIpv4Ranges -ExcludeIpsOrCidrs $excludeForDns.ToArray() -IncludeLanExclusions:$LanDnsAllowed
        $blockedExternalDnsV6Ranges = Get-ExcludedIpv6Ranges -ExcludeIpsOrCidrs $excludeForDns.ToArray() -IncludeLanExclusions:$LanDnsAllowed
        $publicDohBypassIps = Get-PublicDohBypassIps -ProtectedUpstreamIps $ProtectedUpstreamIps

        # 1. Explicit ALLOW rules for guard-agent.exe (tunnel + upstream DoH/DoT)
        $tunnelParams = @{
            DisplayName = 'TetherGuard-Allow-Agent-Tunnel'
            Group       = $script:FirewallGroup
            Direction   = 'Outbound'
            Action      = 'Allow'
            Protocol    = 'TCP'
            RemotePort  = $TunnelPort
            Profile     = 'Any'
            Enabled     = 'True'
        }
        if (-not [string]::IsNullOrWhiteSpace($ResolvedAgentPath)) {
            $tunnelParams['Program'] = $ResolvedAgentPath
        }
        if (Test-IsIpv4Address -Candidate $ServerHostValue) {
            $tunnelParams['RemoteAddress'] = $ServerHostValue.Trim()
        }
        New-NetFirewallRule @tunnelParams | Out-Null

        $dohAllowParams = @{
            DisplayName = 'TetherGuard-Allow-Agent-Upstream-DoH'
            Group       = $script:FirewallGroup
            Direction   = 'Outbound'
            Action      = 'Allow'
            Protocol    = 'TCP'
            RemotePort  = @('443', '853', '53')
            Profile     = 'Any'
            Enabled     = 'True'
        }
        if (-not [string]::IsNullOrWhiteSpace($ResolvedAgentPath)) {
            $dohAllowParams['Program'] = $ResolvedAgentPath
        }
        New-NetFirewallRule @dohAllowParams | Out-Null

        $udpAllowParams = @{
            DisplayName = 'TetherGuard-Allow-Agent-Upstream-UDP'
            Group       = $script:FirewallGroup
            Direction   = 'Outbound'
            Action      = 'Allow'
            Protocol    = 'UDP'
            RemotePort  = @('53', '853')
            Profile     = 'Any'
            Enabled     = 'True'
        }
        if (-not [string]::IsNullOrWhiteSpace($ResolvedAgentPath)) {
            $udpAllowParams['Program'] = $ResolvedAgentPath
        }
        New-NetFirewallRule @udpAllowParams | Out-Null

        # 2. Block direct external DNS/DoT/DoQ (UDP/TCP 53 and UDP/TCP 853) outside loopback + protected upstream IPs
        New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DNS-UDP53' `
            -Group $script:FirewallGroup -Direction Outbound -Action Block `
            -Protocol UDP -RemotePort 53 -RemoteAddress $blockedExternalDnsRanges `
            -Profile Any -Enabled True | Out-Null

        New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DNS-TCP53' `
            -Group $script:FirewallGroup -Direction Outbound -Action Block `
            -Protocol TCP -RemotePort 53 -RemoteAddress $blockedExternalDnsRanges `
            -Profile Any -Enabled True | Out-Null

        New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DoT-TCP853' `
            -Group $script:FirewallGroup -Direction Outbound -Action Block `
            -Protocol TCP -RemotePort 853 -RemoteAddress $blockedExternalDnsRanges `
            -Profile Any -Enabled True | Out-Null

        New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DoQ-UDP853' `
            -Group $script:FirewallGroup -Direction Outbound -Action Block `
            -Protocol UDP -RemotePort 853 -RemoteAddress $blockedExternalDnsRanges `
            -Profile Any -Enabled True | Out-Null

        # 2b. Block direct external IPv6 DNS/DoT/DoQ (UDP/TCP 53 and UDP/TCP 853) outside loopback/link-local + protected upstream IPs
        if ($blockedExternalDnsV6Ranges.Count -gt 0) {
            New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DNS-IPv6-UDP53' `
                -Group $script:FirewallGroup -Direction Outbound -Action Block `
                -Protocol UDP -RemotePort 53 -RemoteAddress $blockedExternalDnsV6Ranges `
                -Profile Any -Enabled True | Out-Null

            New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DNS-IPv6-TCP53' `
                -Group $script:FirewallGroup -Direction Outbound -Action Block `
                -Protocol TCP -RemotePort 53 -RemoteAddress $blockedExternalDnsV6Ranges `
                -Profile Any -Enabled True | Out-Null

            New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DoT-IPv6-TCP853' `
                -Group $script:FirewallGroup -Direction Outbound -Action Block `
                -Protocol TCP -RemotePort 853 -RemoteAddress $blockedExternalDnsV6Ranges `
                -Profile Any -Enabled True | Out-Null

            New-NetFirewallRule -DisplayName 'TetherGuard-Block-External-DoQ-IPv6-UDP853' `
                -Group $script:FirewallGroup -Direction Outbound -Action Block `
                -Protocol UDP -RemotePort 853 -RemoteAddress $blockedExternalDnsV6Ranges `
                -Profile Any -Enabled True | Out-Null
        }

        # 3. Block well-known third-party public DoH/DoT bypass resolvers (strictly disjoint from upstream IPs)
        if ($publicDohBypassIps.Count -gt 0) {
            New-NetFirewallRule -DisplayName 'TetherGuard-Block-Public-DoH-TCP' `
                -Group $script:FirewallGroup -Direction Outbound -Action Block `
                -Protocol TCP -RemotePort @('443', '853', '53') -RemoteAddress $publicDohBypassIps `
                -Profile Any -Enabled True | Out-Null

            New-NetFirewallRule -DisplayName 'TetherGuard-Block-Public-DoH-UDP' `
                -Group $script:FirewallGroup -Direction Outbound -Action Block `
                -Protocol UDP -RemotePort @('443', '853', '53') -RemoteAddress $publicDohBypassIps `
                -Profile Any -Enabled True | Out-Null
        }
    }
}

function Invoke-RevertFirewallRules {
    if (-not (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue)) {
        return
    }
    if ($PSCmdlet.ShouldProcess("Windows Firewall Group '$($script:FirewallGroup)'", 'Remove all TetherGuard firewall rules')) {
        Get-NetFirewallRule -Group $script:FirewallGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }
}

function Invoke-ApplyServiceAndAclProvisioning {
    param(
        [string]$TargetDataDir,
        [string]$TargetBinDir,
        [string]$SvcName,
        [string]$ResolvedAgentPath,
        [string]$ResolvedHelperPath,
        [switch]$SkipServiceInstall
    )

    # 1. Harden DataDir ACL: SYSTEM + Administrators Full Control ONLY (protects master.key & guard-agent.db)
    if ($PSCmdlet.ShouldProcess($TargetDataDir, 'Create directory and lock NTFS ACL to SYSTEM and Administrators')) {
        if (-not (Test-Path -LiteralPath $TargetDataDir)) {
            New-Item -ItemType Directory -Path $TargetDataDir -Force | Out-Null
        }
        & icacls.exe $TargetDataDir /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
    }

    # 2. Harden BinDir ACL: SYSTEM + Administrators Full Control, Users Read & Execute ONLY (for guard-agent.exe --helper)
    if ($PSCmdlet.ShouldProcess($TargetBinDir, 'Create directory and set NTFS ACL (Admins Full, Users Read/Execute)')) {
        if (-not (Test-Path -LiteralPath $TargetBinDir)) {
            New-Item -ItemType Directory -Path $TargetBinDir -Force | Out-Null
        }
        & icacls.exe $TargetBinDir /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
    }

    # 3. Always harden an existing TetherGuardAgent Windows Service; only run --install when not skipped.
    $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if ($null -eq $svc -and -not $SkipServiceInstall -and -not [string]::IsNullOrWhiteSpace($ResolvedAgentPath) -and (Test-Path -LiteralPath $ResolvedAgentPath)) {
        if ($PSCmdlet.ShouldProcess($SvcName, "Install Windows service using $ResolvedAgentPath --install")) {
            & $ResolvedAgentPath --install | Out-Null
        }
        $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    }
    if ($null -ne $svc) {
        if ($PSCmdlet.ShouldProcess($SvcName, 'Configure SCM restart-on-failure recovery and tamper-resistant service SDDL')) {
            & sc.exe failure $SvcName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
            & sc.exe failureflag $SvcName 1 | Out-Null
            & sc.exe sdset $SvcName $script:ServiceHardenedSddl | Out-Null
        }
    }

    # 4. Register TetherGuardHelper logon Scheduled Task using the unified guard-agent.exe --helper mode
    if (-not $SkipServiceInstall -and -not [string]::IsNullOrWhiteSpace($ResolvedHelperPath) -and (Test-Path -LiteralPath $ResolvedHelperPath)) {
        if (Get-Command -Name 'Register-ScheduledTask' -ErrorAction SilentlyContinue) {
            if ($PSCmdlet.ShouldProcess("$($script:HelperTaskFolder)$($script:HelperTaskName)", "Register logon task for $ResolvedHelperPath --helper")) {
                $action = New-ScheduledTaskAction -Execute $ResolvedHelperPath -Argument '--helper'
                $trigger = New-ScheduledTaskTrigger -AtLogOn
                $principal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\Users' -RunLevel Limited
                $settings = New-ScheduledTaskSettingsSet `
                    -AllowStartIfOnBatteries `
                    -DontStopIfGoingOnBatteries `
                    -MultipleInstances Parallel `
                    -RestartCount 3 `
                    -RestartInterval (New-TimeSpan -Minutes 1) `
                    -ExecutionTimeLimit ([TimeSpan]::Zero)
                Register-ScheduledTask -TaskPath $script:HelperTaskFolder -TaskName $script:HelperTaskName `
                    -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
            }
        }
    }
}

function Invoke-RevertServiceAndHelperTask {
    if (Get-Command -Name 'Unregister-ScheduledTask' -ErrorAction SilentlyContinue) {
        $task = $null
        try {
            $savedWhatIf = $WhatIfPreference
            $WhatIfPreference = $false
            try {
                $task = Get-ScheduledTask -TaskPath $script:HelperTaskFolder -TaskName $script:HelperTaskName -ErrorAction SilentlyContinue
            } finally {
                $WhatIfPreference = $savedWhatIf
            }
        } catch {
            $task = $null
        }
        if ($null -ne $task) {
            if ($PSCmdlet.ShouldProcess("$($script:HelperTaskFolder)$($script:HelperTaskName)", 'Unregister TetherGuardHelper logon scheduled task')) {
                Unregister-ScheduledTask -TaskPath $script:HelperTaskFolder -TaskName $script:HelperTaskName -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
    }
}

function Invoke-VerifyCompliance {
    param(
        [object[]]$Specs,
        [string]$SvcName,
        [string[]]$KidAccountNames = @(),
        [string[]]$ExemptAdminAccounts = @(),
        [switch]$SkipFirewallCheck,
        [switch]$SkipAccountCheck
    )

    $results = New-Object System.Collections.Generic.List[object]

    foreach ($spec in $Specs) {
        $actual = $null
        $ok = $false
        if (Test-Path -LiteralPath $spec.Path) {
            try {
                $props = Get-ItemProperty -LiteralPath $spec.Path -Name $spec.Name -ErrorAction Stop
                $actual = $props.($spec.Name)
                $ok = ("$actual" -eq "$($spec.Value)")
            } catch {
                $ok = $false
            }
        }
        $results.Add([PSCustomObject]@{
            Section  = $spec.Section
            Check    = "$($spec.Path)\$($spec.Name)"
            Expected = "$($spec.Value)"
            Actual   = if ($null -eq $actual) { '<missing>' } else { "$actual" }
            Passed   = $ok
        })
    }

    if (-not $SkipAccountCheck) {
        $hasAdmin = Test-HasEnabledLocalAdmin -ExemptAdminAccounts $ExemptAdminAccounts -KidAccountNames $KidAccountNames
        $results.Add([PSCustomObject]@{
            Section  = 'Accounts'
            Check    = 'At least one enabled Administrator or Exempt Admin present'
            Expected = '>= 1 enabled/exempt admin'
            Actual   = if ($hasAdmin) { 'Verified' } else { 'None verified' }
            Passed   = $hasAdmin
        })

        $guest = Get-GuestAccountObject
        $guestDisabled = ($null -eq $guest) -or (-not $guest.Enabled)
        $results.Add([PSCustomObject]@{
            Section  = 'Accounts'
            Check    = 'Built-in Guest (-501) disabled'
            Expected = 'Disabled'
            Actual   = if ($guestDisabled) { 'Disabled' } else { 'Enabled' }
            Passed   = $guestDisabled
        })

        if ($KidAccountNames.Count -gt 0) {
            $adminNames = Get-LocalAdministratorNames
            $roleCheck = Test-KidAccountRoles -KidAccountNames $KidAccountNames -AdminAccountNames $adminNames
            $results.Add([PSCustomObject]@{
                Section  = 'Accounts'
                Check    = "Kid accounts are Standard Users ($($KidAccountNames -join ', '))"
                Expected = 'Standard Users (not in S-1-5-32-544)'
                Actual   = if ($roleCheck.Valid) { 'Standard Users' } else { "Admins: $($roleCheck.Violations -join ', ')" }
                Passed   = $roleCheck.Valid
            })
        }
    }

    if (-not $SkipFirewallCheck -and (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue)) {
        $fwRules = @(Get-NetFirewallRule -Group $script:FirewallGroup -ErrorAction SilentlyContinue)
        $ruleNames = @($fwRules | ForEach-Object { $_.DisplayName })
        $requiredRules = @(
            'TetherGuard-Allow-Agent-Tunnel',
            'TetherGuard-Allow-Agent-Upstream-DoH',
            'TetherGuard-Allow-Agent-Upstream-UDP',
            'TetherGuard-Block-External-DNS-UDP53',
            'TetherGuard-Block-External-DNS-TCP53',
            'TetherGuard-Block-External-DoT-TCP853',
            'TetherGuard-Block-External-DoQ-UDP853',
            'TetherGuard-Block-External-DNS-IPv6-UDP53',
            'TetherGuard-Block-External-DNS-IPv6-TCP53',
            'TetherGuard-Block-External-DoT-IPv6-TCP853',
            'TetherGuard-Block-External-DoQ-IPv6-UDP853'
        )
        $missing = @($requiredRules | Where-Object { $ruleNames -notcontains $_ })
        $results.Add([PSCustomObject]@{
            Section  = 'Firewall'
            Check    = "Windows Firewall Group '$($script:FirewallGroup)' rules (Allow agent + Block IPv4/IPv6 UDP/TCP 53 & 853)"
            Expected = '>= 11 required rules'
            Actual   = if ($missing.Count -eq 0) { "$($fwRules.Count) rules (all required present)" } else { "$($fwRules.Count) rules; missing: $($missing -join ', ')" }
            Passed   = ($missing.Count -eq 0)
        })
    }

    $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    $results.Add([PSCustomObject]@{
        Section  = 'Service'
        Check    = "Windows Service '$SvcName'"
        Expected = 'Installed'
        Actual   = if ($null -ne $svc) { $svc.Status.ToString() } else { '<not installed>' }
        Passed   = ($null -ne $svc)
    })

    return ,$results.ToArray()
}

# ---------------------------------------------------------------------------
# Entrypoint Execution (Skipped when dot-sourced with -LoadFunctionsOnly)
# ---------------------------------------------------------------------------

if ($LoadFunctionsOnly) {
    return
}

$effectiveMode = if ($Revert) { 'Revert' } else { $Mode }

# Normalize comma-separated string arrays passed via `powershell.exe -File ... -KidAccounts "kid1,kid2"`
function Split-CsvArray {
    param([string[]]$Values)
    $out = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Values) { return ,$out.ToArray() }
    foreach ($item in $Values) {
        if ([string]::IsNullOrWhiteSpace($item)) { continue }
        foreach ($part in ($item -split ',')) {
            $trimmed = $part.Trim()
            if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
                $out.Add($trimmed)
            }
        }
    }
    return ,$out.ToArray()
}

$KidAccounts = Split-CsvArray -Values $KidAccounts
$ExemptAdminAccounts = Split-CsvArray -Values $ExemptAdminAccounts
$UpstreamDnsIps = Split-CsvArray -Values $UpstreamDnsIps
$AllowedExtensionIds = Split-CsvArray -Values $AllowedExtensionIds

$resolvedAgentPath = if ([string]::IsNullOrWhiteSpace($AgentBinaryPath)) {
    Join-Path $BinDir 'guard-agent.exe'
} else {
    $AgentBinaryPath
}
$resolvedHelperPath = if ([string]::IsNullOrWhiteSpace($HelperBinaryPath)) {
    $resolvedAgentPath
} else {
    $HelperBinaryPath
}
$backupPath = Join-Path $DataDir 'lockdown-backup.json'

function Mount-OfflineKidUserHives {
    param([string[]]$KidSids = @())

    $loaded = New-Object System.Collections.Generic.List[string]
    if ($WhatIfPreference -or $null -eq $KidSids -or $KidSids.Count -eq 0) {
        return ,$loaded.ToArray()
    }
    foreach ($sid in $KidSids) {
        $hiveKey = "Registry::HKEY_USERS\$sid"
        if (Test-Path -LiteralPath $hiveKey) {
            continue
        }
        $profileReg = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
        if (Test-Path -LiteralPath $profileReg) {
            try {
                $profPath = (Get-ItemProperty -LiteralPath $profileReg -Name 'ProfileImagePath' -ErrorAction Stop).ProfileImagePath
                $ntuser = Join-Path $profPath 'NTUSER.DAT'
                if (Test-Path -LiteralPath $ntuser) {
                    $proc = Start-Process -FilePath 'reg.exe' -ArgumentList @('load', "HKU\$sid", $ntuser) -Wait -PassThru -NoNewWindow
                    if ($proc.ExitCode -eq 0) {
                        $loaded.Add($sid)
                    }
                }
            } catch {
                Write-Warning "Could not load offline hive for SID ${sid}: $($_.Exception.Message)"
            }
        }
    }
    return ,$loaded.ToArray()
}

function Dismount-OfflineKidUserHives {
    param([string[]]$LoadedSids = @())

    if ($null -eq $LoadedSids -or $LoadedSids.Count -eq 0) {
        return
    }
    [gc]::Collect()
    [gc]::WaitForPendingFinalizers()
    foreach ($sid in $LoadedSids) {
        try {
            $null = Start-Process -FilePath 'reg.exe' -ArgumentList @('unload', "HKU\$sid") -Wait -PassThru -NoNewWindow
        } catch {
            Write-Warning "Could not unload offline hive for SID ${sid}: $($_.Exception.Message)"
        }
    }
}

$resolvedKidSids = if (-not $MachineWideBrowserPolicies -and $KidAccounts.Count -gt 0) {
    Resolve-KidAccountSids -KidAccountNames $KidAccounts
} else {
    @()
}

$registrySpecs = Get-LockdownRegistrySpec `
    -BlockAllDownloads:$BlockAllDownloads `
    -AutoDenyStandardUserUac:$AutoDenyStandardUserUac `
    -SkipBrowserPolicies:$SkipBrowserPolicies `
    -SkipAccountHardening:$SkipAccountHardening `
    -KidSids $resolvedKidSids `
    -AllowedExtensionIds $AllowedExtensionIds `
    -MachineWideBrowserPolicies:$MachineWideBrowserPolicies

if ($effectiveMode -eq 'Verify') {
    $tempMounted = Mount-OfflineKidUserHives -KidSids $resolvedKidSids
    try {
        $report = Invoke-VerifyCompliance `
            -Specs $registrySpecs `
            -SvcName $ServiceName `
            -KidAccountNames $KidAccounts `
            -ExemptAdminAccounts $ExemptAdminAccounts `
            -SkipFirewallCheck:$SkipFirewall `
            -SkipAccountCheck:$SkipAccountHardening
    } finally {
        Dismount-OfflineKidUserHives -LoadedSids $tempMounted
    }
    $passedCount = @($report | Where-Object { $_.Passed }).Count
    $totalCount = $report.Count
    Write-Output "TetherGuard Lockdown Compliance: $passedCount / $totalCount checks passed."
    $report | Format-Table Section, Passed, Expected, Actual, Check -AutoSize
    if ($passedCount -lt $totalCount) {
        exit 1
    }
    exit 0
}

# Mutating modes (Apply / Revert) require elevation unless running in -WhatIf preview mode.
if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    throw "Mode '$effectiveMode' requires an elevated Administrator or SYSTEM PowerShell session (or pass -WhatIf for a dry-run preview)."
}

if ($effectiveMode -eq 'Apply') {
    if (-not $SkipAccountHardening) {
        Invoke-ApplyAccountHardening -KidAccountNames $KidAccounts -ExemptAdminAccounts $ExemptAdminAccounts
    }

    $tempMounted = Mount-OfflineKidUserHives -KidSids $resolvedKidSids
    try {
        if (-not $WhatIfPreference) {
            $savedNew = Save-LockdownBackup -BackupPath $backupPath -RegistrySpecs $registrySpecs
            if ($savedNew) {
                Write-Verbose "Saved pre-hardening baseline snapshot to '$backupPath'."
            } else {
                Write-Verbose "Existing baseline snapshot preserved at '$backupPath'."
            }
        } else {
            Write-Output "[WHATIF] Would preserve or save baseline snapshot at '$backupPath'."
        }

        Invoke-ApplyRegistrySpecs -Specs $registrySpecs
        if (-not $SkipBrowserPolicies -and -not $MachineWideBrowserPolicies -and @($resolvedKidSids).Count -gt 0) {
            Invoke-HardenKidPolicyRegistryAcls -KidSids $resolvedKidSids
        }
    } finally {
        Dismount-OfflineKidUserHives -LoadedSids $tempMounted
    }

    if (-not $SkipFirewall) {
        Invoke-ApplyFirewallRules `
            -ResolvedAgentPath $resolvedAgentPath `
            -ServerHostValue $ServerHost `
            -TunnelPort $ServerTunnelPort `
            -ProtectedUpstreamIps $UpstreamDnsIps `
            -LanDnsAllowed:$AllowLanDns
    }

    Invoke-ApplyServiceAndAclProvisioning `
        -TargetDataDir $DataDir `
        -TargetBinDir $BinDir `
        -SvcName $ServiceName `
        -ResolvedAgentPath $resolvedAgentPath `
        -ResolvedHelperPath $resolvedHelperPath `
        -SkipServiceInstall:$SkipServiceSetup

    Write-Output "TetherGuard Windows hardening ($effectiveMode) completed."
} elseif ($effectiveMode -eq 'Revert') {
    $tempMounted = Mount-OfflineKidUserHives -KidSids $resolvedKidSids
    try {
        if (-not $MachineWideBrowserPolicies -and @($resolvedKidSids).Count -gt 0) {
            Invoke-RevertKidPolicyRegistryAcls -KidSids $resolvedKidSids
        }
        Invoke-RevertRegistrySpecs -BackupPath $backupPath -Specs $registrySpecs
    } finally {
        Dismount-OfflineKidUserHives -LoadedSids $tempMounted
    }

    if (-not $SkipFirewall) {
        Invoke-RevertFirewallRules
    }

    if (-not $SkipServiceSetup) {
        Invoke-RevertServiceAndHelperTask
    }

    Write-Output "TetherGuard Windows hardening ($effectiveMode) completed."
}
