#requires -Version 5.1
<#
.SYNOPSIS
    Evidence-first Windows 11 network and dev-stack hardening.

.DESCRIPTION
    Public-safe successor to the private network-dev-stack.ps1 baseline.
    Audit is the default and performs no configuration writes. Apply mode
    changes only the selected, documented controls and verifies registry
    writes by reading them back. HypervisorPlatform is opt-in.

    Runtime evidence is written as JSON Lines to -LogPath. Never commit a
    generated evidence file: it can contain interface aliases, DNS servers,
    and other host-specific metadata.

.PARAMETER Mode
    Audit (default): read and report only. Apply: perform selected changes.

.PARAMETER LogPath
    Destination for the new JSONL evidence file. The default is a new,
    UTC-stamped file in the current directory. Existing files are refused.

.PARAMETER EnableHypervisorPlatform
    In Apply mode, opt in to enabling the HypervisorPlatform optional
    feature. It may require a restart. Audit mode never enables it.

.PARAMETER SkipFirewallLogging
    Skip the Windows Firewall logging policy. Useful for non-elevated
    registry-only runs and for isolated HKCU tests.

.PARAMETER TcpParametersPath
    Registry provider path for the TCP/IP controls. Default targets HKLM.
    Override only for a test hive or an explicitly supported layout.

.PARAMETER NetBtParametersPath
    Registry provider path for the NetBT control. Default targets HKLM.
    Override only for a test hive or an explicitly supported layout.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\src\NetworkDevStack.ps1 -Mode Audit

.EXAMPLE
    .\src\NetworkDevStack.ps1 -Mode Apply -WhatIf -LogPath .\evidence\plan.jsonl

.EXAMPLE
    .\src\NetworkDevStack.ps1 -Mode Apply -EnableHypervisorPlatform -LogPath .\evidence\apply.jsonl

.NOTES
    MIT License. Documentation: CC BY-SA 4.0. Author: @amnesiacpy.
    This script does not restart the computer, reset networking, or flush DNS.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Audit', 'Apply')]
    [string]$Mode = 'Audit',

    [string]$LogPath,

    [switch]$EnableHypervisorPlatform,

    [switch]$SkipFirewallLogging,

    [string]$TcpParametersPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters',

    [string]$NetBtParametersPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Schema = 'nds.evidence.v1'
$script:RunId = [guid]::NewGuid().ToString('N')
$script:Cmdlet = $PSCmdlet
$script:LogWriter = $null
$script:Failures = 0
$script:Counts = @{}

$script:TcpPolicy = @(
    [ordered]@{ Name = 'DisableIPSourceRouting';  Value = 2; Rationale = 'Disable IPv4 source routing (highest protection).' }
    [ordered]@{ Name = 'EnableICMPRedirect';       Value = 0; Rationale = 'Ignore ICMP redirects that alter host routes.' }
    [ordered]@{ Name = 'EnableDeadGWDetect';       Value = 0; Rationale = 'Disable automatic dead-gateway detection.' }
    [ordered]@{ Name = 'PerformRouterDiscovery';   Value = 0; Rationale = 'Disable IRDP default-gateway discovery.' }
)

$script:NetBtPolicy = @(
    [ordered]@{ Name = 'NoNameReleaseOnDemand'; Value = 1; Rationale = 'Ignore unauthenticated NetBIOS name-release requests except from WINS servers.' }
)

function Test-IsElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-RequiresElevation {
    if (-not $SkipFirewallLogging) { return $true }
    if ($EnableHypervisorPlatform) { return $true }
    foreach ($path in @($TcpParametersPath, $NetBtParametersPath)) {
        if ($path -match '^(HKLM:|HKEY_LOCAL_MACHINE|Registry::HKEY_LOCAL_MACHINE)') { return $true }
    }
    return $false
}

function Initialize-EvidenceLog {
    param([Parameter(Mandatory = $true)][string]$Path)

    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $parent = Split-Path -Parent $resolved
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop | Out-Null
    }
    if (Test-Path -LiteralPath $resolved) {
        throw "Evidence path already exists; refusing to overwrite: $resolved"
    }
    $stream = [System.IO.File]::Open($resolved, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
    $script:LogWriter = New-Object System.IO.StreamWriter($stream, (New-Object System.Text.UTF8Encoding($false)))
    $script:LogWriter.AutoFlush = $true
    $script:ResolvedLogPath = $resolved
}

function Write-Evidence {
    param(
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO',
        [Parameter(Mandatory = $true)][string]$Event,
        [Parameter(Mandatory = $true)][string]$Component,
        [Parameter(Mandatory = $true)][string]$Outcome,
        [Parameter(Mandatory = $true)][string]$Message,
        [System.Collections.IDictionary]$Data = @{}
    )

    $record = [ordered]@{
        schema    = $script:Schema
        timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        runId     = $script:RunId
        mode      = $Mode
        level     = $Level
        event     = $Event
        component = $Component
        outcome   = $Outcome
        message   = $Message
        data      = $Data
    }
    $json = ConvertTo-Json -InputObject $record -Depth 8 -Compress
    if ($null -ne $script:LogWriter) {
        $script:LogWriter.WriteLine($json)
    }
    if (-not $script:Counts.ContainsKey($Outcome)) { $script:Counts[$Outcome] = 0 }
    $script:Counts[$Outcome]++
    if ($Level -eq 'ERROR') { $script:Failures++ }
    Write-Host ('[{0}] {1}/{2}: {3}' -f $record.timestamp, $Component, $Outcome, $Message)
}

function Get-DwordState {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $state = [ordered]@{ Path = $Path; Name = $Name; Exists = $false; Value = $null; Kind = $null }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return [pscustomobject]$state
    }
    $key = Get-Item -LiteralPath $Path -ErrorAction Stop
    $names = @($key.GetValueNames())
    if ($names -contains $Name) {
        $state.Exists = $true
        $state.Kind = $key.GetValueKind($Name).ToString()
        $state.Value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
    return [pscustomobject]$state
}

function Invoke-RegistryPolicy {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][object[]]$Policy
    )

    foreach ($entry in $Policy) {
        $name = [string]$entry.Name
        $expected = [int]$entry.Value
        try {
            $state = Get-DwordState -Path $Path -Name $name
            if ($state.Exists -and $state.Kind -eq 'DWord' -and [int64]$state.Value -eq $expected) {
                Write-Evidence -Event 'registry.compliant' -Component 'registry' -Outcome 'COMPLIANT' `
                    -Message ("{0}\{1} already equals DWORD {2}" -f $Path, $name, $expected) `
                    -Data ([ordered]@{ path = $Path; name = $name; prior = $state.Value; expected = $expected; kind = $state.Kind })
                continue
            }

            if ($Mode -eq 'Audit') {
                if ($state.Exists) {
                    $message = "{0}\{1} is non-compliant: current value {2} ({3}); expected DWORD {4}" -f $Path, $name, $state.Value, $state.Kind, $expected
                }
                else {
                    $message = "{0}\{1} is not present; policy expects DWORD {2}" -f $Path, $name, $expected
                }
                Write-Evidence -Event 'registry.drift' -Component 'registry' -Outcome 'DRIFT' -Message $message `
                    -Data ([ordered]@{ path = $Path; name = $name; exists = $state.Exists; prior = $state.Value; kind = $state.Kind; expected = $expected })
                continue
            }

            $target = '{0}\{1}' -f $Path, $name
            $action = 'Set DWORD value to {0}' -f $expected
            if ($script:Cmdlet.ShouldProcess($target, $action)) {
                New-ItemProperty -Path $Path -Name $name -Value $expected -PropertyType DWord -Force -ErrorAction Stop | Out-Null
                $after = Get-DwordState -Path $Path -Name $name
                if (-not $after.Exists -or $after.Kind -ne 'DWord' -or [int64]$after.Value -ne $expected) {
                    throw "Read-back verification failed for $target after writing."
                }
                Write-Evidence -Event 'registry.changed' -Component 'registry' -Outcome 'CHANGED' `
                    -Message ("{0} set to DWORD {1} and verified by read-back" -f $target, $expected) `
                    -Data ([ordered]@{ path = $Path; name = $name; existed = $state.Exists; prior = $state.Value; priorKind = $state.Kind; new = $after.Value; kind = $after.Kind; expected = $expected })
            }
            else {
                Write-Evidence -Event 'registry.whatif' -Component 'registry' -Outcome 'WHATIF' `
                    -Message ("Plan only: would set {0} to DWORD {1}" -f $target, $expected) `
                    -Data ([ordered]@{ path = $Path; name = $name; prior = $state.Value; expected = $expected })
            }
        }
        catch {
            $target = '{0}\{1}' -f $Path, $name
            Write-Evidence -Level 'ERROR' -Event 'registry.failed' -Component 'registry' -Outcome 'FAILED' `
                -Message ("{0} failed: {1}" -f $target, $_.Exception.Message) `
                -Data ([ordered]@{ path = $Path; name = $name; expected = $expected; errorType = $_.Exception.GetType().FullName })
        }
    }
}

function Get-FirewallLogState {
    $rows = @()
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop | Sort-Object Name)
    foreach ($profile in $profiles) {
        $row = [ordered]@{
            name       = [string]$profile.Name
            enabled    = [bool]$profile.Enabled
            logBlocked = [bool]$profile.LogBlocked
            logMaxKb   = [int64]$profile.LogMaxSizeKilobytes
        }
        $rows += [pscustomobject]$row
    }
    return $rows
}

function Invoke-FirewallLoggingPolicy {
    if ($SkipFirewallLogging) {
        Write-Evidence -Event 'firewall.skipped' -Component 'firewall' -Outcome 'SKIPPED' -Message 'Firewall logging policy skipped by -SkipFirewallLogging.'
        return
    }

    try {
        $before = @(Get-FirewallLogState)
        foreach ($row in $before) {
            Write-Evidence -Event 'firewall.observed' -Component 'firewall' -Outcome 'OBSERVED' `
                -Message ("Observed logging state for profile {0}" -f $row.name) `
                -Data ([ordered]@{ profile = $row.name; enabled = $row.enabled; logBlocked = $row.logBlocked; logMaxKb = $row.logMaxKb })
        }
    }
    catch {
        if ($Mode -eq 'Audit') {
            Write-Evidence -Level 'WARN' -Event 'firewall.unavailable' -Component 'firewall' -Outcome 'UNAVAILABLE' `
                -Message ("Audit could not read firewall logging state (elevation or WMI access may be required): {0}" -f $_.Exception.Message) `
                -Data ([ordered]@{ errorType = $_.Exception.GetType().FullName })
            return
        }
        Write-Evidence -Level 'WARN' -Event 'firewall.preflight_unavailable' -Component 'firewall' -Outcome 'UNAVAILABLE' `
            -Message ("Apply could not snapshot firewall logging before the change: {0}" -f $_.Exception.Message) `
            -Data ([ordered]@{ errorType = $_.Exception.GetType().FullName })
        $before = @()
    }

    if ($Mode -eq 'Audit') {
        foreach ($row in $before) {
            if ($row.logBlocked -and $row.logMaxKb -eq 32767) {
                Write-Evidence -Event 'firewall.compliant' -Component 'firewall' -Outcome 'COMPLIANT' `
                    -Message ("Profile {0} logs blocked connections at 32767 KB" -f $row.name) `
                    -Data ([ordered]@{ profile = $row.name; logBlocked = $row.logBlocked; logMaxKb = $row.logMaxKb })
            }
            else {
                Write-Evidence -Event 'firewall.drift' -Component 'firewall' -Outcome 'DRIFT' `
                    -Message ("Profile {0} differs from logging policy: blocked={1}, maxKb={2}" -f $row.name, $row.logBlocked, $row.logMaxKb) `
                    -Data ([ordered]@{ profile = $row.name; logBlocked = $row.logBlocked; logMaxKb = $row.logMaxKb; expectedLogBlocked = $true; expectedLogMaxKb = 32767 })
            }
        }
        return
    }

    try {
        if ($script:Cmdlet.ShouldProcess('All Windows Firewall profiles', 'Enable dropped-connection logging and set max log size to 32767 KB')) {
            $priorData = @($before | ForEach-Object { [ordered]@{ profile = $_.name; logBlocked = $_.logBlocked; logMaxKb = $_.logMaxKb } })
            Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 32767 -ErrorAction Stop
            $after = @(Get-FirewallLogState)
            if ($after.Count -eq 0) { throw 'No firewall profiles were returned during read-back.' }
            foreach ($row in $after) {
                if (-not $row.logBlocked -or $row.logMaxKb -ne 32767) {
                    throw ("Firewall read-back verification failed for profile {0}: blocked={1}, maxKb={2}" -f $row.name, $row.logBlocked, $row.logMaxKb)
                }
            }
            Write-Evidence -Event 'firewall.changed' -Component 'firewall' -Outcome 'CHANGED' `
                -Message 'Firewall dropped-connection logging enabled and 32767 KB max log size verified on every profile.' `
                -Data ([ordered]@{ prior = $priorData; result = @($after | ForEach-Object { [ordered]@{ profile = $_.name; logBlocked = $_.logBlocked; logMaxKb = $_.logMaxKb } }) })
        }
        else {
            Write-Evidence -Event 'firewall.whatif' -Component 'firewall' -Outcome 'WHATIF' `
                -Message 'Plan only: would enable dropped-connection logging and set max log size to 32767 KB on all profiles.'
        }
    }
    catch {
        Write-Evidence -Level 'ERROR' -Event 'firewall.failed' -Component 'firewall' -Outcome 'FAILED' `
            -Message ("Firewall logging policy failed: {0}" -f $_.Exception.Message) `
            -Data ([ordered]@{ errorType = $_.Exception.GetType().FullName })
    }
}

function Get-OptionalFeatureRows {
    $names = @('HypervisorPlatform', 'VirtualMachinePlatform', 'Microsoft-Windows-Subsystem-Linux')
    $items = @(Get-CimInstance -ClassName Win32_OptionalFeature -ErrorAction Stop | Where-Object { $names -contains $_.Name } | Sort-Object Name)
    $rows = @()
    foreach ($item in $items) {
        $rows += [pscustomobject][ordered]@{ name = [string]$item.Name; installState = [int]$item.InstallState }
    }
    return $rows
}

function Invoke-OptionalFeaturePolicy {
    $rows = @()
    try {
        $rows = @(Get-OptionalFeatureRows)
        foreach ($row in $rows) {
            Write-Evidence -Event 'feature.observed' -Component 'features' -Outcome 'OBSERVED' `
                -Message ("Optional feature {0} InstallState={1}" -f $row.name, $row.installState) `
                -Data ([ordered]@{ feature = $row.name; installState = $row.installState })
        }
    }
    catch {
        Write-Evidence -Level 'WARN' -Event 'feature.unavailable' -Component 'features' -Outcome 'UNAVAILABLE' `
            -Message ("Optional feature inventory unavailable: {0}" -f $_.Exception.Message) `
            -Data ([ordered]@{ errorType = $_.Exception.GetType().FullName })
        if ($EnableHypervisorPlatform) {
            Write-Evidence -Level 'ERROR' -Event 'feature.failed' -Component 'features' -Outcome 'FAILED' -Message 'Cannot evaluate HypervisorPlatform because the optional feature inventory is unavailable.'
        }
        return
    }

    $target = @($rows | Where-Object { $_.name -eq 'HypervisorPlatform' } | Select-Object -First 1)
    if ($target.Count -eq 0) {
        if ($EnableHypervisorPlatform) {
            Write-Evidence -Level 'ERROR' -Event 'feature.failed' -Component 'features' -Outcome 'FAILED' -Message 'HypervisorPlatform is not offered by this Windows image.'
        }
        return
    }
    $state = [int]$target[0].installState

    if (-not $EnableHypervisorPlatform) {
        if ($Mode -eq 'Apply') {
            Write-Evidence -Event 'feature.skipped' -Component 'features' -Outcome 'SKIPPED' -Message 'HypervisorPlatform remains unchanged; pass -EnableHypervisorPlatform to opt in.'
        }
        return
    }

    if ($state -eq 1) {
        Write-Evidence -Event 'feature.compliant' -Component 'features' -Outcome 'COMPLIANT' -Message 'HypervisorPlatform is already enabled; no action taken.'
        return
    }
    if ($Mode -eq 'Audit') {
        Write-Evidence -Event 'feature.drift' -Component 'features' -Outcome 'DRIFT' -Message ("HypervisorPlatform is requested but InstallState={0}; Apply mode is required." -f $state) `
            -Data ([ordered]@{ feature = 'HypervisorPlatform'; installState = $state; expected = 1 })
        return
    }

    if ($script:Cmdlet.ShouldProcess('Windows optional feature HypervisorPlatform', 'Enable feature with -All -NoRestart')) {
        try {
            $result = Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart -ErrorAction Stop
            $after = @(Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='HypervisorPlatform'" -ErrorAction Stop | Select-Object -First 1)
            $afterState = if ($after.Count -gt 0) { [int]$after[0].InstallState } else { $null }
            Write-Evidence -Event 'feature.enable_submitted' -Component 'features' -Outcome 'CHANGED' `
                -Message ("HypervisorPlatform enable completed; RestartNeeded={0}; InstallState={1}. No restart was performed." -f [bool]$result.RestartNeeded, $afterState) `
                -Data ([ordered]@{ feature = 'HypervisorPlatform'; priorState = $state; restartNeeded = [bool]$result.RestartNeeded; postState = $afterState })
        }
        catch {
            Write-Evidence -Level 'ERROR' -Event 'feature.failed' -Component 'features' -Outcome 'FAILED' `
                -Message ("HypervisorPlatform enable failed: {0}" -f $_.Exception.Message) `
                -Data ([ordered]@{ feature = 'HypervisorPlatform'; priorState = $state; errorType = $_.Exception.GetType().FullName })
        }
    }
    else {
        Write-Evidence -Event 'feature.whatif' -Component 'features' -Outcome 'WHATIF' -Message 'Plan only: would enable HypervisorPlatform with -All -NoRestart.'
    }
}

function Invoke-EnvironmentSnapshot {
    try {
        $devMode = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name AllowDevelopmentWithoutDevLicense -ErrorAction Stop
        Write-Evidence -Event 'environment.devmode' -Component 'environment' -Outcome 'OBSERVED' -Message 'Observed Developer Mode policy value.' `
            -Data ([ordered]@{ allowDevelopmentWithoutDevLicense = $devMode.AllowDevelopmentWithoutDevLicense })
    }
    catch {
        Write-Evidence -Level 'WARN' -Event 'environment.devmode_unavailable' -Component 'environment' -Outcome 'UNAVAILABLE' -Message ("Developer Mode policy value not read: {0}" -f $_.Exception.Message)
    }

    try {
        $addresses = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses.Count -gt 0 })
        foreach ($item in $addresses) {
            Write-Evidence -Event 'environment.dns' -Component 'environment' -Outcome 'OBSERVED' -Message 'Observed an IPv4 DNS server list.' `
                -Data ([ordered]@{ interfaceAlias = [string]$item.InterfaceAlias; servers = @($item.ServerAddresses) })
        }
    }
    catch {
        Write-Evidence -Level 'WARN' -Event 'environment.dns_unavailable' -Component 'environment' -Outcome 'UNAVAILABLE' -Message ("IPv4 DNS inventory unavailable: {0}" -f $_.Exception.Message)
    }

    try {
        $llmnr = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name EnableMulticast -ErrorAction Stop
        Write-Evidence -Event 'environment.llmnr' -Component 'environment' -Outcome 'OBSERVED' -Message 'Observed LLMNR policy value.' `
            -Data ([ordered]@{ enableMulticast = $llmnr.EnableMulticast })
    }
    catch {
        Write-Evidence -Event 'environment.llmnr' -Component 'environment' -Outcome 'OBSERVED' -Message 'LLMNR policy value is not configured or not readable.'
    }

    $warp = Get-Service -Name 'CloudflareWARP' -ErrorAction SilentlyContinue
    if ($null -ne $warp) {
        Write-Evidence -Event 'environment.warp' -Component 'environment' -Outcome 'OBSERVED' -Message 'Observed CloudflareWARP service state.' `
            -Data ([ordered]@{ status = [string]$warp.Status; startType = [string]$warp.StartType })
    }
    else {
        Write-Evidence -Event 'environment.warp' -Component 'environment' -Outcome 'OBSERVED' -Message 'CloudflareWARP service is not installed.'
    }

    try {
        $profiles = @(Get-NetConnectionProfile -ErrorAction Stop)
        foreach ($profile in $profiles) {
            Write-Evidence -Event 'environment.network_profile' -Component 'environment' -Outcome 'OBSERVED' -Message 'Observed a network connection profile.' `
                -Data ([ordered]@{ interfaceAlias = [string]$profile.InterfaceAlias; networkCategory = [string]$profile.NetworkCategory })
        }
    }
    catch {
        Write-Evidence -Level 'WARN' -Event 'environment.network_profile_unavailable' -Component 'environment' -Outcome 'UNAVAILABLE' -Message ("Network connection profile inventory unavailable: {0}" -f $_.Exception.Message)
    }

    $pendingPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $pending = @(Get-ChildItem -LiteralPath $pendingPath -ErrorAction SilentlyContinue)
    Write-Evidence -Event 'environment.reboot_pending' -Component 'environment' -Outcome 'OBSERVED' -Message 'Observed CBS pending-reboot key presence.' `
        -Data ([ordered]@{ keyPresent = ($pending.Count -gt 0); childCount = $pending.Count })
}

try {
    if ([string]::IsNullOrWhiteSpace($LogPath)) {
        $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
        $LogPath = Join-Path -Path (Get-Location).Path -ChildPath ("network-dev-stack-{0}.jsonl" -f $stamp)
    }
    Initialize-EvidenceLog -Path $LogPath

    $isElevated = Test-IsElevated
    Write-Evidence -Event 'run.started' -Component 'run' -Outcome 'STARTED' -Message 'NetworkDevStack run started.' `
        -Data ([ordered]@{
            tool = 'NetworkDevStack.ps1'
            version = '1.0.1'
            powershell = $PSVersionTable.PSVersion.ToString()
            osVersion = [Environment]::OSVersion.VersionString
            elevated = $isElevated
            whatIf = [bool]$WhatIfPreference
            tcpParametersPath = $TcpParametersPath
            netBtParametersPath = $NetBtParametersPath
        })

    if ($Mode -eq 'Apply' -and -not $WhatIfPreference -and (Test-RequiresElevation) -and -not $isElevated) {
        Write-Evidence -Level 'ERROR' -Event 'preflight.elevation' -Component 'preflight' -Outcome 'FAILED' `
            -Message 'Apply mode requires an elevated PowerShell session for the selected targets. No changes were attempted.'
    }
    else {
        if ($Mode -eq 'Audit') {
            Write-Evidence -Event 'run.mode' -Component 'run' -Outcome 'OBSERVED' -Message 'Audit mode: read-only; no configuration writes will be attempted.'
        }
        elseif ($WhatIfPreference) {
            Write-Evidence -Event 'run.mode' -Component 'run' -Outcome 'OBSERVED' -Message 'Apply with -WhatIf: plan only; no configuration writes will be attempted.'
        }
        else {
            Write-Evidence -Event 'run.mode' -Component 'run' -Outcome 'OBSERVED' -Message 'Apply mode: selected changes will be made with ShouldProcess and read-back verification.'
        }

        Invoke-OptionalFeaturePolicy
        Invoke-EnvironmentSnapshot
        Invoke-RegistryPolicy -Path $TcpParametersPath -Policy $script:TcpPolicy
        Invoke-RegistryPolicy -Path $NetBtParametersPath -Policy $script:NetBtPolicy
        Invoke-FirewallLoggingPolicy
    }
}
catch {
    Write-Evidence -Level 'ERROR' -Event 'run.fatal' -Component 'run' -Outcome 'FAILED' -Message ("Unhandled run error: {0}" -f $_.Exception.Message) `
        -Data ([ordered]@{ errorType = $_.Exception.GetType().FullName })
}
finally {
    $countCopy = [ordered]@{}
    foreach ($key in @($script:Counts.Keys | Sort-Object)) { $countCopy[$key] = $script:Counts[$key] }
    $finalStatus = if ($script:Failures -gt 0) { 'FAILED' } else { 'COMPLETED' }
    Write-Evidence -Level 'INFO' -Event 'run.completed' -Component 'run' -Outcome 'COMPLETED' `
        -Message ("Run finished with status {0}; errors={1}. Evidence may contain host metadata and must remain private." -f $finalStatus, $script:Failures) `
        -Data ([ordered]@{ status = $finalStatus; errors = $script:Failures; countsBeforeCompletion = $countCopy })
    if ($null -ne $script:LogWriter) {
        $script:LogWriter.Flush()
        $script:LogWriter.Dispose()
        $script:LogWriter = $null
    }
}

if ($script:Failures -gt 0) { exit 1 }
