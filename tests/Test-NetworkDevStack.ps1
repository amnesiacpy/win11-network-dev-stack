#requires -Version 5.1
<#
.SYNOPSIS
    Isolated self-test for NetworkDevStack.ps1.

.DESCRIPTION
    Two layers:
      1. Always: a disposable child-process conformance suite using an in-memory
         registry emulator (tests/fixtures/MockRegistryInvoker.ps1). This proves
         control flow, read-back logic, evidence shape, and idempotence without
         touching a real registry key.
      2. When the host permits HKCU writes: the same lifecycle against a unique
         HKCU test key using real registry cmdlets. If the sandbox denies HKCU
         writes, this layer is reported [SKIP] rather than silently passed.

    Neither layer writes to HKLM, Windows Firewall, or optional Windows features.
    Temporary test data is removed in a finally block.

.NOTES
    powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-NetworkDevStack.ps1
#>
[CmdletBinding()]
param(
    [string]$ScriptPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Passed = 0
$script:Failed = 0
$script:Skipped = 0
$script:PowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ([string]::IsNullOrWhiteSpace($ScriptPath)) {
    $ScriptPath = Join-Path $PSScriptRoot '..\src\NetworkDevStack.ps1'
}
$script:ScriptPath = [System.IO.Path]::GetFullPath($ScriptPath)
$script:MockInvoker = Join-Path $PSScriptRoot 'fixtures\MockRegistryInvoker.ps1'
$script:TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('nds-selftest-' + [guid]::NewGuid().ToString('N'))
$script:RegistryRoot = 'HKCU:\Software\NetworkDevStackSelfTest-' + [guid]::NewGuid().ToString('N')

function Write-Check {
    param([string]$Label, [bool]$Condition, [string]$Name, [string]$Detail = '')
    if ($Condition) {
        $script:Passed++
        Write-Host ("[PASS][{0}] {1}" -f $Label, $Name)
    }
    else {
        $script:Failed++
        Write-Host ("[FAIL][{0}] {1} {2}" -f $Label, $Name, $Detail)
    }
}

function Get-LogRows {
    param([string]$Path)
    $rows = @()
    foreach ($line in @(Get-Content -LiteralPath $Path)) {
        if (-not [string]::IsNullOrWhiteSpace($line)) { $rows += ($line | ConvertFrom-Json) }
    }
    return $rows
}

function Get-OutcomeCount {
    param([object[]]$Rows, [string]$Outcome)
    return @($Rows | Where-Object { $_.outcome -eq $Outcome }).Count
}

function Invoke-Candidate {
    param(
        [ValidateSet('Native', 'Mock')][string]$Backend,
        [string[]]$Arguments,
        [string]$StateFile = ''
    )
    if ($Backend -eq 'Native') {
        $output = & $script:PowerShell -NoProfile -ExecutionPolicy Bypass -File $script:ScriptPath @Arguments 2>&1 | Out-String
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
    }
    $old = $env:NDS_MOCK_STATE
    $env:NDS_MOCK_STATE = $StateFile
    try {
        $output = & $script:PowerShell -NoProfile -ExecutionPolicy Bypass -File $script:MockInvoker -RealScript $script:ScriptPath @Arguments 2>&1 | Out-String
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
    }
    finally {
        if ($null -eq $old) { Remove-Item Env:NDS_MOCK_STATE -ErrorAction SilentlyContinue } else { $env:NDS_MOCK_STATE = $old }
    }
}

function Get-TestDword {
    param([string]$Path, [string]$Name)
    $key = Get-Item -LiteralPath $Path
    if (@($key.GetValueNames()) -notcontains $Name) { return $null }
    if ($key.GetValueKind($Name).ToString() -ne 'DWord') { return $null }
    return [int64]$key.GetValue($Name)
}

function Invoke-ConformanceSuite {
    param(
        [ValidateSet('Native', 'Mock')][string]$Backend,
        [string]$Label,
        [string]$TcpPath,
        [string]$NetBtPath,
        [string]$StateFile = ''
    )

    $common = @('-TcpParametersPath', $TcpPath, '-NetBtParametersPath', $NetBtPath)

    # A. Audit is read-only.
    $auditLog = Join-Path $script:TempRoot ($Label + '-audit.jsonl')
    $audit = Invoke-Candidate -Backend $Backend -StateFile $StateFile -Arguments (@('-Mode', 'Audit', '-LogPath', $auditLog) + $common)
    Write-Check $Label ($audit.ExitCode -eq 0) 'Audit mode exits 0' $audit.Output
    $auditRows = @(Get-LogRows -Path $auditLog)
    Write-Check $Label ($auditRows.Count -ge 8) 'Audit emitted structured evidence rows'
    Write-Check $Label ((Get-OutcomeCount -Rows $auditRows -Outcome 'CHANGED') -eq 0) 'Audit records no CHANGED outcomes'
    $registryDrift = @($auditRows | Where-Object { $_.event -eq 'registry.drift' }).Count
    $registryCompliant = @($auditRows | Where-Object { $_.event -eq 'registry.compliant' }).Count
    Write-Check $Label ($registryDrift -eq 4) 'Audit detects four seeded registry drifts' ("observed=" + $registryDrift)
    Write-Check $Label ($registryCompliant -eq 1) 'Audit recognizes one compliant TCP value'
    Write-Check $Label (@($auditRows | Where-Object { $_.schema -ne 'nds.evidence.v1' -or $_.runId -notmatch '^[0-9a-f]{32}$' -or $_.timestamp -notmatch 'Z$' }).Count -eq 0) 'Every audit row carries schema, run ID, and UTC timestamp'

    if ($Backend -eq 'Native') {
        Write-Check $Label ((Get-TestDword $TcpPath 'DisableIPSourceRouting') -eq 1) 'Audit did not alter drifted value'
        Write-Check $Label ($null -eq (Get-TestDword $TcpPath 'EnableDeadGWDetect')) 'Audit did not create absent value'
        Write-Check $Label ($null -eq (Get-TestDword $NetBtPath 'NoNameReleaseOnDemand')) 'Audit did not create absent NetBT value'
    }
    else {
        $state = Import-Clixml -LiteralPath $StateFile
        Write-Check $Label ([int]$state[$TcpPath]['DisableIPSourceRouting'].Value -eq 1) 'Audit did not alter drifted mock value'
        Write-Check $Label (-not $state[$TcpPath].Contains('EnableDeadGWDetect')) 'Audit did not create absent mock value'
    }

    # B. Apply -WhatIf is a plan only.
    $planLog = Join-Path $script:TempRoot ($Label + '-plan.jsonl')
    $plan = Invoke-Candidate -Backend $Backend -StateFile $StateFile -Arguments (@('-Mode', 'Apply', '-WhatIf', '-SkipFirewallLogging', '-LogPath', $planLog) + $common)
    Write-Check $Label ($plan.ExitCode -eq 0) 'Apply -WhatIf exits 0' $plan.Output
    $planRows = @(Get-LogRows -Path $planLog)
    Write-Check $Label ((Get-OutcomeCount -Rows $planRows -Outcome 'WHATIF') -eq 4) 'WhatIf records four planned registry changes'
    Write-Check $Label ((Get-OutcomeCount -Rows $planRows -Outcome 'CHANGED') -eq 0) 'WhatIf records no CHANGED outcomes'
    if ($Backend -eq 'Native') {
        Write-Check $Label ((Get-TestDword $TcpPath 'DisableIPSourceRouting') -eq 1) 'WhatIf left drifted value untouched'
        Write-Check $Label ($null -eq (Get-TestDword $TcpPath 'EnableDeadGWDetect')) 'WhatIf left absent value absent'
    }
    else {
        $state = Import-Clixml -LiteralPath $StateFile
        Write-Check $Label ([int]$state[$TcpPath]['DisableIPSourceRouting'].Value -eq 1) 'WhatIf left drifted mock value untouched'
        Write-Check $Label (-not $state[$TcpPath].Contains('EnableDeadGWDetect')) 'WhatIf left absent mock value absent'
    }

    # C. Apply writes, verifies by read-back, and preserves unrelated data.
    $applyLog = Join-Path $script:TempRoot ($Label + '-apply.jsonl')
    $apply = Invoke-Candidate -Backend $Backend -StateFile $StateFile -Arguments (@('-Mode', 'Apply', '-SkipFirewallLogging', '-LogPath', $applyLog) + $common)
    Write-Check $Label ($apply.ExitCode -eq 0) 'Apply mode exits 0' $apply.Output
    $applyRows = @(Get-LogRows -Path $applyLog)
    Write-Check $Label ((Get-OutcomeCount -Rows $applyRows -Outcome 'CHANGED') -eq 4) 'Apply records four changed controls'
    Write-Check $Label ((Get-OutcomeCount -Rows $applyRows -Outcome 'FAILED') -eq 0) 'Apply records no failed controls'
    $expected = @{ 'DisableIPSourceRouting' = 2; 'EnableICMPRedirect' = 0; 'EnableDeadGWDetect' = 0; 'PerformRouterDiscovery' = 0 }
    if ($Backend -eq 'Native') {
        foreach ($name in @($expected.Keys | Sort-Object)) {
            $actual = Get-TestDword $TcpPath $name
            Write-Check $Label ($null -ne $actual -and $actual -eq $expected[$name]) ("Tcpip {0} verified as DWORD {1}" -f $name, $expected[$name])
        }
        Write-Check $Label ((Get-TestDword $NetBtPath 'NoNameReleaseOnDemand') -eq 1) 'NetBT NoNameReleaseOnDemand verified as DWORD 1'
        Write-Check $Label ((Get-TestDword $NetBtPath 'UnrelatedSentinel') -eq 7) 'Apply preserved unrelated registry value'
        Write-Check $Label ($null -eq (Get-TestDword $TcpPath 'NoNameReleaseOnDemand')) 'NoNameReleaseOnDemand was not written to the wrong Tcpip hive'
    }
    else {
        $state = Import-Clixml -LiteralPath $StateFile
        foreach ($name in @($expected.Keys | Sort-Object)) {
            $entry = $state[$TcpPath][$name]
            Write-Check $Label ($null -ne $entry -and $entry.Kind -eq 'DWord' -and [int]$entry.Value -eq $expected[$name]) ("Mock Tcpip {0} stored as DWORD {1}" -f $name, $expected[$name])
        }
        Write-Check $Label ($state[$NetBtPath].Contains('NoNameReleaseOnDemand') -and [int]$state[$NetBtPath]['NoNameReleaseOnDemand'].Value -eq 1) 'Mock NetBT NoNameReleaseOnDemand stored as DWORD 1'
        Write-Check $Label ([int]$state[$NetBtPath]['UnrelatedSentinel'].Value -eq 7) 'Apply preserved unrelated mock value'
        Write-Check $Label (-not $state[$TcpPath].Contains('NoNameReleaseOnDemand')) 'NoNameReleaseOnDemand was not written to the wrong Tcpip hive'
    }
    Write-Check $Label (@($applyRows | Where-Object { $_.event -eq 'registry.changed' -and ($null -eq $_.data.prior -and -not $_.data.existed -or $_.data.new -eq $_.data.expected) }).Count -eq 4) 'Change evidence records prior and verified new state'

    # D. Second Apply is idempotent.
    $againLog = Join-Path $script:TempRoot ($Label + '-again.jsonl')
    $again = Invoke-Candidate -Backend $Backend -StateFile $StateFile -Arguments (@('-Mode', 'Apply', '-SkipFirewallLogging', '-LogPath', $againLog) + $common)
    Write-Check $Label ($again.ExitCode -eq 0) 'Second Apply exits 0' $again.Output
    $againRows = @(Get-LogRows -Path $againLog)
    Write-Check $Label ((Get-OutcomeCount -Rows $againRows -Outcome 'CHANGED') -eq 0) 'Second Apply makes no registry changes'
    Write-Check $Label ((@($againRows | Where-Object { $_.event -eq 'registry.compliant' })).Count -eq 5) 'Second Apply reports five compliant registry controls'

    # E. Existing evidence is never overwritten.
    $sentinelLog = Join-Path $script:TempRoot ($Label + '-sentinel.jsonl')
    [System.IO.File]::WriteAllText($sentinelLog, 'SENTINEL-DO-NOT-OVERWRITE', (New-Object System.Text.UTF8Encoding($false)))
    $refusal = Invoke-Candidate -Backend $Backend -StateFile $StateFile -Arguments (@('-Mode', 'Audit', '-LogPath', $sentinelLog) + $common)
    Write-Check $Label ($refusal.ExitCode -ne 0) 'Existing log path is refused with non-zero exit'
    Write-Check $Label ((Get-Content -LiteralPath $sentinelLog -Raw) -eq 'SENTINEL-DO-NOT-OVERWRITE') 'Refused log file remained byte-for-byte unchanged'
}

try {
    # Static boundaries are checked in every environment.
    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$tokens, [ref]$parseErrors) | Out-Null
    Write-Check 'static' ($parseErrors.Count -eq 0) 'PowerShell parser reports zero errors'
    $source = Get-Content -LiteralPath $script:ScriptPath -Raw
    Write-Check 'static' ($source -notmatch 'maxfilesize\s+32768') 'Obsolete netsh 32768 size is not present'
    Write-Check 'static' ($source -notmatch 'EnableRouterDiscovery') 'Undocumented EnableRouterDiscovery is not written'
    Write-Check 'static' ($source -match 'Set-NetFirewallProfile' -and $source -match 'LogMaxSizeKilobytes\s+32767') 'Firewall policy uses documented 32767 KB maximum'
    Write-Check 'static' ($tokens.Count -gt 500) 'Source was fully tokenized'
    foreach ($fixture in @($script:MockInvoker)) {
        $fixtureErrors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($fixture, [ref]$null, [ref]$fixtureErrors) | Out-Null
        Write-Check 'static' ($fixtureErrors.Count -eq 0) 'Test fixture parses without errors'
    }

    New-Item -ItemType Directory -Path $script:TempRoot -Force | Out-Null

    # Always: conformance with the test-only registry emulator.
    $mockState = Join-Path $script:TempRoot 'mock-state.clixml'
    $seed = @{
        'MockRegistry:\TcpipParameters' = @{
            'DisableIPSourceRouting' = @{ Kind = 'DWord'; Value = 1 }
            'EnableICMPRedirect' = @{ Kind = 'DWord'; Value = 0 }
        }
        'MockRegistry:\NetBT\Parameters' = @{
            'UnrelatedSentinel' = @{ Kind = 'DWord'; Value = 7 }
        }
    }
    Export-Clixml -InputObject $seed -LiteralPath $mockState -Force
    Invoke-ConformanceSuite -Backend 'Mock' -Label 'mock' -TcpPath 'MockRegistry:\TcpipParameters' -NetBtPath 'MockRegistry:\NetBT\Parameters' -StateFile $mockState

    # Best effort: real HKCU registry writes. The DSH sandbox may deny these.
    $nativeTcp = Join-Path $script:RegistryRoot 'TcpipParameters'
    $nativeNetBt = Join-Path $script:RegistryRoot 'NetBtParameters'
    $nativeWritable = $false
    try {
        New-Item -Path $nativeTcp -Force -ErrorAction Stop | Out-Null
        New-Item -Path $nativeNetBt -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -Path $nativeTcp -Name 'DisableIPSourceRouting' -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -Path $nativeTcp -Name 'EnableICMPRedirect' -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -Path $nativeNetBt -Name 'UnrelatedSentinel' -Value 7 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        $nativeWritable = $true
    }
    catch {
        $script:Skipped++
        Write-Host ("[SKIP][native] Real HKCU write test unavailable in this sandbox: {0}" -f $_.Exception.Message)
    }
    if ($nativeWritable) {
        Invoke-ConformanceSuite -Backend 'Native' -Label 'native-hkcu' -TcpPath $nativeTcp -NetBtPath $nativeNetBt
    }
}
catch {
    $script:Failed++
    Write-Host ("[FAIL] Unhandled test error: {0}" -f $_.Exception.Message)
}
finally {
    if (Test-Path -LiteralPath $script:RegistryRoot) {
        Remove-Item -LiteralPath $script:RegistryRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $script:TempRoot) {
        Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ("SELFTEST passed={0} failed={1} skipped={2}" -f $script:Passed, $script:Failed, $script:Skipped)
if ($script:Failed -gt 0) { exit 1 }
exit 0
