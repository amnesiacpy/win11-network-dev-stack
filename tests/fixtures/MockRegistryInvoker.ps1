#requires -Version 5.1
<#
.SYNOPSIS
    Test-only command resolver that emulates registry cmdlets for MockRegistry:\ paths.

.DESCRIPTION
    Invoked in a disposable child PowerShell process by Test-NetworkDevStack.ps1.
    State is held in a Clixml file named by NDS_MOCK_STATE. Only paths beginning
    with MockRegistry:\ are intercepted. Every other Test-Path call is forwarded
    to Microsoft.PowerShell.Management\Test-Path. This file is not used by the
    production entry point.
#>
param(
    [Parameter(Mandatory = $true)][string]$RealScript,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$CandidateArguments
)

if ([string]::IsNullOrWhiteSpace($env:NDS_MOCK_STATE) -or -not (Test-Path -LiteralPath $env:NDS_MOCK_STATE -PathType Leaf)) {
    throw 'NDS_MOCK_STATE is missing or does not name a state file.'
}

function Read-MockStore {
    return (Import-Clixml -LiteralPath $env:NDS_MOCK_STATE)
}

function Save-MockStore {
    param([System.Collections.IDictionary]$Store)
    Export-Clixml -InputObject $Store -LiteralPath $env:NDS_MOCK_STATE -Force
}

function Test-Path {
    [CmdletBinding()]
    param(
        [string]$LiteralPath,
        [string]$Path,
        [string]$PathType,
        [switch]$IsValid
    )
    $hasLiteral = $PSBoundParameters.ContainsKey('LiteralPath')
    $candidate = if ($hasLiteral) { $LiteralPath } else { $Path }
    if ($candidate -like 'MockRegistry:*') {
        $store = Read-MockStore
        return [bool]$store.Contains($candidate)
    }
    $forward = @{}
    if ($hasLiteral) { $forward['LiteralPath'] = $LiteralPath } else { $forward['Path'] = $Path }
    if (-not [string]::IsNullOrWhiteSpace($PathType)) { $forward['PathType'] = $PathType }
    if ($IsValid) { $forward['IsValid'] = $true }
    return Microsoft.PowerShell.Management\Test-Path @forward
}

function Get-Item {
    [CmdletBinding()]
    param(
        [string]$LiteralPath,
        [string]$Path
    )
    $candidate = if ($PSBoundParameters.ContainsKey('LiteralPath')) { $LiteralPath } else { $Path }
    if ($candidate -notlike 'MockRegistry:*') {
        if ($PSBoundParameters.ContainsKey('LiteralPath')) { return Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath }
        return Microsoft.PowerShell.Management\Get-Item -Path $Path
    }
    $store = Read-MockStore
    if (-not $store.Contains($candidate)) { throw "Cannot find mock registry path '$candidate'." }
    $entry = $store[$candidate]
    $names = @($entry.Keys)
    $kinds = @{}
    $values = @{}
    foreach ($name in $names) {
        $kinds[$name] = [string]$entry[$name].Kind
        $values[$name] = $entry[$name].Value
    }
    $key = New-Object psobject -Property @{ Names = $names }
    $key | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { return @($this.Names) }
    $key | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value { param($n) return [string]$this.Kinds[$n] } -PassThru |
        Add-Member -NotePropertyName Kinds -NotePropertyValue $kinds -PassThru |
        Add-Member -NotePropertyName Values -NotePropertyValue $values -PassThru |
        Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($n, $default, $options) return $this.Values[$n] }
    return $key
}

function New-ItemProperty {
    [CmdletBinding()]
    param(
        [string]$Path,
        [string]$Name,
        [object]$Value,
        [string]$PropertyType,
        [switch]$Force
    )
    if ($Path -notlike 'MockRegistry:*') {
        throw "MockRegistryInvoker only permits New-ItemProperty under MockRegistry:\ (got '$Path')."
    }
    if ($PropertyType -ne 'DWord') { throw "Mock adapter only supports DWord, got '$PropertyType'." }
    $store = Read-MockStore
    if (-not $store.Contains($Path)) { throw "Cannot find mock registry path '$Path'." }
    if ($store[$Path].Contains($Name) -and -not $Force) { throw "Mock value '$Name' already exists." }
    $store[$Path][$Name] = @{ Kind = 'DWord'; Value = [int]$Value }
    Save-MockStore -Store $store
    return [pscustomobject]@{ Path = $Path; Name = $Name; Value = [int]$Value; PropertyType = 'DWord' }
}

$candidateParameters = @{}
$switches = @('WhatIf', 'SkipFirewallLogging', 'EnableHypervisorPlatform', 'Confirm')
for ($index = 0; $index -lt $CandidateArguments.Count; $index++) {
    $token = $CandidateArguments[$index]
    if ($token -eq '-Confirm:$false') {
        $candidateParameters['Confirm'] = $false
        continue
    }
    if ($token -notmatch '^-([A-Za-z][A-Za-z0-9]*)$') {
        throw "Unexpected candidate token '$token'."
    }
    $parameterName = $Matches[1]
    if ($switches -contains $parameterName) {
        $candidateParameters[$parameterName] = $true
        continue
    }
    if ($index + 1 -ge $CandidateArguments.Count) {
        throw "Candidate parameter '-$parameterName' has no value."
    }
    $index++
    $candidateParameters[$parameterName] = $CandidateArguments[$index]
}

& $RealScript @candidateParameters
exit $LASTEXITCODE
