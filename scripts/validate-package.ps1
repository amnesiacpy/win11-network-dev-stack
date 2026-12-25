#requires -Version 5.1
<#
.SYNOPSIS
    Offline release validator for this repository.
#>
[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$PatternFile = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = [System.IO.Path]::GetFullPath($Root)
$script:Failed = 0

function Check {
    param([bool]$Condition, [string]$Name)
    if ($Condition) { Write-Host ("[PASS] {0}" -f $Name) }
    else { Write-Host ("[FAIL] {0}" -f $Name); $script:Failed++ }
}

$required = @(
    'README.md', 'LICENSE.md', 'SECURITY.md', 'PUBLICATION_GATE.md', 'QC-REPORT.md',
    'CHANGELOG.md', '.gitignore', '.gitattributes', '.editorconfig',
    'src\NetworkDevStack.ps1', 'tests\Test-NetworkDevStack.ps1',
    'tests\fixtures\MockRegistryInvoker.ps1',
    'examples\audit-session.example.jsonl',
    'scripts\check-redaction.ps1', 'scripts\validate-package.ps1',
    'scripts\redaction-patterns.example.txt',
    '.github\workflows\ci.yml',
    'docs\01-source-audit.md', 'docs\02-control-catalog.md',
    'docs\03-cli-and-evidence-contract.md', 'docs\04-rollback-and-recovery.md',
    'docs\05-redaction-register.md', 'docs\06-evidence-tagging.md',
    'docs\07-threat-model-and-limits.md'
)
foreach ($relative in $required) {
    Check (Test-Path -LiteralPath (Join-Path $Root $relative) -PathType Leaf) ("Required file present: {0}" -f $relative)
}

foreach ($relative in @('src\NetworkDevStack.ps1', 'tests\Test-NetworkDevStack.ps1', 'tests\fixtures\MockRegistryInvoker.ps1', 'scripts\check-redaction.ps1', 'scripts\validate-package.ps1')) {
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Root $relative), [ref]$tokens, [ref]$errors) | Out-Null
    Check ($errors.Count -eq 0) ("Parser: {0} ({1} tokens, 0 errors)" -f $relative, $tokens.Count)
}

$production = Get-Content -LiteralPath (Join-Path $Root 'src\NetworkDevStack.ps1') -Raw
Check ($production -match "ValidateSet\('Audit', 'Apply'\)") 'CLI exposes Audit and Apply modes'
Check ($production -notmatch 'maxfilesize\s+32768') 'Invalid legacy firewall size is absent from production code'
Check ($production -notmatch 'EnableRouterDiscovery') 'Undocumented router-discovery value is absent from production code'
Check ($production -match "LogMaxSizeKilobytes\s+32767") 'Documented firewall maximum is used'
Check ($production -match "NetBT\\Parameters") 'NetBT hive is the default for NoNameReleaseOnDemand'
Check ($production -match 'FileMode\]::CreateNew') 'Evidence uses atomic create-new semantics'

$example = Join-Path $Root 'examples\audit-session.example.jsonl'
$lines = @(Get-Content -LiteralPath $example | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
$valid = $true
$runIds = @{}
foreach ($line in $lines) {
    try {
        $row = $line | ConvertFrom-Json
        if ($row.schema -ne 'nds.evidence.v1') { $valid = $false }
        if ($row.runId -notmatch '^[0-9a-f]{32}$') { $valid = $false }
        if ($row.timestamp -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$') { $valid = $false }
        foreach ($field in @('event', 'component', 'outcome', 'message')) {
            if ([string]::IsNullOrWhiteSpace([string]$row.$field)) { $valid = $false }
        }
        $runIds[$row.runId] = $true
    }
    catch { $valid = $false }
}
Check ($valid -and $lines.Count -ge 6 -and $runIds.Count -eq 1) ("Synthetic JSONL example parses ({0} rows, schema nds.evidence.v1)" -f $lines.Count)

$gitignore = Get-Content -LiteralPath (Join-Path $Root '.gitignore') -Raw
Check ($gitignore -match '(?m)^\*\.jsonl\s*$' -and $gitignore -match '(?m)^\.redaction-patterns\.local\s*$') 'Git ignores runtime JSONL and private redaction patterns'

$redactionArgs = @{ Root = $Root }
if (-not [string]::IsNullOrWhiteSpace($PatternFile)) { $redactionArgs['PatternFile'] = $PatternFile }
& (Join-Path $Root 'scripts\check-redaction.ps1') @redactionArgs
if ($LASTEXITCODE -ne 0) { $script:Failed++ }

if ($script:Failed -gt 0) {
    Write-Host ("PACKAGE VALIDATION FAILED count={0}" -f $script:Failed)
    exit 1
}
Write-Host 'PACKAGE VALIDATION PASSED'
exit 0
