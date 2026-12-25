#requires -Version 5.1
<#
.SYNOPSIS
    Generic public-safety scan for the repository.

.DESCRIPTION
    Detects hard-coded Windows user-profile paths, non-noreply email addresses,
    common credential prefixes, and optional literal patterns supplied in a
    private, gitignored pattern file. It prints only file, line, and rule ID,
    never the matched text.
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
if ([string]::IsNullOrWhiteSpace($PatternFile)) {
    $candidate = Join-Path $Root '.redaction-patterns.local'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $PatternFile = $candidate }
}

$textExtensions = @('.md', '.ps1', '.psm1', '.psd1', '.yml', '.yaml', '.json', '.jsonl', '.txt', '.xml', '.sh', '.py')
$textNames = @('.gitignore', '.gitattributes', '.editorconfig')
$files = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force | Where-Object {
    $relative = $_.FullName.Substring($Root.Length).TrimStart('\', '/')
    $relative -notmatch '(^|[\\/])\.git([\\/]|$)' -and
    ($textExtensions -contains $_.Extension.ToLowerInvariant() -or $textNames -contains $_.Name)
})

$rules = @(
    @{ Id = 'NDS-R01'; Description = 'Literal Windows user-profile path'; Regex = [regex]'(?i)\b[A-Z]:\\Users\\(?!<)[^\\\s"''`]+' }
    @{ Id = 'NDS-R02'; Description = 'Non-noreply email address'; Regex = [regex]'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b' }
    @{ Id = 'NDS-R03'; Description = 'Common secret/token prefix'; Regex = [regex]'(?i)(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9_-]{24,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})' }
)

$literalPatterns = @()
if (-not [string]::IsNullOrWhiteSpace($PatternFile) -and (Test-Path -LiteralPath $PatternFile -PathType Leaf)) {
    $literalPatterns = @(Get-Content -LiteralPath $PatternFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
}

$findings = New-Object System.Collections.Generic.List[object]
foreach ($file in $files) {
    $lineNumber = 0
    foreach ($line in @(Get-Content -LiteralPath $file.FullName)) {
        $lineNumber++
        foreach ($rule in $rules) {
            if ($rule.Regex.IsMatch($line)) {
                $findings.Add([pscustomobject]@{ File = $file.FullName.Substring($Root.Length).TrimStart('\', '/'); Line = $lineNumber; Rule = $rule.Id; Description = $rule.Description }) | Out-Null
            }
        }
        foreach ($literal in $literalPatterns) {
            if ($line.IndexOf($literal, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $findings.Add([pscustomobject]@{ File = $file.FullName.Substring($Root.Length).TrimStart('\', '/'); Line = $lineNumber; Rule = 'LOCAL-LITERAL'; Description = 'Private local pattern matched' }) | Out-Null
            }
        }
    }
}

if ($findings.Count -gt 0) {
    foreach ($item in $findings) {
        Write-Host ("[FAIL] {0}:{1} {2} - {3}" -f $item.File, $item.Line, $item.Rule, $item.Description)
    }
    Write-Host ("REDACTION failed findings={0} filesScanned={1} localPatternsLoaded={2}" -f $findings.Count, $files.Count, $literalPatterns.Count)
    exit 1
}

$note = if ($literalPatterns.Count -gt 0) { "private literal patterns loaded: $($literalPatterns.Count)" } else { 'no private pattern file loaded; generic detectors only' }
Write-Host ("[PASS] Redaction: filesScanned={0} findings=0 ({1})" -f $files.Count, $note)
exit 0
