#Requires -Version 5.1
<#
.SYNOPSIS
    Parses every PowerShell file in the repository with the real PowerShell parser.
    Read-only: nothing is executed, imported, or changed.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [System.IO.Directory]::GetParent($PSScriptRoot).FullName
$files = @(Get-ChildItem -LiteralPath $repoRoot -Recurse -File -Include '*.ps1', '*.psm1')
$failed = 0
foreach ($file in $files) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
    $relative = $file.FullName.Substring($repoRoot.Length + 1)
    if (@($parseErrors).Count -gt 0) {
        $failed++
        Write-Host ('  [FAIL] ' + $relative) -ForegroundColor Red
        foreach ($err in $parseErrors) {
            Write-Host ('         line {0}: {1}' -f $err.Extent.StartLineNumber, $err.Message) -ForegroundColor Red
        }
    }
    else {
        Write-Host ('  [PASS] ' + $relative) -ForegroundColor Green
    }
}
Write-Host ''
Write-Host ('{0} of {1} file(s) parsed without errors.' -f ($files.Count - $failed), $files.Count)
if ($failed -gt 0) { exit 1 }
