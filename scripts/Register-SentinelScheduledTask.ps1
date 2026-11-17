#Requires -Version 5.1
<#
.SYNOPSIS
    Registers the weekly read-only AD-Sentinel assessment task in Windows Task Scheduler.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [string]$TaskName = 'AD-Sentinel-Weekly-Compliance-Audit',

    [Parameter()]
    [string]$AssessmentScriptPath = (Join-Path -Path (Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'src') -ChildPath 'Invoke-SentinelAssessment.ps1'),

    [Parameter()]
    [ValidateSet('Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday')]
    [string]$DayOfWeek = 'Sunday',

    [Parameter()]
    [string]$ExecutionTime = '02:00AM',

    [Parameter()]
    [string]$PrincipalAccount = 'NT AUTHORITY\SYSTEM'
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $AssessmentScriptPath -PathType Leaf)) {
    throw "Assessment script not found at '$AssessmentScriptPath'."
}

# The task runs as SYSTEM. Warn loudly if non-administrators can modify the script folder,
# because that would let any such user run code as SYSTEM on this server.
try {
    $scriptDir = Split-Path -Parent $AssessmentScriptPath
    $riskyRules = @((Get-Acl -LiteralPath $scriptDir).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        ($_.IdentityReference.Value -match 'Authenticated Users|\\Users$|Everyone') -and
        ($_.FileSystemRights.ToString() -match 'Modify|FullControl|Write')
    })
    if ($riskyRules.Count -gt 0) {
        Write-Warning ("Non-administrator accounts can modify '{0}'. Restrict that folder to Administrators and SYSTEM before registering a SYSTEM task." -f $scriptDir)
    }
}
catch {
    Write-Warning ('Could not inspect folder permissions: ' + $_.Exception.Message)
}

$argString = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$AssessmentScriptPath`""
$action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argString
$trigger   = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $DayOfWeek -At $ExecutionTime
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)
$principal = New-ScheduledTaskPrincipal -UserId $PrincipalAccount -LogonType ServiceAccount -RunLevel Highest

if ($PSCmdlet.ShouldProcess($TaskName, "Register weekly read-only Scheduled Task on $DayOfWeek at $ExecutionTime")) {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'AD-Sentinel Automated Weekly Read-Only Active Directory Security & HIPAA/PCI Compliance Assessment.' -Force | Out-Null
    Write-Host "[+] Registered Scheduled Task '$TaskName' ($DayOfWeek at $ExecutionTime as $PrincipalAccount)." -ForegroundColor Green
}