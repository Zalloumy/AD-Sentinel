#Requires -Version 5.1
<#
.SYNOPSIS
    Offline, fully synthetic validation of the corrected AD-Sentinel core module and orchestrator.
.DESCRIPTION
    Uses injected MockData only. Does not import the ActiveDirectory module, contact a domain
    controller, read event logs, query Windows Server Backup, send mail, or call an AI endpoint.
    All output is written under a temporary folder that is removed afterwards.

    NOTE: This script was written alongside the 2.1 fixes but could not be executed in the
    build environment (no PowerShell available there). Run it once in your lab and treat any
    failure as a real defect to report.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][string]$RepoRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = [System.IO.Directory]::GetParent($PSScriptRoot).FullName
}
$modulePath   = [System.IO.Path]::Combine($RepoRoot, 'src', 'AD-Sentinel.Core.psm1')
$orchestrator = [System.IO.Path]::Combine($RepoRoot, 'src', 'Invoke-SentinelAssessment.ps1')
$configPath   = [System.IO.Path]::Combine($RepoRoot, 'config', 'sentinel.config.json')

$script:passCount = 0
function Assert-True {
    param([Parameter(Mandatory = $true)][bool]$Condition, [Parameter(Mandatory = $true)][string]$Label)
    if (-not $Condition) { throw ('TEST FAILED: ' + $Label) }
    $script:passCount++
    Write-Host ('  [PASS] ' + $Label) -ForegroundColor Green
}

Import-Module -Name $modulePath -Force -Verbose:$false
$config = Import-SentinelConfiguration -ConfigPath $configPath

$testRoot = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), ('AD-Sentinel-Test-' + [guid]::NewGuid().ToString('N')))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$config.Environment.HRLedgerPath            = [System.IO.Path]::Combine($testRoot, 'HR_Training_Ledger.csv')
$config.Environment.TrainingAssignmentsPath = [System.IO.Path]::Combine($testRoot, 'LMS_Training_Assignments.csv')

$now      = Get-Date
$domainDn = 'DC=Healthclinic,DC=local'
$staffOu  = 'OU=Clinic-Staff,' + $domainDn

function New-MockUser {
    param([string]$Sam, [string]$Title, [int]$LogonDaysAgo, [int]$Uac = 512, [string]$Ou = $staffOu, [string[]]$Spn = @())
    return @{
        sAMAccountName       = $Sam
        userPrincipalName    = ($Sam + '@healthclinic.local')
        displayName          = ('Synthetic ' + $Sam)
        title                = $Title
        department           = 'Clinical Services'
        userAccountControl   = $Uac
        lastLogonTimestamp   = $now.AddDays(-$LogonDaysAgo)
        pwdLastSet           = $now.AddDays(-30)
        whenCreated          = $now.AddDays(-400)
        servicePrincipalName = $Spn
        DistinguishedName    = ('CN={0},{1}' -f $Sam, $Ou)
        Enabled              = $true
    }
}

$goodPolicy = [pscustomobject]@{
    LockoutThreshold            = 5
    LockoutDuration             = [TimeSpan]::FromMinutes(30)
    MinPasswordLength           = 14
    ComplexityEnabled           = $true
    ReversibleEncryptionEnabled = $false
    PasswordHistoryCount        = 24
    MaxPasswordAge              = [TimeSpan]::FromDays(60)
}

$mockData = @{
    DomainDNSRoot    = 'Healthclinic.local'
    DomainDN         = $domainDn
    Users            = @(
        (New-MockUser -Sam 'syn_nurse'  -Title 'Registered Nurse' -LogonDaysAgo 2),
        (New-MockUser -Sam 'syn_stale'  -Title 'Medical Assistant' -LogonDaysAgo 200),
        (New-MockUser -Sam 'syn_leaver' -Title 'Medical Records Clerk' -LogonDaysAgo 3),
        (New-MockUser -Sam 'syn_admin'  -Title 'Front Desk' -LogonDaysAgo 1)
    )
    PasswordPolicy   = $goodPolicy
    PrivilegedGroups = @(
        @{
            Label           = 'Domain Admins'
            Sid             = 'S-1-5-21-1-2-3-512'
            Rid             = 512
            DirectMemberDNs = @(('CN=syn_admin,' + $staffOu))
            TransitiveUsers = @(@{ sAMAccountName = 'syn_admin'; DistinguishedName = ('CN=syn_admin,' + $staffOu) })
            NestedSubGroups = @()
        }
    )
    HRLedgerRows     = @(
        @{ SamAccountName = 'syn_nurse';  EmployeeEmail = 'syn_nurse@healthclinic.local';  Department = 'Nursing'; Role = 'Registered Nurse'; LastTrainingCompletedDate = $now.AddDays(-500).ToString('yyyy-MM-dd') },
        @{ SamAccountName = 'syn_stale';  EmployeeEmail = 'syn_stale@healthclinic.local';  Department = 'Clinical'; Role = 'Medical Assistant'; LastTrainingCompletedDate = $now.AddDays(-30).ToString('yyyy-MM-dd') },
        @{ SamAccountName = 'syn_leaver'; EmployeeEmail = 'syn_leaver@healthclinic.local'; Department = 'Records'; Role = 'Clerk'; LastTrainingCompletedDate = $now.AddDays(-30).ToString('yyyy-MM-dd'); EmploymentStatus = 'Terminated'; TerminationDate = $now.AddDays(-10).ToString('yyyy-MM-dd') },
        @{ SamAccountName = 'syn_admin';  EmployeeEmail = 'syn_admin@healthclinic.local';  Department = 'Front Desk'; Role = 'Receptionist'; LastTrainingCompletedDate = $now.AddDays(-30).ToString('yyyy-MM-dd') }
    )
}

try {
    Write-Host '[*] 1. Snapshot normalization and MockData fallback' -ForegroundColor Cyan
    $emptySnap = Get-SentinelADSnapshot -Config $config -MockData @{}
    Assert-True -Condition ($emptySnap.IsSynthetic) -Label 'Empty MockData stays offline (IsSynthetic)'
    Assert-True -Condition (@($emptySnap.Users).Count -eq 0) -Label 'Empty MockData yields zero users without throwing'
    $emptyResult = Invoke-SentinelAuditEngine -Config $config -Snapshot $emptySnap
    Assert-True -Condition ($emptyResult.LegacyGrade -eq 'INCOMPLETE') -Label 'Empty snapshot is graded INCOMPLETE, not A'
    Assert-True -Condition ($null -eq $emptyResult.LegacyScore) -Label 'Empty snapshot has no score'

    Write-Host '[*] 2. Full synthetic audit' -ForegroundColor Cyan
    $snap   = Get-SentinelADSnapshot -Config $config -MockData $mockData
    $result = Invoke-SentinelAuditEngine -Config $config -Snapshot $snap
    $ids    = @($result.Findings | ForEach-Object { '{0}:{1}' -f $_.FindingID, $_.TargetIdentity })
    Assert-True -Condition ($result.CoverageStatus -eq 'Complete') -Label ('Coverage is Complete (notes: ' + (@($result.CoverageNotes) -join '; ') + ')')
    Assert-True -Condition ($ids -contains 'PRV-01:syn_admin')  -Label 'Unapproved Domain Admin detected'
    Assert-True -Condition ($ids -contains 'IAM-02:syn_stale')  -Label '200-day dormant account detected'
    Assert-True -Condition ($ids -contains 'IAM-04:syn_leaver') -Label 'HR-separated but enabled account detected'
    Assert-True -Condition ($ids -contains 'TRN-01:syn_nurse')  -Label 'Overdue training detected'
    $leaver = @($result.Findings | Where-Object { $_.FindingID -eq 'IAM-04' })[0]
    Assert-True -Condition ($leaver.Likelihood -eq 5) -Label 'Sign-in after separation raises likelihood to 5'
    foreach ($f in $result.Findings) {
        $complete = ($null -ne $f.Likelihood) -and ($null -ne $f.Impact) -and ($null -ne $f.RiskScore) -and $f.RiskScoreText -and $f.RiskRating -and $f.STRIDE -and $f.CIA
        Assert-True -Condition ([bool]$complete) -Label ('Risk fields complete for ' + $f.FindingID + ':' + $f.TargetIdentity)
    }
    Assert-True -Condition (@($result.IdentityInventory).Count -eq 4) -Label 'Identity inventory exported'

    Write-Host '[*] 3. Failed module never produces a clean grade' -ForegroundColor Cyan
    $broken = $mockData.Clone()
    $broken['PasswordPolicy'] = [pscustomobject]@{ Unexpected = $true }
    $brokenResult = Invoke-SentinelAuditEngine -Config $config -Snapshot (Get-SentinelADSnapshot -Config $config -MockData $broken)
    Assert-True -Condition ($brokenResult.ModuleStatus['C'].Status -eq 'Failed') -Label 'Module C reports Failed on unusable policy data'
    Assert-True -Condition ($brokenResult.LegacyGrade -eq 'INCOMPLETE') -Label 'Failed module forces grade INCOMPLETE'
    Assert-True -Condition (-not $brokenResult.ScoreReliable) -Label 'ScoreReliable is False when a module failed'

    Write-Host '[*] 4. Synthetic date tags are ignored unless explicitly enabled' -ForegroundColor Cyan
    $tagUser = New-MockUser -Sam 'syn_newhire' -Title 'Coordinator' -LogonDaysAgo 0
    $tagUser['lastLogonTimestamp'] = $null
    $tagUser['whenCreated']        = $now.AddDays(-5)
    $tagUser['description']        = 'Unclaimed onboarding account [SimCreatedDaysAgo:105]'
    $tagData = $mockData.Clone()
    $tagData['Users'] = @($mockData['Users']) + @($tagUser)
    $tagOff = Invoke-SentinelAuditEngine -Config $config -Snapshot (Get-SentinelADSnapshot -Config $config -MockData $tagData)
    Assert-True -Condition (@($tagOff.Findings | Where-Object { $_.FindingID -eq 'IAM-03' }).Count -eq 0) -Label 'Tag ignored with Lab.AllowSyntheticDateTags = false'
    $config.Lab.AllowSyntheticDateTags = $true
    $tagOn = Invoke-SentinelAuditEngine -Config $config -Snapshot (Get-SentinelADSnapshot -Config $config -MockData $tagData)
    $config.Lab.AllowSyntheticDateTags = $false
    $tagFinding = @($tagOn.Findings | Where-Object { $_.FindingID -eq 'IAM-03' })
    Assert-True -Condition ($tagFinding.Count -eq 1) -Label 'Tag honoured only when enabled'
    Assert-True -Condition ($tagFinding[0].IssueDescription -match 'SIMULATED') -Label 'Simulated creation date is labelled in the finding'

    Write-Host '[*] 5. Training queue keeps due dates and reflects real reminder status' -ForegroundColor Cyan
    $q1 = @(Update-SentinelTrainingWorkflow -Config $config -Findings @($result.Findings) -NotificationResults @())
    $first = @($q1 | Where-Object { $_.SamAccountName -eq 'syn_nurse' })[0]
    Assert-True -Condition ($first.Status -eq 'Assigned - No Reminder Sent') -Label 'No reminder claimed when none was sent'
    $rows = @(Import-Csv -LiteralPath $config.Environment.TrainingAssignmentsPath)
    foreach ($r in $rows) { $r.AssignedDate = $now.AddDays(-30).ToString('yyyy-MM-dd'); $r.DueDate = $now.AddDays(-16).ToString('yyyy-MM-dd') }
    $rows | Export-Csv -LiteralPath $config.Environment.TrainingAssignmentsPath -NoTypeInformation -Encoding UTF8 -Force
    $q2 = @(Update-SentinelTrainingWorkflow -Config $config -Findings @($result.Findings) -NotificationResults @())
    $second = @($q2 | Where-Object { $_.SamAccountName -eq 'syn_nurse' })[0]
    Assert-True -Condition ($second.Status -eq 'Overdue') -Label 'Assignment becomes Overdue instead of resetting'
    Assert-True -Condition ($second.DueDate -eq $now.AddDays(-16).ToString('yyyy-MM-dd')) -Label 'Original due date preserved across scans'
    $preview = @(Send-SentinelNotifications -Config $config -AssessmentResult $result -PreviewOnly)
    Assert-True -Condition (@($preview | Where-Object { $_.Status -ne 'PREVIEW_ONLY' }).Count -eq 0) -Label 'Preview notifications are never delivered'

    Write-Host '[*] 6. Orchestrator end-to-end in isolated offline mode' -ForegroundColor Cyan
    $orchRoot = [System.IO.Path]::Combine($testRoot, 'orchestrator')
    & $orchestrator -ConfigPath $configPath -MockData $mockData -OfflineTestRoot $orchRoot | Out-Null
    Assert-True -Condition (Test-Path -LiteralPath ([System.IO.Path]::Combine($orchRoot, 'Sentinel_Assessment_Latest.json'))) -Label 'Assessment JSON written under the offline test root'
    Assert-True -Condition (Test-Path -LiteralPath ([System.IO.Path]::Combine($orchRoot, 'AD-Sentinel-Dashboard.html'))) -Label 'Static scan snapshot written under the offline test root'
    Assert-True -Condition (-not (Test-Path -LiteralPath ([System.IO.Path]::Combine($orchRoot, 'MailPickup')))) -Label 'No mail pickup folder created in offline mode'
    $state = Get-Content -LiteralPath ([System.IO.Path]::Combine($orchRoot, 'Sentinel_Assessment_Latest.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True -Condition ($state.BackupSafetyGate.Allowed -eq $false) -Label 'Backup gate stays fail-closed'
    Assert-True -Condition ($state.Assessment.IsSynthetic -eq $true) -Label 'Output is labelled synthetic'

    Write-Host ''
    Write-Host ('[+] All {0} offline assertions passed.' -f $script:passCount) -ForegroundColor Green
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
