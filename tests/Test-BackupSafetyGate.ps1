#Requires -Version 5.1
<#
.SYNOPSIS
    Isolated Offline Validation Suite for Test-SentinelBackupSafetyGate and
    Read-Only Invoke-SentinelRemediation in src/AD-Sentinel.Core.psm1.
.DESCRIPTION
    Tests all 10 required backup health, metadata, and read-only remediation scenarios
    using synthetic objects. Uses parameter splatting throughout and defines fail-loud
    tripwire functions for Active Directory modification cmdlets to guarantee zero
    Active Directory changes occur.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ModulePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ModulePath)) {
    $parentDir = [System.IO.Directory]::GetParent($PSScriptRoot).FullName
    $ModulePath = [System.IO.Path]::Combine($parentDir, 'src', 'AD-Sentinel.Core.psm1')
}

function Assert-True {
    param(
        [Parameter(Mandatory = $true)]
        [bool]$Condition,

        [Parameter(Mandatory = $true)]
        [string]$Label
    )
    if (-not $Condition) {
        throw ('TEST FAILED: ' + $Label)
    }
    $hostParams = @{
        Object          = ('  [PASS] ' + $Label)
        ForegroundColor = 'Green'
    }
    Write-Host @hostParams
}

function Write-StepBanner {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Text
    )
    $bannerParams = @{
        Object          = $Text
        ForegroundColor = 'Cyan'
    }
    Write-Host @bannerParams
}

Write-StepBanner -Text '[*] 0. Parsing src\AD-Sentinel.Core.psm1 with PowerShell AST Parser...'

$pathCheckParams = @{
    LiteralPath = $ModulePath
    PathType    = 'Leaf'
}
if (-not (Test-Path @pathCheckParams)) {
    throw ('Module file not found at: ' + $ModulePath)
}

$parseErrors = $null
$tokens = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    $ModulePath,
    [ref]$tokens,
    [ref]$parseErrors
)

if ($parseErrors.Count -gt 0) {
    foreach ($err in $parseErrors) {
        $errMsg = '  [SYNTAX ERROR] Line {0}: {1}' -f $err.Extent.StartLineNumber, $err.Message
        $errHostParams = @{
            Object          = $errMsg
            ForegroundColor = 'Red'
        }
        Write-Host @errHostParams
    }
    throw ('AST Parser detected ' + $parseErrors.Count + ' syntax error(s) in: ' + $ModulePath)
}

$assert0 = @{
    Condition = ($parseErrors.Count -eq 0)
    Label     = 'AD-Sentinel.Core.psm1 has 0 syntax errors'
}
Assert-True @assert0

$importParams = @{
    Name        = $ModulePath
    Force       = $true
    Verbose     = $false
    ErrorAction = 'Stop'
}
Import-Module @importParams

# Define tripwires in global scope so any accidental call to an AD write cmdlet immediately fails the test
function Global:Disable-ADAccount {
    throw 'TRIPWIRE: Disable-ADAccount was invoked!'
}
function Global:Set-ADUser {
    throw 'TRIPWIRE: Set-ADUser was invoked!'
}
function Global:Remove-ADGroupMember {
    throw 'TRIPWIRE: Remove-ADGroupMember was invoked!'
}
function Global:Set-ADAccountControl {
    throw 'TRIPWIRE: Set-ADAccountControl was invoked!'
}

$tempFileName = 'GateTest_{0}.jsonl' -f [guid]::NewGuid().ToString('N')
$tempLog = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), $tempFileName)

$testConfig = [pscustomobject]@{
    DisasterRecoveryGate = [pscustomobject]@{
        MaxBackupAgeHours       = 24
        RequireSystemStateOrAD  = $true
        AllowArbitraryVssShadow = $false
        GateAuditLogPath        = $tempLog
    }
}

$now = Get-Date

$sampleFindings = @(
    [pscustomobject]@{
        FindingID       = 'IAM-02'
        TargetIdentity  = 'jdoe'
        RemediationMeta = @{ IsServiceAccount = $false }
    },
    [pscustomobject]@{
        FindingID       = 'PRV-01'
        TargetIdentity  = 'amartinez'
        RemediationMeta = @{ GrantingGroups = @('Clinic-IT-Support') }
    },
    [pscustomobject]@{
        FindingID       = 'KERB-01'
        TargetIdentity  = 'svc_emr'
        RemediationMeta = @{ IsServiceAccount = $true }
    }
)

try {
    Write-StepBanner -Text '[*] 1. Testing: No backup available...'
    $gateParams1 = @{
        Config              = $testConfig
        SimulatedBackupSets = @()
    }
    $r1 = Test-SentinelBackupSafetyGate @gateParams1
    Assert-True -Condition (-not $r1.Allowed) -Label 'No backup -> Allowed is False'
    Assert-True -Condition ($r1.Status -eq 'BLOCKED') -Label 'No backup -> Status is BLOCKED'
    Assert-True -Condition ($r1.ReasonCode -eq 'NO_BACKUP_FOUND') -Label 'No backup -> ReasonCode is NO_BACKUP_FOUND'
    Assert-True -Condition (-not $r1.BackupDetected) -Label 'No backup -> BackupDetected is False'
    Assert-True -Condition (-not $r1.MetadataSuitable) -Label 'No backup -> MetadataSuitable is False'

    Write-StepBanner -Text '[*] 2. Testing: Windows Server Backup tooling missing...'
    $gateParams2 = @{
        Config                 = $testConfig
        SimulateCommandMissing = $true
    }
    $r2 = Test-SentinelBackupSafetyGate @gateParams2
    Assert-True -Condition (-not $r2.Allowed) -Label 'Missing tooling -> Allowed is False'
    Assert-True -Condition ($r2.Status -eq 'BLOCKED') -Label 'Missing tooling -> Status is BLOCKED'
    Assert-True -Condition ($r2.ReasonCode -eq 'WB_TOOLING_MISSING') -Label 'Missing tooling -> ReasonCode is WB_TOOLING_MISSING'
    Assert-True -Condition ($r2.RecoveryReadiness -eq 'TOOLING_UNAVAILABLE') -Label 'Missing tooling -> RecoveryReadiness is TOOLING_UNAVAILABLE'

    Write-StepBanner -Text '[*] 3. Testing: Stale backup (36h old > 24h limit)...'
    $staleSet = @(
        [pscustomobject]@{
            BackupTime       = $now.AddHours(-36)
            BackupTarget     = 'E:'
            RecoverableItems = @('SystemState')
            Status           = 'Succeeded'
        }
    )
    $gateParams3 = @{
        Config              = $testConfig
        SimulatedBackupSets = $staleSet
    }
    $r3 = Test-SentinelBackupSafetyGate @gateParams3
    Assert-True -Condition (-not $r3.Allowed) -Label 'Stale backup -> Allowed is False'
    Assert-True -Condition ($r3.BackupDetected) -Label 'Stale backup -> BackupDetected is True'
    Assert-True -Condition (-not $r3.MetadataSuitable) -Label 'Stale backup -> MetadataSuitable is False'
    Assert-True -Condition ($r3.ReasonCode -eq 'BACKUP_STALE') -Label 'Stale backup -> ReasonCode is BACKUP_STALE'

    Write-StepBanner -Text '[*] 4. Testing: Failed backup job (Status = Failed, non-zero HResult)...'
    $failedSet = @(
        [pscustomobject]@{
            BackupTime       = $now.AddHours(-2)
            BackupTarget     = 'E:'
            RecoverableItems = @('SystemState')
            Status           = 'Failed'
            HResult          = -2147467259
        }
    )
    $gateParams4 = @{
        Config              = $testConfig
        SimulatedBackupSets = $failedSet
    }
    $r4 = Test-SentinelBackupSafetyGate @gateParams4
    Assert-True -Condition (-not $r4.Allowed) -Label 'Failed backup -> Allowed is False'
    Assert-True -Condition ($r4.BackupDetected) -Label 'Failed backup -> BackupDetected is True'
    Assert-True -Condition (-not $r4.MetadataSuitable) -Label 'Failed backup -> MetadataSuitable is False'
    Assert-True -Condition ($r4.ReasonCode -eq 'BACKUP_FAILED_OR_INCOMPLETE') -Label 'Failed backup -> ReasonCode is BACKUP_FAILED_OR_INCOMPLETE'

    Write-StepBanner -Text '[*] 5. Testing: Non-terminal and unrecognized states (Running, Pending, Canceled, Unknown, Unrecognized)...'
    $nonTerminalStates = @(
        'Running',
        'Pending',
        'Canceled',
        'Unknown',
        'Stage2_In_Progress'
    )
    foreach ($nonSuccessState in $nonTerminalStates) {
        $stateSet = @(
            [pscustomobject]@{
                BackupTime       = $now.AddHours(-1)
                BackupTarget     = 'E:'
                RecoverableItems = @('SystemState', 'ActiveDirectory')
                Status           = $nonSuccessState
            }
        )
        $gateParamsState = @{
            Config              = $testConfig
            SimulatedBackupSets = $stateSet
        }
        $rState = Test-SentinelBackupSafetyGate @gateParamsState
        Assert-True -Condition (-not $rState.Allowed) -Label ('Status [' + $nonSuccessState + '] -> Allowed is False')
        Assert-True -Condition ($rState.Status -eq 'BLOCKED') -Label ('Status [' + $nonSuccessState + '] -> Status is BLOCKED')
        Assert-True -Condition (-not $rState.MetadataSuitable) -Label ('Status [' + $nonSuccessState + '] -> MetadataSuitable is False')
        Assert-True -Condition ($rState.ReasonCode -eq 'BACKUP_FAILED_OR_INCOMPLETE') -Label ('Status [' + $nonSuccessState + '] -> ReasonCode is BACKUP_FAILED_OR_INCOMPLETE')
        Assert-True -Condition ($rState.RecoveryReadiness -eq 'UNHEALTHY_BACKUP') -Label ('Status [' + $nonSuccessState + '] -> RecoveryReadiness is UNHEALTHY_BACKUP')
    }

    Write-StepBanner -Text '[*] 6. Testing: Missing health metadata (bare WBBackupSet properties without Status/JobState)...'
    $bareWbSet = @(
        [pscustomobject]@{
            BackupTime       = $now.AddHours(-1)
            BackupTarget     = 'E:'
            RecoverableItems = @('SystemState', 'ActiveDirectory')
            VersionId        = '10/21/2026-06:00'
            SnapshotId       = [guid]::NewGuid()
        }
    )
    $gateParams6 = @{
        Config              = $testConfig
        SimulatedBackupSets = $bareWbSet
    }
    $r6 = Test-SentinelBackupSafetyGate @gateParams6
    Assert-True -Condition ($r6.BackupDetected) -Label 'Bare WBBackupSet -> BackupDetected is True'
    Assert-True -Condition (-not $r6.MetadataSuitable) -Label 'Bare WBBackupSet (missing health status) -> MetadataSuitable is False'
    Assert-True -Condition (-not $r6.Allowed) -Label 'Bare WBBackupSet -> Allowed is False'
    Assert-True -Condition ($r6.Status -eq 'BLOCKED') -Label 'Bare WBBackupSet -> Status is BLOCKED'
    Assert-True -Condition ($r6.ReasonCode -eq 'BACKUP_HEALTH_UNVERIFIED') -Label 'Bare WBBackupSet -> ReasonCode is BACKUP_HEALTH_UNVERIFIED'
    Assert-True -Condition ($r6.RecoveryReadiness -eq 'HEALTH_UNVERIFIED') -Label 'Bare WBBackupSet -> RecoveryReadiness is HEALTH_UNVERIFIED'

    Write-StepBanner -Text '[*] 7. Testing: Volume-only (C:) backup without SystemState...'
    $volOnlySet = @(
        [pscustomobject]@{
            BackupTime       = $now.AddHours(-2)
            BackupTarget     = 'E:'
            RecoverableItems = @('Volume(C:)')
            Volumes          = @([pscustomobject]@{ MountPath = 'C:' })
            Status           = 'Succeeded'
        }
    )
    $gateParams7 = @{
        Config              = $testConfig
        SimulatedBackupSets = $volOnlySet
    }
    $r7 = Test-SentinelBackupSafetyGate @gateParams7
    Assert-True -Condition (-not $r7.Allowed) -Label 'C: volume-only backup -> Allowed is False'
    Assert-True -Condition (-not $r7.SystemStateIncluded) -Label 'C: volume-only backup -> SystemStateIncluded is False'
    Assert-True -Condition (-not $r7.MetadataSuitable) -Label 'C: volume-only backup -> MetadataSuitable is False'
    Assert-True -Condition ($r7.ReasonCode -eq 'BACKUP_UNSUITABLE_NO_SYSTEMSTATE') -Label 'C: volume-only backup -> ReasonCode is BACKUP_UNSUITABLE_NO_SYSTEMSTATE'

    Write-StepBanner -Text '[*] 8. Testing: Explicitly successful backup with SystemState metadata (Status = Completed, HResult = 0, IsValid = True)...'
    $explicitSuccessSet = @(
        [pscustomobject]@{
            BackupTime       = $now.AddHours(-1)
            BackupTarget     = 'E:'
            RecoverableItems = @('SystemState', 'ActiveDirectory')
            Status           = 'Completed'
            HResult          = 0
            IsValid          = $true
        }
    )
    $gateParams8 = @{
        Config              = $testConfig
        SimulatedBackupSets = $explicitSuccessSet
    }
    $r8 = Test-SentinelBackupSafetyGate @gateParams8
    Assert-True -Condition ($r8.BackupDetected) -Label 'Explicitly successful backup -> BackupDetected is True'
    Assert-True -Condition ($r8.SystemStateIncluded) -Label 'Explicitly successful backup -> SystemStateIncluded is True'
    Assert-True -Condition ($r8.MetadataSuitable) -Label 'Explicitly successful backup -> MetadataSuitable is True'
    Assert-True -Condition (-not $r8.RecoveryVerified) -Label 'Explicitly successful backup -> RecoveryVerified remains False'
    Assert-True -Condition (-not $r8.Allowed) -Label 'Explicitly successful backup -> Allowed remains False'
    Assert-True -Condition ($r8.Status -eq 'BLOCKED') -Label 'Explicitly successful backup -> Status remains BLOCKED'
    Assert-True -Condition ($r8.ReasonCode -eq 'SIMULATED_BACKUP_BLOCKED') -Label 'Explicitly successful simulated backup -> ReasonCode is SIMULATED_BACKUP_BLOCKED'

    Write-StepBanner -Text '[*] 9. Testing: Simulated backup + EVERY approval switch...'
    $gateParams9 = @{
        Config                  = $testConfig
        SimulatedBackupSets     = $explicitSuccessSet
        ConfirmRecoveryVerified = $true
    }
    $r9Gate = Test-SentinelBackupSafetyGate @gateParams9
    Assert-True -Condition ($r9Gate.ConfirmSwitchSupplied) -Label 'ConfirmRecoveryVerified switch accepted without parameter binding error'
    Assert-True -Condition (-not $r9Gate.RecoveryVerified) -Label 'ConfirmRecoveryVerified switch alone does not set RecoveryVerified=True'
    Assert-True -Condition (-not $r9Gate.Allowed) -Label 'Simulated backup + ConfirmRecoveryVerified still returns Allowed=False'
    Assert-True -Condition ($r9Gate.ReasonCode -eq 'SIMULATED_BACKUP_BLOCKED') -Label 'ReasonCode is SIMULATED_BACKUP_BLOCKED'

    $remediationAllSwitchesParams = @{
        Config                          = $testConfig
        Findings                        = $sampleFindings
        SimulatedBackupSets             = $explicitSuccessSet
        ApproveRemediation              = $true
        ConfirmRecoveryVerified         = $true
        ApproveKerberosEncryptionChange = $true
    }
    $r9Rem = Invoke-SentinelRemediation @remediationAllSwitchesParams
    Assert-True -Condition (-not $r9Rem.SafetyGate.Allowed) -Label 'Remediation SafetyGate.Allowed is False under all approval switches'
    Assert-True -Condition (@($r9Rem.Actions).Count -eq 3) -Label 'Remediation returned 3 read-only preview records without invoking AD tripwires'
    Assert-True -Condition ($r9Rem.Actions[0].Status -eq 'REMEDIATION_QUEUED_READ_ONLY') -Label 'Remediation action status is REMEDIATION_QUEUED_READ_ONLY (no live AD change)'

    Write-StepBanner -Text '[*] 10. Testing: Read-only remediation preview (-DryRun) when no backup exists...'
    $remediationDryRunParams = @{
        Config              = $testConfig
        Findings            = $sampleFindings
        SimulatedBackupSets = @()
        DryRun              = $true
    }
    $r10Rem = Invoke-SentinelRemediation @remediationDryRunParams
    Assert-True -Condition ($r10Rem.SafetyGate.ReasonCode -eq 'NO_BACKUP_FOUND') -Label 'DryRun with no backup reports NO_BACKUP_FOUND'
    Assert-True -Condition (@($r10Rem.Actions).Count -eq 3) -Label 'DryRun with no backup still generates 3 preview rows for dashboard'
    Assert-True -Condition ($r10Rem.Actions[0].Status -eq 'DRY_RUN_PREVIEW') -Label 'DryRun preview status is DRY_RUN_PREVIEW'

    Write-Host ''
    $doneParams = @{
        Object          = '[+] All 10 backup safety gate and read-only remediation test scenarios passed!'
        ForegroundColor = 'Green'
    }
    Write-Host @doneParams
}
finally {
    $cleanupPaths = @(
        'Function:\Global:Disable-ADAccount',
        'Function:\Global:Set-ADUser',
        'Function:\Global:Remove-ADGroupMember',
        'Function:\Global:Set-ADAccountControl'
    )
    foreach ($fnPath in $cleanupPaths) {
        $rmFnParams = @{
            Path        = $fnPath
            ErrorAction = 'SilentlyContinue'
        }
        Remove-Item @rmFnParams
    }
    $logExistsParams = @{
        LiteralPath = $tempLog
    }
    if (Test-Path @logExistsParams) {
        $rmLogParams = @{
            LiteralPath = $tempLog
            Force       = $true
            ErrorAction = 'SilentlyContinue'
        }
        Remove-Item @rmLogParams
    }
}
