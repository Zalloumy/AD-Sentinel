#Requires -Version 5.1
<#
.SYNOPSIS
    AD-Sentinel 3.0 - Full Assessment, Risk Scoring, Notification, AI Summary, and
    Interactive Dashboard Orchestrator.
.DESCRIPTION
    Coordinates single-pass read-only Active Directory auditing, contextual 5x5 risk
    scoring with STRIDE and CIA Triad classifications, fail-closed Disaster Recovery
    Safety Gate verification, historical trend comparison, LMS training reconciliation,
    automated notifications, local Ollama AI executive summaries, and XSS-hardened
    HTML dashboard generation.
    Supports isolated offline integration testing via -MockData, -SimulatedBackupSets,
    -SimulateBackupCommandMissing, -MockSecurityEvents, and -OfflineTestRoot without
    contacting a Domain Controller, querying live Security Event Logs, or sending
    network SMTP traffic.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ConfigPath,

    [Parameter(Mandatory = $false)]
    [string]$Server,

    [Parameter(Mandatory = $false)]
    [switch]$SkipNotifications,

    [Parameter(Mandatory = $false)]
    [switch]$SkipAI,

    [Parameter(Mandatory = $false)]
    [switch]$OpenDashboard,

    [Parameter(Mandatory = $false)]
    [hashtable]$MockData,

    [Parameter(Mandatory = $false)]
    [AllowEmptyCollection()]
    [AllowNull()]
    [object[]]$SimulatedBackupSets,

    [Parameter(Mandatory = $false)]
    [switch]$SimulateBackupCommandMissing,

    [Parameter(Mandatory = $false)]
    [AllowEmptyCollection()]
    [AllowNull()]
    [object[]]$MockSecurityEvents,

    [Parameter(Mandatory = $false)]
    [string]$OfflineTestRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $repoRoot = [System.IO.Directory]::GetParent($PSScriptRoot).FullName
    $ConfigPath = [System.IO.Path]::Combine($repoRoot, 'config', 'sentinel.config.json')
}

$ModulePath = [System.IO.Path]::Combine($PSScriptRoot, 'AD-Sentinel.Core.psm1')
$modCheckParams = @{
    LiteralPath = $ModulePath
    PathType    = 'Leaf'
}
if (-not (Test-Path @modCheckParams)) {
    throw ('Required core module not found at: ' + $ModulePath)
}

$importModParams = @{
    Name        = $ModulePath
    Force       = $true
    Verbose     = $false
    ErrorAction = 'Stop'
}
Import-Module @importModParams

$cfgLoadParams = @{
    ConfigPath = $ConfigPath
}
$Config = Import-SentinelConfiguration @cfgLoadParams

# Determine whether offline integration test mode is active
$hasMockDataParam     = $PSBoundParameters.ContainsKey('MockData')
if ($hasMockDataParam -and ($null -eq $MockData)) { $MockData = @{} }
$hasSimBackupsParam   = $PSBoundParameters.ContainsKey('SimulatedBackupSets')
$hasMockEventsParam   = $PSBoundParameters.ContainsKey('MockSecurityEvents')
$hasOfflineRootParam  = -not [string]::IsNullOrWhiteSpace($OfflineTestRoot)
$isOfflineMode        = $hasMockDataParam -or $hasSimBackupsParam -or [bool]$SimulateBackupCommandMissing -or $hasMockEventsParam -or $hasOfflineRootParam

if ($isOfflineMode) {
    if (-not $hasMockDataParam) {
        throw 'SAFETY INTERLOCK: Offline test mode requires -MockData so that no live Domain Controller is queried.'
    }

    # Offline runs NEVER write into the configured production output directory.
    $effectiveTestRoot = $OfflineTestRoot
    if ([string]::IsNullOrWhiteSpace($effectiveTestRoot)) {
        $effectiveTestRoot = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'AD-Sentinel-OfflineTest')
    }
    $effectiveTestRoot = [System.IO.Path]::GetFullPath($effectiveTestRoot)
    $configuredRoot = [string]$Config.Environment.OutputDirectory
    if (-not [string]::IsNullOrWhiteSpace($configuredRoot) -and ($effectiveTestRoot.TrimEnd('\', '/') -ieq [System.IO.Path]::GetFullPath($configuredRoot).TrimEnd('\', '/'))) {
        throw 'SAFETY INTERLOCK: -OfflineTestRoot must not be the configured production OutputDirectory.'
    }

    $Config.Environment.OutputDirectory         = $effectiveTestRoot
    $Config.Environment.HistoryDirectory        = [System.IO.Path]::Combine($effectiveTestRoot, 'History')
    $Config.Environment.LogsDirectory           = [System.IO.Path]::Combine($effectiveTestRoot, 'Logs')
    $Config.Environment.TrainingAssignmentsPath = [System.IO.Path]::Combine($effectiveTestRoot, 'LMS_Training_Assignments.csv')

    # Always repoint the HR ledger into the test root (it may not exist: Module E is then skipped,
    # or MockData.HRLedgerRows is used). The live ledger is never read in offline mode.
    $Config.Environment.HRLedgerPath = [System.IO.Path]::Combine($effectiveTestRoot, 'HR_Training_Ledger.csv')

    $Config.DisasterRecoveryGate.GateAuditLogPath = [System.IO.Path]::Combine($effectiveTestRoot, 'Logs', 'SafetyGate_Audit.jsonl')

    # Force local PickupDirectory email capture in offline mode so network SMTP is never contacted
    $Config.Notifications.DeliveryMode           = 'PickupDirectory'
    $Config.Notifications.PickupDirectory        = [System.IO.Path]::Combine($effectiveTestRoot, 'MailPickup')
    $Config.Notifications.NotificationLedgerPath = [System.IO.Path]::Combine($effectiveTestRoot, 'Logs', 'Notification_History.csv')
}

$requiredDirs = @(
    $Config.Environment.OutputDirectory,
    $Config.Environment.HistoryDirectory,
    $Config.Environment.LogsDirectory
)
foreach ($dir in $requiredDirs) {
    if (-not [string]::IsNullOrWhiteSpace($dir)) {
        $dirCheckParams = @{
            LiteralPath = $dir
            PathType    = 'Container'
        }
        if (-not (Test-Path @dirCheckParams)) {
            $newDirParams = @{
                ItemType = 'Directory'
                Path     = $dir
                Force    = $true
            }
            New-Item @newDirParams | Out-Null
        }
    }
}

$step1Banner = @{
    Object          = '[*] Step 1/6: Capturing single-pass read-only Active Directory snapshot...'
    ForegroundColor = 'Cyan'
}
Write-Host @step1Banner

$snapParams = @{
    Config = $Config
}
if ($isOfflineMode) {
    $snapParams['MockData'] = $MockData
}
elseif (-not [string]::IsNullOrWhiteSpace($Server)) {
    $snapParams['Server'] = $Server
}
$snapshot = Get-SentinelADSnapshot @snapParams

$step2Banner = @{
    Object          = '[*] Step 2/6: Running Discovery Modules (A-E) & Contextual 5x5 / STRIDE / CIA Risk Engine...'
    ForegroundColor = 'Cyan'
}
Write-Host @step2Banner

$auditParams = @{
    Config   = $Config
    Snapshot = $snapshot
}
$assessment = Invoke-SentinelAuditEngine @auditParams

$step3Banner = @{
    Object          = '[*] Step 3/6: Checking Disaster Recovery Safety Gate & Remediation Preview...'
    ForegroundColor = 'Cyan'
}
Write-Host @step3Banner

$gateParams = @{
    Config = $Config
}
$remediationParams = @{
    Config   = $Config
    Findings = @($assessment.Findings)
    DryRun   = $true
}

if ($SimulateBackupCommandMissing) {
    $gateParams['SimulateCommandMissing'] = $true
    $remediationParams['SimulatedBackupSets'] = @()
}
elseif ($hasSimBackupsParam) {
    $gateParams['SimulatedBackupSets'] = $SimulatedBackupSets
    $remediationParams['SimulatedBackupSets'] = $SimulatedBackupSets
}
elseif ($isOfflineMode) {
    $gateParams['SimulatedBackupSets'] = @()
    $remediationParams['SimulatedBackupSets'] = @()
}

$backupGate = Test-SentinelBackupSafetyGate @gateParams
$dryRunPlan = Invoke-SentinelRemediation @remediationParams

$step4Banner = @{
    Object          = '[*] Step 4/6: Reconciling historical trend delta & LMS training assignments...'
    ForegroundColor = 'Cyan'
}
Write-Host @step4Banner

$histQueryParams = @{
    Path        = $Config.Environment.HistoryDirectory
    Filter      = 'Scan_*.json'
    ErrorAction = 'SilentlyContinue'
}
$historyFiles = @(
    Get-ChildItem @histQueryParams |
        Sort-Object -Property Name -Descending
)
$prevScan = $null
if ($historyFiles.Count -gt 0) {
    try {
        $prevReadParams = @{
            LiteralPath = $historyFiles[0].FullName
            Raw         = $true
            Encoding    = 'UTF8'
        }
        $prevRaw = Get-Content @prevReadParams
        $prevScan = $prevRaw | ConvertFrom-Json
    }
    catch {
        Write-Verbose ('Unable to parse previous history file: ' + $_.Exception.Message)
    }
}

$deltaParams = @{
    CurrentAssessment  = $assessment
    PreviousAssessment = $prevScan
}
$delta = Compare-SentinelScanHistory @deltaParams

$secEvents = @()
if ($isOfflineMode) {
    if ($hasMockEventsParam -and ($null -ne $MockSecurityEvents)) {
        $secEvents = @($MockSecurityEvents)
    }
}
else {
    $secEvents = @(Get-SentinelSecurityEvents -MaxEvents 15)
}

$notifications = @()
if (-not $SkipNotifications) {
    $step5Text = '[*] Step 5/6: Dispatching automated security & training notifications...'
    if ($isOfflineMode) { $step5Text = '[*] Step 5/6: Building notification previews (offline mode: nothing is sent or written to a mail folder)...' }
    $step5Banner = @{
        Object          = $step5Text
        ForegroundColor = 'Cyan'
    }
    Write-Host @step5Banner
    $notifParams = @{
        Config           = $Config
        AssessmentResult = $assessment
    }
    if ($isOfflineMode) { $notifParams['PreviewOnly'] = $true }
    $notifications = @(Send-SentinelNotifications @notifParams)
}
else {
    $step5SkipBanner = @{
        Object          = '[*] Step 5/6: Notifications skipped via -SkipNotifications.'
        ForegroundColor = 'DarkGray'
    }
    Write-Host @step5SkipBanner
}

# Training queue is updated AFTER notifications so reminder status reflects what really happened.
$trnParams = @{
    Config              = $Config
    Findings            = @($assessment.Findings)
    NotificationResults = @($notifications)
}
$trainingQueue = @(Update-SentinelTrainingWorkflow @trnParams)

# Export CSV findings contract (writes clean headers even when findings count is 0)
$csvPath = [System.IO.Path]::Combine($Config.Environment.OutputDirectory, 'Sentinel_Findings_Phase2.csv')
$csvCols = @(
    'RecordID',
    'Timestamp',
    'FindingID',
    'TargetIdentity',
    'Category',
    'Severity',
    'STRIDE',
    'CIA',
    'Likelihood',
    'Impact',
    'RiskScore',
    'RiskScoreText',
    'RiskRating',
    'IssueDescription',
    'RiskRationale',
    'HIPAA_Citation',
    'PCIDSS_Citation',
    'RemediationAction'
)

if (@($assessment.Findings).Count -gt 0) {
    $csvExportParams = @{
        LiteralPath       = $csvPath
        NoTypeInformation = $true
        Encoding          = 'UTF8'
        Force             = $true
    }
    $assessment.Findings |
        Select-Object -Property $csvCols |
        Export-Csv @csvExportParams
}
else {
    $headerLine = ($csvCols | ForEach-Object { '"' + $_ + '"' }) -join ','
    $csvHeaderSetParams = @{
        LiteralPath = $csvPath
        Value       = $headerLine
        Encoding    = 'UTF8'
    }
    Set-Content @csvHeaderSetParams
}

# Initialize deterministic fallback executive summary
$aiSummaryObj = [pscustomobject]@{
    Source     = 'Deterministic Built-in Executive Generator (Python/Ollama skipped or offline)'
    Generated  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    Anonymized = [bool]$Config.LocalAI.AnonymizeIdentities
    Summary    = (
        "Assessment of {0} identified {1} total finding(s) with an overall compliance grade of {2} (score: {3}; coverage: {8}). " +
        "Maximum contextual risk score is {4}/25 (Mean: {5}/25). " +
        "Disaster Recovery Safety Gate status is {6} ({7}). " +
        "Prioritize reviewing Critical and High privilege or authentication findings and verify a valid SystemState backup before scheduling remediation."
    ) -f $assessment.Domain, @($assessment.Findings).Count, $assessment.LegacyGrade, $(if ($null -ne $assessment.LegacyScore) { '{0}/100' -f $assessment.LegacyScore } else { 'not available' }), $assessment.MaxRiskScore, $assessment.AverageRiskScore, $backupGate.Status, $backupGate.ReasonCode, $assessment.CoverageStatus
}

$fullState = [ordered]@{
    Assessment         = $assessment
    BackupSafetyGate   = $backupGate
    HistoricalDelta    = $delta
    TrainingQueue      = $trainingQueue
    Notifications      = $notifications
    RemediationPreview = @($dryRunPlan.Actions)
    SecurityEvents     = $secEvents
    ExecutiveSummaryAI = $aiSummaryObj
}

$latestJsonPath = [System.IO.Path]::Combine($Config.Environment.OutputDirectory, 'Sentinel_Assessment_Latest.json')
$histFileName   = 'Scan_{0}.json' -f (Get-Date).ToString('yyyyMMdd_HHmmss')
$histJsonPath   = [System.IO.Path]::Combine($Config.Environment.HistoryDirectory, $histFileName)

$latestSetParams = @{
    LiteralPath = $latestJsonPath
    Value       = ($fullState | ConvertTo-Json -Depth 8)
    Encoding    = 'UTF8'
}
Set-Content @latestSetParams

$histSetParams = @{
    LiteralPath = $histJsonPath
    Value       = ($assessment | ConvertTo-Json -Depth 6)
    Encoding    = 'UTF8'
}
Set-Content @histSetParams

# Optional Step 6: Invoke Python Local Ollama Summarizer
$pyScript = [System.IO.Path]::Combine($PSScriptRoot, 'ai', 'invoke_ai_summary.py')
$pyScriptCheck = @{
    LiteralPath = $pyScript
    PathType    = 'Leaf'
}
$pythonCmd = Get-Command -Name 'python' -ErrorAction SilentlyContinue

# Offline/test runs never start the Python + Ollama step (no network calls, even to localhost).
if (-not $SkipAI -and -not $isOfflineMode -and [bool]$Config.LocalAI.Enabled -and (Test-Path @pyScriptCheck) -and ($null -ne $pythonCmd)) {
    $step6Banner = @{
        Object          = '[*] Step 6/6: Generating plain-English executive summary via Python + Local Ollama...'
        ForegroundColor = 'Cyan'
    }
    Write-Host @step6Banner
    try {
        $aiOutPath = [System.IO.Path]::Combine($Config.Environment.OutputDirectory, 'Sentinel_AI_Summary.json')
        # Remove any summary from a previous run so a failed step can never surface stale text.
        if (Test-Path -LiteralPath $aiOutPath -PathType Leaf) { Remove-Item -LiteralPath $aiOutPath -Force }
        $timeoutSec = if ($null -ne $Config.LocalAI.TimeoutSeconds -and [int]$Config.LocalAI.TimeoutSeconds -gt 0) {
            [int]$Config.LocalAI.TimeoutSeconds
        }
        else {
            25
        }

        $pyArgs = @(
            $pyScript,
            '--input', $latestJsonPath,
            '--output', $aiOutPath,
            '--endpoint', [string]$Config.LocalAI.OllamaEndpoint,
            '--model', [string]$Config.LocalAI.Model,
            '--timeout', [string]$timeoutSec
        )
        if ([bool]$Config.LocalAI.AnonymizeIdentities) {
            $pyArgs += '--anonymize'
        }

        & $pythonCmd.Source @pyArgs
        $aiOutCheck = @{
            LiteralPath = $aiOutPath
            PathType    = 'Leaf'
        }
        if ($LASTEXITCODE -eq 0 -and (Test-Path @aiOutCheck)) {
            $aiReadParams = @{
                LiteralPath = $aiOutPath
                Raw         = $true
                Encoding    = 'UTF8'
            }
            $aiRaw = Get-Content @aiReadParams
            $aiSummaryObj = $aiRaw | ConvertFrom-Json
            $fullState.ExecutiveSummaryAI = $aiSummaryObj
            $latestUpdateParams = @{
                LiteralPath = $latestJsonPath
                Value       = ($fullState | ConvertTo-Json -Depth 8)
                Encoding    = 'UTF8'
            }
            Set-Content @latestUpdateParams
        }
    }
    catch {
        Write-Warning ('Local AI summary fallback used: ' + $_.Exception.Message)
    }
}
else {
    $step6FallbackBanner = @{
        Object          = '[*] Step 6/6: Using deterministic built-in executive summary.'
        ForegroundColor = 'DarkGray'
    }
    Write-Host @step6FallbackBanner
}

# Build historical trend points (up to last 10 runs)
$trendPoints = New-Object -TypeName 'System.Collections.Generic.List[object]'
$allHist = @(
    Get-ChildItem @histQueryParams |
        Sort-Object -Property Name |
        Select-Object -Last 10
)
foreach ($hf in $allHist) {
    try {
        $hdReadParams = @{
            LiteralPath = $hf.FullName
            Raw         = $true
            Encoding    = 'UTF8'
        }
        $hdRaw = Get-Content @hdReadParams
        $hd = $hdRaw | ConvertFrom-Json
        $trendPoints.Add([pscustomobject]@{
            Timestamp    = [string]$hd.Timestamp
            LegacyScore  = $(if ($null -ne $hd.PSObject.Properties['LegacyScore'] -and $null -ne $hd.LegacyScore) { [int]$hd.LegacyScore } else { $null })
            LegacyGrade  = [string]$hd.LegacyGrade
            FindingCount = @($hd.Findings | Where-Object { $null -ne $_ }).Count
            MaxRisk      = [int]$hd.MaxRiskScore
        })
    }
    catch {
        Write-Verbose ('Skipping unreadable history file: ' + $hf.FullName)
    }
}

# Generate Self-Contained Interactive SPA Dashboard HTML
$dashboardPath = [System.IO.Path]::Combine($Config.Environment.OutputDirectory, 'AD-Sentinel-Dashboard.html')
$rawPayloadJson = ([pscustomobject]@{
    State  = $fullState
    Trends = $trendPoints
    AI     = $aiSummaryObj
} | ConvertTo-Json -Depth 8 -Compress)

# Escape <, >, and & inside JSON so no AD attribute string can prematurely close the <script> element
$safeEmbeddedJson = $rawPayloadJson.Replace('&', '\u0026').Replace('<', '\u003c').Replace('>', '\u003e')

$htmlTemplate = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AD-Sentinel | Cybersecurity &amp; Compliance Governance Portal</title>
<style>
  :root {
    --bg-dark: #0b0f19;
    --bg-card: #111827;
    --bg-panel: #1e293b;
    --border: #334155;
    --text-main: #f1f5f9;
    --text-muted: #94a3b8;
    --accent: #38bdf8;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #06b6d4;
    --good: #10b981;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg-dark);
    color: var(--text-main);
    padding: 20px;
    line-height: 1.45;
  }
  .container { max-width: 1380px; margin: 0 auto; }
  .header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 24px;
    margin-bottom: 18px;
  }
  .header h1 { font-size: 22px; color: var(--accent); font-weight: 800; }
  .header p { font-size: 13px; color: var(--text-muted); margin-top: 4px; }
  .meta { text-align: right; font-size: 12px; color: var(--text-muted); }
  .btn {
    background: var(--accent);
    color: #0f172a;
    border: none;
    padding: 8px 14px;
    border-radius: 6px;
    font-weight: 700;
    cursor: pointer;
    font-size: 12px;
    margin-top: 8px;
  }
  .grid-5 {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 14px;
    margin-bottom: 18px;
  }
  .card {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 18px;
  }
  .card .lbl {
    font-size: 11px;
    text-transform: uppercase;
    color: var(--text-muted);
    font-weight: 700;
    letter-spacing: 0.5px;
  }
  .card .val { font-size: 26px; font-weight: 800; margin-top: 4px; }
  .card .sub { font-size: 11px; color: var(--text-muted); margin-top: 4px; }
  .two-col {
    display: grid;
    grid-template-columns: 2fr 1fr;
    gap: 16px;
    margin-bottom: 18px;
  }
  .panel {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px;
    margin-bottom: 18px;
  }
  .panel h2 {
    font-size: 15px;
    color: var(--accent);
    margin-bottom: 12px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 8px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .controls { display: flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
  input, select {
    background: var(--bg-panel);
    color: var(--text-main);
    border: 1px solid var(--border);
    padding: 7px 12px;
    border-radius: 6px;
    font-size: 12px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th {
    background: var(--bg-panel);
    color: var(--text-muted);
    text-align: left;
    padding: 9px 10px;
    font-weight: 700;
    border-bottom: 1px solid var(--border);
  }
  td { padding: 9px 10px; border-bottom: 1px solid #1f2937; vertical-align: top; }
  code {
    background: #0f172a;
    color: var(--accent);
    padding: 2px 6px;
    border-radius: 4px;
    font-size: 11px;
  }
  .badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 5px;
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
  }
  .b-Critical { background: rgba(239,68,68,0.2); color: #f87171; border: 1px solid var(--crit); }
  .b-High { background: rgba(249,115,22,0.2); color: #fb923c; border: 1px solid var(--high); }
  .b-Medium { background: rgba(234,179,8,0.2); color: #facc15; border: 1px solid var(--med); }
  .b-Low { background: rgba(6,182,212,0.2); color: #22d3ee; border: 1px solid var(--low); }
  .b-PERMITTED, .b-DELIVERED, .b-Completed {
    background: rgba(16,185,129,0.2);
    color: #34d399;
    border: 1px solid var(--good);
  }
  .b-BLOCKED, .b-FAILED, .b-Failed {
    background: rgba(239,68,68,0.2);
    color: #f87171;
    border: 1px solid var(--crit);
  }
  .ai-box {
    background: rgba(56,189,248,0.08);
    border-left: 4px solid var(--accent);
    padding: 12px 16px;
    border-radius: 6px;
    font-size: 13px;
    white-space: pre-line;
  }
  .muted-sm { color: #94a3b8; font-size: 11px; }
  .rationale-text { color: #38bdf8; font-size: 11px; }
  .fix-label { color: #34d399; font-weight: 700; }
  .divider { border: 0; border-top: 1px solid #334155; margin: 8px 0; }
  @media print {
    body {
      padding: 0;
      background: #0b0f19 !important;
      -webkit-print-color-adjust: exact !important;
      print-color-adjust: exact !important;
    }
    .no-print { display: none !important; }
    .panel, .card, .header { break-inside: avoid; page-break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>AD-SENTINEL // Cybersecurity &amp; Compliance Governance Portal</h1>
      <p id="hdr-sub"></p>
    </div>
    <div class="meta">
      <div id="hdr-time"></div>
      <button type="button" class="btn no-print" id="btn-print">Export 1-Click Executive PDF</button>
    </div>
  </div>

  <div class="grid-5" id="kpi-grid"></div>

  <div class="two-col">
    <div class="panel">
      <h2>
        <span>Plain-English AI Executive Summary (Local Ollama Pipeline)</span>
        <span id="ai-src" class="muted-sm"></span>
      </h2>
      <div class="ai-box" id="ai-text"></div>
    </div>
    <div class="panel">
      <h2>
        <span>Disaster Recovery Safety Gate &amp; Scan Delta</span>
        <span id="gate-badge"></span>
      </h2>
      <div id="gate-details" style="font-size:12px; line-height:1.6;"></div>
    </div>
  </div>

  <div class="panel">
    <h2>
      <span>Prioritized Security Findings (STRIDE + CIA + 5x5 Contextual Risk Matrix)</span>
      <span id="fnd-count"></span>
    </h2>
    <div class="controls no-print">
      <input type="text" id="q-search" placeholder="Search identity, finding ID, description...">
      <select id="q-sev">
        <option value="">All Severities</option>
        <option value="Critical">Critical</option>
        <option value="High">High</option>
        <option value="Medium">Medium</option>
        <option value="Low">Low</option>
      </select>
      <select id="q-stride">
        <option value="">All STRIDE Threats</option>
        <option value="Spoofing">Spoofing</option>
        <option value="Tampering">Tampering</option>
        <option value="Repudiation">Repudiation</option>
        <option value="Information Disclosure">Information Disclosure</option>
        <option value="Denial of Service">Denial of Service</option>
        <option value="Elevation of Privilege">Elevation of Privilege</option>
      </select>
      <select id="q-cat">
        <option value="">All Categories</option>
        <option value="Account Lifecycle">Account Lifecycle</option>
        <option value="Privileged Access">Privileged Access</option>
        <option value="Authentication Controls">Authentication Controls</option>
        <option value="Kerberos Attack Surface">Kerberos Attack Surface</option>
        <option value="Workforce Training Compliance">Workforce Training Compliance</option>
      </select>
    </div>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Identity</th>
          <th>Severity</th>
          <th>5x5 Risk (L&times;I)</th>
          <th>STRIDE &amp; CIA</th>
          <th>Description &amp; Contextual Rationale</th>
          <th>Regulatory Mapping &amp; Safe Fix</th>
        </tr>
      </thead>
      <tbody id="fnd-body"></tbody>
    </table>
  </div>

  <div class="two-col">
    <div class="panel">
      <h2><span>Workforce Training Follow-Up &amp; LMS Course Queue</span></h2>
      <table>
        <thead>
          <tr>
            <th>Identity</th>
            <th>Department</th>
            <th>Finding</th>
            <th>Assigned Course</th>
            <th>Due Date</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody id="trn-body"></tbody>
      </table>
    </div>
    <div class="panel">
      <h2><span>Automated Notification &amp; Historical Trend Telemetry</span></h2>
      <table>
        <thead>
          <tr>
            <th>Type</th>
            <th>Recipient</th>
            <th>Mode</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody id="notif-body"></tbody>
      </table>
      <hr class="divider">
      <table>
        <thead>
          <tr>
            <th>Scan Timestamp</th>
            <th>Compliance Score</th>
            <th>Findings</th>
            <th>Peak Risk</th>
          </tr>
        </thead>
        <tbody id="trend-body"></tbody>
      </table>
    </div>
  </div>
</div>

<script id="sentinel-data" type="application/json">__SENTINEL_JSON_PAYLOAD__</script>
<script>
(function () {
  "use strict";

  function escapeHtml(value) {
    if (value === null || value === undefined) {
      return "";
    }
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeBadgeClass(value) {
    const cleaned = String(value || "").replace(/[^a-zA-Z0-9_-]/g, "");
    return "b-" + cleaned;
  }

  const rawJson = document.getElementById("sentinel-data").textContent;
  const DATA = JSON.parse(rawJson);
  const A = (DATA.State && DATA.State.Assessment) ? DATA.State.Assessment : {};
  const G = (DATA.State && DATA.State.BackupSafetyGate) ? DATA.State.BackupSafetyGate : {};
  const D = (DATA.State && DATA.State.HistoricalDelta) ? DATA.State.HistoricalDelta : {};
  const findingsList = Array.isArray(A.Findings) ? A.Findings : [];
  const trainingList = Array.isArray(DATA.State && DATA.State.TrainingQueue) ? DATA.State.TrainingQueue : [];
  const notifList = Array.isArray(DATA.State && DATA.State.Notifications) ? DATA.State.Notifications : [];
  const trendList = Array.isArray(DATA.Trends) ? DATA.Trends : [];

  document.getElementById("hdr-sub").innerHTML =
    "Target Domain: <strong>" + escapeHtml(A.Domain) + "</strong> &bull; " +
    "DC: <strong>" + escapeHtml(A.DomainController) + "</strong> &bull; " +
    "Frameworks: <strong>HIPAA 45 CFR 164.308/312 &amp; PCI-DSS v4.0</strong>";

  document.getElementById("hdr-time").innerHTML =
    "Scan Timestamp: <strong>" + escapeHtml(A.Timestamp) + "</strong><br>" +
    "Users Audited: <strong>" + escapeHtml(A.TotalUsers) + " (" + escapeHtml(A.EnabledUsers) + " enabled)</strong>";

  function shown(value) {
    return (value === null || value === undefined || value === "") ? "\u2014" : value;
  }
  const hasScore = (A.LegacyScore !== null && A.LegacyScore !== undefined);
  const legacyScore = hasScore ? Number(A.LegacyScore) : null;
  const coverage = A.CoverageStatus || "Unknown";
  const gradeColor = !hasScore ? "var(--crit)" : (legacyScore >= 80 ? "var(--good)" : (legacyScore >= 60 ? "var(--med)" : "var(--crit)"));
  const scoreText = hasScore ? (legacyScore + "/100 (" + A.LegacyGrade + ")") : "No score (" + (A.LegacyGrade || "INCOMPLETE") + ")";
  const hasDelta = (D.ScoreDelta !== null && D.ScoreDelta !== undefined);
  const scoreDelta = hasDelta ? Number(D.ScoreDelta) : 0;
  const deltaSign = !hasDelta ? "n/a" : (scoreDelta >= 0 ? ("+" + scoreDelta) : String(scoreDelta));
  const moduleMap = A.ModuleStatus || {};
  const moduleText = Object.keys(moduleMap).map(function (k) {
    return k + ": " + (moduleMap[k].Status || "?");
  }).join(" | ");
  const newCount = Array.isArray(D.NewFindings) ? D.NewFindings.length : 0;
  const resolvedCount = Array.isArray(D.ResolvedFindings) ? D.ResolvedFindings.length : 0;
  const persistentCount = Array.isArray(D.PersistentFindings) ? D.PersistentFindings.length : 0;

  document.getElementById("kpi-grid").innerHTML =
    '<div class="card"><div class="lbl">Compliance Posture</div>' +
      '<div class="val" style="color:' + gradeColor + '">' + escapeHtml(scoreText) + '</div>' +
      '<div class="sub">Coverage: ' + escapeHtml(coverage) + ' | Delta vs prior: ' + escapeHtml(deltaSign) + '</div>' +
      '<div class="sub">Modules ' + escapeHtml(moduleText) + '</div></div>' +
    '<div class="card"><div class="lbl">Total Findings</div>' +
      '<div class="val" style="color:var(--accent)">' + escapeHtml(findingsList.length) + '</div>' +
      '<div class="sub">New: ' + escapeHtml(newCount) + ' | Resolved: ' + escapeHtml(resolvedCount) + '</div></div>' +
    '<div class="card"><div class="lbl">Peak Contextual Risk</div>' +
      '<div class="val" style="color:var(--crit)">' + escapeHtml(A.MaxRiskScore) + '/25</div>' +
      '<div class="sub">Mean Risk Score: ' + escapeHtml(A.AverageRiskScore) + '/25</div></div>' +
    '<div class="card"><div class="lbl">Backup Safety Gate</div>' +
      '<div class="val"><span class="badge ' + safeBadgeClass(G.Status) + '">' + escapeHtml(G.Status) + '</span></div>' +
      '<div class="sub">' + escapeHtml(G.ReasonCode) + '</div></div>' +
    '<div class="card"><div class="lbl">Training Queue</div>' +
      '<div class="val" style="color:var(--med)">' + escapeHtml(trainingList.length) + '</div>' +
      '<div class="sub">' + escapeHtml(A.WorkforceAudited) + ' staff reconciled</div></div>';

  document.getElementById("ai-src").textContent = (DATA.AI && DATA.AI.Source) ? String(DATA.AI.Source) : "";
  document.getElementById("ai-text").textContent = (DATA.AI && DATA.AI.Summary) ? String(DATA.AI.Summary) : "";

  document.getElementById("gate-badge").innerHTML =
    '<span class="badge ' + safeBadgeClass(G.Status) + '">' + escapeHtml(G.Status) + '</span>';

  const backupAgeText = (G.BackupAgeHours !== null && G.BackupAgeHours !== undefined)
    ? (escapeHtml(G.BackupAgeHours) + "h old")
    : "N/A";

  document.getElementById("gate-details").innerHTML =
    ((A.CoverageNotes && A.CoverageNotes.length) ? ("<p><strong>Coverage notes:</strong> " + escapeHtml([].concat(A.CoverageNotes).join(" / ")) + "</p>") : "") +
    "<p><strong>Gate Verdict:</strong> " + escapeHtml(G.Message) + "</p>" +
    "<p><strong>Last Backup Time:</strong> " + escapeHtml(G.BackupTime || "None") + " (" + backupAgeText + ")</p>" +
    "<p><strong>SystemState / AD Capable:</strong> " + (G.SystemStateIncluded ? "Yes" : "No") + "</p>" +
    '<hr class="divider">' +
    "<p><strong>Historical Comparison:</strong> " + escapeHtml(D.PreviousTimestamp || "None") + "</p>" +
    "<p><strong>New Findings:</strong> " + escapeHtml(newCount) +
    " | <strong>Resolved:</strong> " + escapeHtml(resolvedCount) +
    " | <strong>Persistent:</strong> " + escapeHtml(persistentCount) + "</p>";

  function renderFindings() {
    const q = (document.getElementById("q-search").value || "").toLowerCase();
    const sev = document.getElementById("q-sev").value;
    const stride = document.getElementById("q-stride").value;
    const cat = document.getElementById("q-cat").value;

    const filtered = findingsList.filter(function (f) {
      if (sev && f.Severity !== sev) {
        return false;
      }
      if (cat && f.Category !== cat) {
        return false;
      }
      if (stride && String(f.STRIDE || "").indexOf(stride) === -1) {
        return false;
      }
      if (q) {
        const hay = (
          String(f.FindingID || "") + " " +
          String(f.TargetIdentity || "") + " " +
          String(f.FindingTitle || "") + " " +
          String(f.IssueDescription || "") + " " +
          String(f.RiskRationale || "")
        ).toLowerCase();
        if (hay.indexOf(q) === -1) {
          return false;
        }
      }
      return true;
    });

    document.getElementById("fnd-count").textContent =
      "Showing " + filtered.length + " of " + findingsList.length + " findings";

    if (filtered.length === 0) {
      document.getElementById("fnd-body").innerHTML =
        '<tr><td colspan="7">No matching security findings for the current filter criteria.</td></tr>';
      return;
    }

    document.getElementById("fnd-body").innerHTML = filtered.map(function (f) {
      return (
        "<tr>" +
          "<td><strong>" + escapeHtml(f.FindingID) + "</strong><br>" +
            '<span class="muted-sm">' + escapeHtml(f.Category) + "</span></td>" +
          "<td><code>" + escapeHtml(f.TargetIdentity) + "</code></td>" +
          '<td><span class="badge ' + safeBadgeClass(f.Severity) + '">' + escapeHtml(f.Severity) + "</span></td>" +
          "<td><strong>" + escapeHtml(shown(f.RiskScoreText || (f.RiskScore ? f.RiskScore + "/25" : ""))) + "</strong> (" + escapeHtml(shown(f.RiskRating)) + ")<br>" +
            '<span class="muted-sm">L=' + escapeHtml(shown(f.Likelihood)) + " &times; I=" + escapeHtml(shown(f.Impact)) + "</span></td>" +
          "<td><strong>STRIDE:</strong> " + escapeHtml(shown(f.STRIDE)) + "<br>" +
            "<strong>CIA:</strong> " + escapeHtml(shown(f.CIA)) + "</td>" +
          "<td>" + escapeHtml(f.IssueDescription) + "<br>" +
            '<span class="rationale-text"><strong>Rationale:</strong> ' + escapeHtml(f.RiskRationale) + "</span></td>" +
          '<td><span class="muted-sm">' + escapeHtml(f.HIPAA_Citation) + "<br>" + escapeHtml(f.PCIDSS_Citation) + "</span><br>" +
            '<span class="fix-label">Fix:</span> ' + escapeHtml(f.RemediationAction) + "</td>" +
        "</tr>"
      );
    }).join("");
  }

  document.getElementById("trn-body").innerHTML = trainingList.length > 0
    ? trainingList.map(function (t) {
        return (
          "<tr>" +
            "<td><code>" + escapeHtml(t.SamAccountName) + "</code></td>" +
            "<td>" + escapeHtml(t.Department) + "</td>" +
            "<td>" + escapeHtml(t.FindingID) + "</td>" +
            "<td>" + escapeHtml(t.AssignedCourse) + "</td>" +
            "<td>" + escapeHtml(t.DueDate) + "</td>" +
            '<td><span class="badge b-Medium">' + escapeHtml(t.Status) + "</span></td>" +
          "</tr>"
        );
      }).join("")
    : '<tr><td colspan="6">All workforce training records are current.</td></tr>';

  document.getElementById("notif-body").innerHTML = notifList.length > 0
    ? notifList.map(function (n) {
        return (
          "<tr>" +
            "<td>" + escapeHtml(n.MessageType) + "</td>" +
            "<td><code>" + escapeHtml(n.Recipient) + "</code></td>" +
            "<td>" + escapeHtml(n.DeliveryMode) + "</td>" +
            '<td><span class="badge ' + safeBadgeClass(n.Status) + '">' + escapeHtml(n.Status) + "</span></td>" +
          "</tr>"
        );
      }).join("")
    : '<tr><td colspan="4">No notifications triggered in this run.</td></tr>';

  document.getElementById("trend-body").innerHTML = trendList.length > 0
    ? trendList.map(function (pt) {
        return (
          "<tr>" +
            "<td>" + escapeHtml(pt.Timestamp) + "</td>" +
            "<td><strong>" + escapeHtml((pt.LegacyScore === null || pt.LegacyScore === undefined) ? "No score" : pt.LegacyScore + "/100") + "</strong></td>" +
            "<td>" + escapeHtml(pt.FindingCount) + "</td>" +
            "<td>" + escapeHtml(pt.MaxRisk) + "/25</td>" +
          "</tr>"
        );
      }).join("")
    : '<tr><td colspan="4">No historical scan snapshots recorded yet.</td></tr>';

  document.getElementById("btn-print").addEventListener("click", function () {
    window.print();
  });
  document.getElementById("q-search").addEventListener("input", renderFindings);
  document.getElementById("q-sev").addEventListener("change", renderFindings);
  document.getElementById("q-stride").addEventListener("change", renderFindings);
  document.getElementById("q-cat").addEventListener("change", renderFindings);

  renderFindings();
})();
</script>
</body>
</html>
'@

$finalHtml = $htmlTemplate.Replace('__SENTINEL_JSON_PAYLOAD__', $safeEmbeddedJson)
$dashSetParams = @{
    LiteralPath = $dashboardPath
    Value       = $finalHtml
    Encoding    = 'UTF8'
}
Set-Content @dashSetParams

Write-Host ''
$doneBanner = @{
    Object          = ('[+] AD-Sentinel 3.0 assessment finished. Score: {0} (Grade {1}, coverage {2}) | Max Risk: {3}/25' -f $(if ($null -ne $assessment.LegacyScore) { '{0}/100' -f $assessment.LegacyScore } else { 'not available' }), $assessment.LegacyGrade, $assessment.CoverageStatus, $assessment.MaxRiskScore)
    ForegroundColor = $(if ($assessment.CoverageStatus -eq 'Complete') { 'Green' } else { 'Yellow' })
}
Write-Host @doneBanner

foreach ($note in @($assessment.CoverageNotes)) {
    if ($note) { Write-Warning ('Coverage: ' + $note) }
}
$gateColor = if ($backupGate.Allowed) { 'Green' } else { 'Yellow' }
$gateBanner = @{
    Object          = ('[+] Safety Gate: {0}' -f $backupGate.Message)
    ForegroundColor = $gateColor
}
Write-Host @gateBanner

$dashBanner = @{
    Object          = ('[+] Interactive Dashboard written to: {0}' -f $dashboardPath)
    ForegroundColor = 'Cyan'
}
Write-Host @dashBanner

if ($OpenDashboard -and (-not $isOfflineMode)) {
    Start-Process -FilePath $dashboardPath
}
