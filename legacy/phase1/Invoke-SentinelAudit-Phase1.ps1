#Requires -Version 5.1
<#
.SYNOPSIS
    AD-Sentinel Phase 1 - Read-only Active Directory governance, attack surface, and
    compliance auditing engine.

.DESCRIPTION
    Performs a deterministic, strictly read-only assessment of an on-premises Active Directory
    domain for small-to-midsize healthcare organizations and maps every discovered condition to
    the HIPAA Security Rule (45 CFR Part 164, Subpart C) and PCI DSS v4.0.x Requirements 7, 8
    and 12.6.

    Discovery modules
        A  Inactivity & Dormancy Audit           IAM-01, IAM-02, IAM-03
        B  Privileged Access Review              PRV-01
        C  Credential Hygiene & Policy           PWD-01 .. PWD-08
        D  Kerberos Exposure                     KERB-01, KERB-02
        E  Workforce Compliance Reconciliation   TRN-01, TRN-02, TRN-03

    Scoring: base 100, minus 15 per Critical, 10 per High, 5 per Medium (Low = 0), clamped
    to 0-100 and graded A (90-100), B (80-89), C (70-79), D (60-69), F (<60).

    The engine never writes to Active Directory. Its only side effects are creating the
    output directory if needed and writing Sentinel_Findings_Phase1.csv.

.PARAMETER OutputDirectory
    Folder that receives Sentinel_Findings_Phase1.csv. Default: C:\AD-Sentinel

.PARAMETER HRLedgerPath
    HR training ledger CSV. Default: <OutputDirectory>\HR_Training_Ledger.csv

.PARAMETER AdminWhitelist
    sAMAccountNames approved to hold membership in privileged groups.
    Default: Administrator, da_admin

.PARAMETER PciInactivityDays
    PCI DSS inactivity threshold in days. Default: 90

.PARAMETER HipaaInactivityDays
    HIPAA termination-control threshold in days. Default: 180

.PARAMETER TrainingValidityDays
    Maximum age of the last security awareness training. Default: 365

.PARAMETER WorkforceOU
    OU names (under the domain root) or full DNs holding workforce identities that must have
    training records. Default: Clinic-Staff, Clinic-Admins

.PARAMETER Server
    Domain controller to query. Default: the PDC emulator.

.PARAMETER NoColor
    Disables ANSI and console colors in the dashboard.

.PARAMETER PassThru
    Emits the finding objects to the pipeline after the dashboard is rendered.

.EXAMPLE
    .\Invoke-SentinelAudit-Phase1.ps1 -Verbose

.EXAMPLE
    $findings = .\Invoke-SentinelAudit-Phase1.ps1 -PassThru -NoColor
    $findings | Group-Object Severity

.NOTES
    Project : AD-Sentinel - Phase 1 (CIS 4365, University of North Florida)
    Target  : Windows Server 2022; Windows PowerShell 5.1 or PowerShell 7+
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = 'C:\AD-Sentinel',

    [Parameter()]
    [string]$HRLedgerPath,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string[]]$AdminWhitelist = @('Administrator', 'da_admin'),

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$PciInactivityDays = 90,

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$HipaaInactivityDays = 180,

    [Parameter()]
    [ValidateRange(1, 3650)]
    [int]$TrainingValidityDays = 365,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string[]]$WorkforceOU = @('Clinic-Staff', 'Clinic-Admins'),

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [switch]$NoColor,

    [Parameter()]
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

$script:AuditStart     = Get-Date
$script:AuditTimestamp = $script:AuditStart.ToString("yyyy-MM-dd'T'HH:mm:sszzz")

if (-not $HRLedgerPath) {
    $HRLedgerPath = Join-Path -Path $OutputDirectory -ChildPath 'HR_Training_Ledger.csv'
}

#region ---------------------------------------------------------------- Statutory mapping matrix

# The section sign is built from its code point so the file stays pure ASCII. Windows
# PowerShell 5.1 reads BOM-less scripts as ANSI, which would corrupt a literal section sign.
$Sect = [char]0x00A7
$CFR  = "45 CFR $Sect"

# Citation format: "<citation> - <descriptor>", multiple citations separated by "; ".
# The dashboard splits on those delimiters to count distinct statutory provisions.
$script:ComplianceMatrix = [ordered]@{
    'IAM-01' = @{
        Title          = 'Dormant Account Exceeds 90-Day Inactivity Threshold'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(4)(ii)(C) - Access Establishment and Modification; $CFR 164.308(a)(1)(ii)(D) - Information System Activity Review"
        PCIDSS         = 'Req 8.2.6 - Inactive user accounts removed or disabled within 90 days'
        Recommendation = 'Validate employment and business need with the department manager. If no documented justification exists, disable the account (Disable-ADUser), move it to a quarantine OU, and schedule deletion per the retention policy.'
    }
    'IAM-02' = @{
        Title          = 'Stale Account Exceeds 180-Day Termination Control Threshold'
        Severity       = 'High'
        HIPAA          = "$CFR 164.308(a)(3)(ii)(C) - Termination Procedures; $CFR 164.308(a)(4)(ii)(C) - Access Establishment and Modification"
        PCIDSS         = 'Req 8.2.6 - Inactive user accounts removed or disabled within 90 days; Req 8.2.5 - Access for terminated users immediately revoked'
        Recommendation = 'Disable immediately, reset the password, strip group memberships, and reconcile against HR termination records. Document the action in the offboarding log and determine why the termination workflow did not revoke access.'
    }
    'IAM-03' = @{
        Title          = 'Provisioned Account Never Used'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(4)(ii)(B) - Access Authorization; $CFR 164.308(a)(4)(ii)(C) - Access Establishment and Modification"
        PCIDSS         = 'Req 8.2.6 - Inactive user accounts removed or disabled within 90 days; Req 8.2.4 - User ID lifecycle changes authorized and managed'
        Recommendation = 'Confirm the originating access request. Disable accounts not claimed within the onboarding window and require re-authorization before re-enabling.'
    }
    'PRV-01' = @{
        Title          = 'Unauthorized Privileged Group Membership'
        Severity       = 'Critical'
        HIPAA          = "$CFR 164.308(a)(4)(i) - Information Access Management; $CFR 164.308(a)(4)(ii)(B) - Access Authorization; $CFR 164.312(a)(1) - Access Control"
        PCIDSS         = 'Req 7.2.1 - Access control model defined; Req 7.2.2 - Least privilege by job function; Req 7.2.4 - User accounts and privileges reviewed'
        Recommendation = 'Remove the principal from the privileged group immediately (Remove-ADGroupMember). If elevated duties are justified, issue a separate named tier-0 admin account and add it to the whitelist. Review DC Security log events 4728/4732/4756 to determine who granted the membership and when.'
    }
    'PWD-01' = @{
        Title          = 'Password Never Expires Flag Set'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.9 - Passwords changed at least every 90 days when used as the sole factor'
        Recommendation = 'Clear the flag (Set-ADUser -PasswordNeverExpires $false). For third-party accounts also set an AccountExpirationDate aligned to the contract term; migrate genuine service identities to Group Managed Service Accounts (gMSA).'
    }
    'PWD-02' = @{
        Title          = 'Password Not Required (PASSWD_NOTREQD)'
        Severity       = 'High'
        HIPAA          = "$CFR 164.312(d) - Person or Entity Authentication; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.1 - All user access authenticated with at least one factor'
        Recommendation = 'Clear the flag (Set-ADUser -PasswordNotRequired $false) and immediately set a strong password so the account cannot hold an empty one. Replace shared kiosk logons with named accounts, badge-tap SSO, or a locked-down kiosk mode.'
    }
    'PWD-03' = @{
        Title          = 'Account Lockout Policy Insufficient'
        Severity       = 'High'
        HIPAA          = "$CFR 164.308(a)(5)(ii)(C) - Log-in Monitoring; $CFR 164.312(d) - Person or Entity Authentication"
        PCIDSS         = 'Req 8.3.4 - Lockout after no more than 10 invalid attempts for at least 30 minutes'
        Recommendation = 'Set LockoutThreshold to 10 or fewer (5-10 recommended) and LockoutDuration to at least 30 minutes via the Default Domain Policy or Set-ADDefaultDomainPasswordPolicy. Forward event 4740 to monitoring.'
    }
    'PWD-04' = @{
        Title          = 'Minimum Password Length Below 12 Characters'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.6 - Minimum password length of 12 characters'
        Recommendation = 'Raise MinPasswordLength to at least 12 (14 or more recommended). Apply stricter Fine-Grained Password Policies to privileged and service tiers.'
    }
    'PWD-05' = @{
        Title          = 'Password Complexity Disabled'
        Severity       = 'High'
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.6 - Passwords contain both numeric and alphabetic characters'
        Recommendation = 'Enable ComplexityEnabled in the domain password policy, or enforce equivalent composition rules with a banned-password filter.'
    }
    'PWD-06' = @{
        Title          = 'Reversible Password Encryption Enabled'
        Severity       = 'Critical'
        HIPAA          = "$CFR 164.312(a)(2)(iv) - Encryption and Decryption; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.2 - Strong cryptography renders authentication factors unreadable in storage'
        Recommendation = 'Disable reversible encryption at the policy and account level, then force a password change for every affected account; previously stored reversible values persist until the next change.'
    }
    'PWD-07' = @{
        Title          = 'Password History Below Four Generations'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.7 - New passwords may not match any of the last four'
        Recommendation = 'Set PasswordHistoryCount to 4 or more (24 recommended), paired with a non-zero MinPasswordAge to prevent history cycling.'
    }
    'PWD-08' = @{
        Title          = 'Maximum Password Age Non-Compliant'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.9 - Passwords changed at least every 90 days when used as the sole factor'
        Recommendation = 'Set MaxPasswordAge to 90 days or less, or document MFA or dynamic risk-based analysis that satisfies the 8.3.9 alternative.'
    }
    'KERB-01' = @{
        Title          = 'Kerberoastable Service Principal on User Account'
        Severity       = 'High'
        HIPAA          = "$CFR 164.312(a)(1) - Access Control; $CFR 164.312(d) - Person or Entity Authentication; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.6.3 - Application and system account passwords protected against misuse; Req 8.3.2 - Strong cryptography for authentication factors; Req 7.2.5 - Application and system accounts assigned least privilege'
        Recommendation = 'Migrate the service to a Group Managed Service Account (gMSA). If that is not possible, set a random 25+ character password on a rotation schedule, restrict msDS-SupportedEncryptionTypes to AES only (0x18), remove unneeded privileges, and alert on event 4769 requests using RC4 (ticket encryption type 0x17).'
    }
    'KERB-02' = @{
        Title          = 'Kerberos Pre-Authentication Disabled (AS-REP Roastable)'
        Severity       = 'High'
        HIPAA          = "$CFR 164.312(d) - Person or Entity Authentication; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.1 - All user access authenticated with at least one factor; Req 8.3.2 - Strong cryptography for authentication factors'
        Recommendation = 'Re-enable pre-authentication (Set-ADAccountControl -DoesNotRequirePreAuth $false), rotate the password, and confirm no legacy application depends on the setting.'
    }
    'TRN-01' = @{
        Title          = 'Annual Security Awareness Training Overdue'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(5)(i) - Security Awareness and Training"
        PCIDSS         = 'Req 12.6.3 - Security awareness training upon hire and at least every 12 months'
        Recommendation = 'Assign the annual HIPAA/PCI security awareness module with a completion deadline, notify the department manager, and record attestation in the LMS. Apply the sanction policy for persistent non-completion.'
    }
    'TRN-02' = @{
        Title          = 'No Verifiable Training Record for Active Workforce Member'
        Severity       = 'Medium'
        HIPAA          = "$CFR 164.308(a)(5)(i) - Security Awareness and Training; $CFR 164.308(a)(3)(ii)(B) - Workforce Clearance Procedure"
        PCIDSS         = 'Req 12.6.3 - Security awareness training upon hire and at least every 12 months'
        Recommendation = 'Confirm whether the account belongs to a current workforce member. If yes, enroll in training immediately and add the person to the HR/LMS roster; if not, treat it as an orphaned identity and disable it.'
    }
    'TRN-03' = @{
        Title          = 'Orphaned HR Training Record'
        Severity       = 'Low'
        HIPAA          = "$CFR 164.308(a)(3)(ii)(B) - Workforce Clearance Procedure"
        PCIDSS         = 'Req 8.2.4 - User ID lifecycle changes authorized and managed'
        Recommendation = 'Reconcile the HR/LMS roster with Active Directory: correct the SamAccountName or email key, or confirm the person was never provisioned or has departed and archive the record.'
    }
}

$script:SeverityOrder   = @('Critical', 'High', 'Medium', 'Low')
$script:SeverityPenalty = @{ Critical = 15; High = 10; Medium = 5; Low = 0 }
$script:SeverityRank    = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }

#endregion

#region ---------------------------------------------------------------- Runtime state

$script:Findings                 = New-Object -TypeName 'System.Collections.Generic.List[object]'
$script:ModuleStatus             = [ordered]@{}
$script:TotalUsers               = 0
$script:EnabledUsers             = 0
$script:PrivilegedPrincipalCount = 0
$script:WorkforceAudited         = 0
$script:LogonSyncIntervalDays    = 14
$script:DashWidth                = 100

# Reusable LDAP filter fragments. Bitwise matching rule 1.2.840.113556.1.4.803 (AND) is
# evaluated server-side, so only matching objects cross the wire.
$LdapPerson         = '(objectCategory=person)(objectClass=user)'
$LdapEnabled        = '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
$FilterEnabledUsers = "(&$LdapPerson$LdapEnabled)"

#endregion

#region ---------------------------------------------------------------- Helper functions

function Test-SentinelElevation {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-LdapFilterValue {
    # RFC 4515 escaping for values embedded in LDAP filters (backslash must be first).
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    return ($Value -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00')
}

function ConvertFrom-SentinelFileTime {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    $ticks = [int64]0
    if (-not [int64]::TryParse([string]$Value, [ref]$ticks)) { return $null }
    if ($ticks -le 0 -or $ticks -eq [int64]::MaxValue) { return $null }
    try { return [DateTime]::FromFileTime($ticks) } catch { return $null }
}

function ConvertTo-SentinelDate {
    # Culture-invariant parsing so the ledger is read identically on any server locale.
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $formats = [string[]]@('yyyy-MM-dd', "yyyy-MM-dd'T'HH:mm:ss", 'yyyy-MM-dd HH:mm:ss', 'yyyy/MM/dd', 'MM/dd/yyyy', 'M/d/yyyy', 'MM-dd-yyyy')
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $styles  = [Globalization.DateTimeStyles]::AssumeLocal
    $parsed  = [DateTime]::MinValue
    if ([DateTime]::TryParseExact($Value.Trim(), $formats, $culture, $styles, [ref]$parsed)) { return $parsed }
    if ([DateTime]::TryParse($Value.Trim(), $culture, $styles, [ref]$parsed)) { return $parsed }
    return $null
}

function Add-SentinelFinding {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ $script:ComplianceMatrix.Contains($_) })]
        [string]$FindingID,

        [Parameter(Mandatory = $true)][string]$TargetIdentity,
        [Parameter(Mandatory = $true)][string]$IssueDescription,
        [Parameter(Mandatory = $true)][string]$Module
    )
    $entry = $script:ComplianceMatrix[$FindingID]
    $finding = [pscustomobject]@{
        Timestamp         = $script:AuditTimestamp
        FindingID         = $FindingID
        FindingTitle      = $entry.Title
        Module            = $Module
        TargetIdentity    = $TargetIdentity
        Severity          = $entry.Severity
        IssueDescription  = $IssueDescription
        HIPAA_Citation    = $entry.HIPAA
        PCIDSS_Citation   = $entry.PCIDSS
        RemediationAction = $entry.Recommendation
    }
    $script:Findings.Add($finding)
    Write-Verbose ('[Module {0}] {1} ({2}) -> {3}' -f $Module, $FindingID, $entry.Severity, $TargetIdentity)
}

function Invoke-SentinelModule {
    # Runs one discovery module in isolation. A failing module is recorded and reported but
    # never aborts the audit, so one ACL or connectivity problem cannot hide other findings.
    param(
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    Write-Verbose ('[Module {0}] Starting: {1}' -f $Key, $Name)
    $before = $script:Findings.Count
    $timer  = [System.Diagnostics.Stopwatch]::StartNew()
    $status = 'Completed'
    $detail = ''
    try {
        $output = @(& $Body)
        $skip = @($output | Where-Object { $_ -is [string] -and $_.StartsWith('SKIPPED:') })
        if ($skip.Count -gt 0) {
            $status = 'Skipped'
            $detail = $skip[0].Substring(8).Trim()
        }
    }
    catch {
        $status = 'Failed'
        $detail = $_.Exception.Message
        Write-Warning ('[Module {0}] {1} failed: {2}' -f $Key, $Name, $detail)
    }
    $timer.Stop()
    $script:ModuleStatus[$Key] = [pscustomobject]@{
        Name     = $Name
        Status   = $status
        Detail   = $detail
        Findings = $script:Findings.Count - $before
        Elapsed  = $timer.Elapsed
    }
    Write-Verbose ('[Module {0}] {1} with {2} finding(s) in {3:N2}s' -f $Key, $status, ($script:Findings.Count - $before), $timer.Elapsed.TotalSeconds)
}

function Get-SentinelGrade {
    param([Parameter(Mandatory = $true)][int]$Score)
    if ($Score -ge 90) { return 'A' }
    if ($Score -ge 80) { return 'B' }
    if ($Score -ge 70) { return 'C' }
    if ($Score -ge 60) { return 'D' }
    return 'F'
}

#endregion

#region ---------------------------------------------------------------- Terminal rendering

$script:Esc = [char]27
$script:AnsiStyle = @{
    Critical = "$([char]27)[1;97;41m"
    High     = "$([char]27)[1;91m"
    Medium   = "$([char]27)[93m"
    Low      = "$([char]27)[96m"
    Good     = "$([char]27)[1;92m"
    Header   = "$([char]27)[1;96m"
    Accent   = "$([char]27)[1;97m"
    Dim      = "$([char]27)[90m"
}
$script:ConsoleStyle = @{
    Critical = @{ ForegroundColor = 'White'; BackgroundColor = 'DarkRed' }
    High     = @{ ForegroundColor = 'Red' }
    Medium   = @{ ForegroundColor = 'Yellow' }
    Low      = @{ ForegroundColor = 'Cyan' }
    Good     = @{ ForegroundColor = 'Green' }
    Header   = @{ ForegroundColor = 'Cyan' }
    Accent   = @{ ForegroundColor = 'White' }
    Dim      = @{ ForegroundColor = 'DarkGray' }
}

function Enable-SentinelAnsi {
    # PowerShell 7 enables virtual terminal processing itself. Windows PowerShell 5.1 does not
    # guarantee it, so ENABLE_VIRTUAL_TERMINAL_PROCESSING (0x4) is set on the console output
    # handle. Non-console hosts (ISE, remoting) and redirected output fall back to
    # Write-Host -ForegroundColor, so the dashboard degrades cleanly instead of printing raw
    # escape sequences.
    if ($NoColor) { return $false }
    if ($Host.Name -ne 'ConsoleHost') { return $false }
    try { if ([Console]::IsOutputRedirected) { return $false } } catch { return $false }
    if ($PSVersionTable.PSVersion.Major -ge 7) { return $true }
    try {
        if (-not ('AdSentinel.NativeConsole' -as [type])) {
            Add-Type -Namespace 'AdSentinel' -Name 'NativeConsole' -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
'@
        }
        $handle = [AdSentinel.NativeConsole]::GetStdHandle(-11)
        [uint32]$mode = 0
        if (-not [AdSentinel.NativeConsole]::GetConsoleMode($handle, [ref]$mode)) { return $false }
        $vtFlag = [uint32]4
        if (($mode -band $vtFlag) -eq 0) {
            if (-not [AdSentinel.NativeConsole]::SetConsoleMode($handle, [uint32]($mode -bor $vtFlag))) { return $false }
        }
        return $true
    }
    catch {
        return $false
    }
}

function Write-SentinelText {
    param(
        [AllowEmptyString()][string]$Text = '',
        [string]$Style = 'Default',
        [switch]$NoNewline
    )
    if ($script:UseAnsi -and $script:AnsiStyle.ContainsKey($Style)) {
        Write-Host -Object ($script:AnsiStyle[$Style] + $Text + "$($script:Esc)[0m") -NoNewline:$NoNewline
    }
    elseif ($script:UseColor -and $script:ConsoleStyle.ContainsKey($Style)) {
        $colors = $script:ConsoleStyle[$Style]
        Write-Host -Object $Text -NoNewline:$NoNewline @colors
    }
    else {
        Write-Host -Object $Text -NoNewline:$NoNewline
    }
}

function Show-SentinelDashboard {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Findings,
        [Parameter(Mandatory = $true)][int]$Score,
        [Parameter(Mandatory = $true)][string]$Grade,
        [Parameter(Mandatory = $true)][int]$Penalty,
        [Parameter(Mandatory = $true)][string]$CsvStatus
    )
    $w       = $script:DashWidth
    $heavy   = '=' * $w
    $light   = '-' * $w
    $elapsed = (Get-Date) - $script:AuditStart

    Write-Host ''
    Write-SentinelText $heavy 'Header'
    Write-SentinelText '  AD-SENTINEL  |  Phase 1 Governance, Attack Surface & Compliance Audit' 'Header'
    Write-SentinelText '  HIPAA Security Rule (45 CFR 164.308 / 164.312)  x  PCI DSS v4.0.x (Req 7, 8, 12.6)' 'Dim'
    Write-SentinelText $heavy 'Header'

    $info = [ordered]@{
        'Domain'                = $Domain.DNSRoot
        'Domain controller'     = $AD.Server
        'Audit timestamp'       = $script:AuditTimestamp
        'Run duration'          = ('{0:N1} seconds' -f $elapsed.TotalSeconds)
        'Identities audited'    = ('{0} user objects ({1} enabled, {2} disabled)' -f $script:TotalUsers, $script:EnabledUsers, ($script:TotalUsers - $script:EnabledUsers))
        'Privileged principals' = ('{0} (whitelist: {1})' -f $script:PrivilegedPrincipalCount, ($AdminWhitelist -join ', '))
        'Workforce reconciled'  = ('{0} enabled accounts in scope ({1})' -f $script:WorkforceAudited, ($WorkforceOU -join ', '))
    }
    foreach ($label in $info.Keys) {
        Write-SentinelText ('  {0,-22}: {1}' -f $label, $info[$label])
    }

    # ---- Module status ------------------------------------------------------------------
    Write-SentinelText $light 'Dim'
    Write-SentinelText '  DISCOVERY MODULES' 'Accent'
    foreach ($key in $script:ModuleStatus.Keys) {
        $m = $script:ModuleStatus[$key]
        $style = switch ($m.Status) { 'Completed' { 'Good' } 'Skipped' { 'Medium' } default { 'High' } }
        Write-SentinelText ('   [{0}] {1,-42} ' -f $key, $m.Name) -NoNewline
        Write-SentinelText ('{0,-10}' -f $m.Status.ToUpper()) $style -NoNewline
        Write-SentinelText ('{0,4} finding(s) {1,8:N2}s' -f $m.Findings, $m.Elapsed.TotalSeconds) 'Dim'
        if ($m.Detail) {
            Write-SentinelText ('       -> {0}' -f $m.Detail) $style
        }
    }

    # ---- Severity distribution ----------------------------------------------------------
    Write-SentinelText $light 'Dim'
    Write-SentinelText ('  FINDINGS BY SEVERITY  ({0} total)' -f $Findings.Count) 'Accent'
    $counts = @{}
    foreach ($sev in $script:SeverityOrder) {
        $counts[$sev] = @($Findings | Where-Object { $_.Severity -eq $sev }).Count
    }
    $maxCount = ($counts.Values | Measure-Object -Maximum).Maximum
    foreach ($sev in $script:SeverityOrder) {
        $count  = $counts[$sev]
        $barLen = 0
        if ($maxCount -gt 0) { $barLen = [int][Math]::Ceiling(($count / $maxCount) * 30) }
        Write-SentinelText '   ' -NoNewline
        Write-SentinelText (' {0,-8} ' -f $sev.ToUpper()) $sev -NoNewline
        Write-SentinelText (' {0,3}  ' -f $count) -NoNewline
        Write-SentinelText ('#' * $barLen) $sev -NoNewline
        Write-SentinelText ('  (-{0} pts)' -f ($count * $script:SeverityPenalty[$sev])) 'Dim'
    }

    # ---- Finding detail grouped by severity ---------------------------------------------
    Write-SentinelText $light 'Dim'
    Write-SentinelText '  FINDINGS DETAIL' 'Accent'
    if ($Findings.Count -eq 0) {
        Write-SentinelText '   No findings. All audited controls passed.' 'Good'
    }
    $titleWidth = $w - 41
    foreach ($sev in $script:SeverityOrder) {
        $group = @($Findings | Where-Object { $_.Severity -eq $sev } | Sort-Object FindingID, TargetIdentity)
        if ($group.Count -eq 0) { continue }
        Write-SentinelText ('   {0} ({1})' -f $sev.ToUpper(), $group.Count) $sev
        foreach ($f in $group) {
            $target = [string]$f.TargetIdentity
            if ($target.Length -gt 26) { $target = $target.Substring(0, 23) + '...' }
            $title = [string]$f.FindingTitle
            if ($title.Length -gt $titleWidth) { $title = $title.Substring(0, $titleWidth - 3) + '...' }
            Write-SentinelText ('     {0,-8} {1,-26} {2}' -f $f.FindingID, $target, $title)
        }
    }

    # ---- Statutory provisions implicated ------------------------------------------------
    Write-SentinelText $light 'Dim'
    Write-SentinelText '  STATUTORY VIOLATIONS DETECTED' 'Accent'
    $hipaaCounts = @{}
    $pciCounts   = @{}
    foreach ($f in $Findings) {
        foreach ($citation in ($f.HIPAA_Citation -split ';')) {
            $citeKey = ($citation -split ' - ')[0].Trim()
            if ($citeKey) { $hipaaCounts[$citeKey] = 1 + [int]$hipaaCounts[$citeKey] }
        }
        foreach ($citation in ($f.PCIDSS_Citation -split ';')) {
            $citeKey = ($citation -split ' - ')[0].Trim()
            if ($citeKey) { $pciCounts[$citeKey] = 1 + [int]$pciCounts[$citeKey] }
        }
    }
    $sortSpec = @(
        @{ Expression = 'Value'; Descending = $true },
        @{ Expression = 'Name'; Ascending = $true }
    )
    Write-SentinelText ('   HIPAA Security Rule - {0} distinct provision(s)' -f $hipaaCounts.Count)
    foreach ($entry in ($hipaaCounts.GetEnumerator() | Sort-Object -Property $sortSpec)) {
        Write-SentinelText ('     {0,-40} {1,3} finding(s)' -f $entry.Name, $entry.Value) 'High'
    }
    Write-SentinelText ('   PCI DSS v4.0.x - {0} distinct requirement(s)' -f $pciCounts.Count)
    foreach ($entry in ($pciCounts.GetEnumerator() | Sort-Object -Property $sortSpec)) {
        Write-SentinelText ('     {0,-40} {1,3} finding(s)' -f $entry.Name, $entry.Value) 'High'
    }

    # ---- Score and grade -----------------------------------------------------------------
    $gradeStyle = switch ($Grade) { 'A' { 'Good' } 'B' { 'Good' } 'C' { 'Medium' } 'D' { 'High' } default { 'Critical' } }
    Write-SentinelText $light 'Dim'
    Write-SentinelText '  COMPLIANCE SCORE' 'Accent'
    Write-SentinelText ('   Base 100  -  penalty {0}  =  ' -f $Penalty) -NoNewline
    Write-SentinelText (' {0} / 100 ' -f $Score) $gradeStyle -NoNewline
    Write-SentinelText '     GRADE: ' -NoNewline
    Write-SentinelText (' {0} ' -f $Grade) $gradeStyle
    Write-SentinelText '   Scale: A 90-100 | B 80-89 | C 70-79 | D 60-69 | F <60    Weights: Critical -15, High -10, Medium -5, Low 0' 'Dim'
    $incomplete = @($script:ModuleStatus.Values | Where-Object { $_.Status -ne 'Completed' })
    if ($incomplete.Count -gt 0) {
        Write-SentinelText ('   PROVISIONAL: {0} module(s) did not complete; the score may overstate compliance.' -f $incomplete.Count) 'High'
    }
    Write-SentinelText ('   Findings CSV: {0}' -f $CsvStatus)
    Write-SentinelText $heavy 'Header'
    Write-Host ''
}

#endregion

#region ---------------------------------------------------------------- Preflight

Write-Verbose '[Preflight] Validating execution context.'

if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    throw 'AD-Sentinel requires Windows. The ActiveDirectory module is not available on this platform.'
}

if (-not (Test-SentinelElevation)) {
    throw 'AD-Sentinel must run from an elevated session. Right-click PowerShell, choose "Run as administrator", and re-run the audit.'
}

if ($PciInactivityDays -ge $HipaaInactivityDays) {
    throw ('-PciInactivityDays ({0}) must be lower than -HipaaInactivityDays ({1}).' -f $PciInactivityDays, $HipaaInactivityDays)
}

if (-not (Get-Module -Name ActiveDirectory)) {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw 'The ActiveDirectory PowerShell module is not installed. On Windows Server run: Install-WindowsFeature RSAT-AD-PowerShell'
    }
    try {
        Import-Module -Name ActiveDirectory -ErrorAction Stop -Verbose:$false
    }
    catch {
        throw ('The ActiveDirectory module is installed but failed to load: {0}' -f $_.Exception.Message)
    }
}
Write-Verbose '[Preflight] ActiveDirectory module loaded.'

$AD = @{}
if ($Server) { $AD['Server'] = $Server }
try {
    $Domain = Get-ADDomain @AD
    $Forest = Get-ADForest @AD
}
catch {
    throw ('Unable to query Active Directory. Confirm this host is domain-joined and a DC is reachable. Detail: {0}' -f $_.Exception.Message)
}
if (-not $AD.ContainsKey('Server')) { $AD['Server'] = $Domain.PDCEmulator }
Write-Verbose ('[Preflight] Domain {0}; querying {1}.' -f $Domain.DNSRoot, $AD.Server)

$RootDomain = $null
if ($Forest.RootDomain -eq $Domain.DNSRoot) {
    $RootDomain = $Domain
}
else {
    try {
        $RootDomain = Get-ADDomain -Identity $Forest.RootDomain -Server $Forest.RootDomain
    }
    catch {
        Write-Warning ('Forest root domain {0} is unreachable; Enterprise Admins will not be reviewed.' -f $Forest.RootDomain)
    }
}

# Domain privilege context. Read-only auditing works for any authenticated user, but ACLs
# can hide attributes from non-administrators, so a non-privileged run is flagged.
$tokenSids = @([Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value })
$privilegedSids = @('{0}-512' -f $Domain.DomainSID.Value)
if ($RootDomain) { $privilegedSids += ('{0}-519' -f $RootDomain.DomainSID.Value) }
if (@($tokenSids | Where-Object { $privilegedSids -contains $_ }).Count -eq 0) {
    Write-Warning 'The current identity is not a Domain Admin or Enterprise Admin. The audit will proceed, but ACL-restricted attributes may be incomplete.'
}
else {
    Write-Verbose '[Preflight] Running with domain administrative privileges.'
}

try {
    if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }
}
catch {
    throw ("Unable to create output directory '{0}': {1}" -f $OutputDirectory, $_.Exception.Message)
}

$script:UseColor = -not $NoColor
$script:UseAnsi  = Enable-SentinelAnsi

# Identity inventory for the dashboard denominator.
$inventory = @(Get-ADUser -LDAPFilter "(&$LdapPerson)" @AD)
$script:TotalUsers   = $inventory.Count
$script:EnabledUsers = @($inventory | Where-Object { $_.Enabled }).Count
Write-Verbose ('[Preflight] Inventory: {0} user objects, {1} enabled.' -f $script:TotalUsers, $script:EnabledUsers)

#endregion

#region ---------------------------------------------------------------- Module A: Inactivity & dormancy

$ModuleA = {
    # WHY lastLogonTimestamp AND NOT lastLogon
    # ----------------------------------------
    # lastLogon is NOT replicated. Each domain controller keeps its own copy and updates it
    # only when that specific DC services an authentication. In a multi-DC domain the value
    # you read depends on which DC answers; an account used daily against DC02 can look
    # years stale on DC01. A correct lastLogon answer requires querying every DC and taking
    # the maximum, which is slow, fails whenever a DC is offline, and makes results
    # non-deterministic between audit runs.
    #
    # lastLogonTimestamp (the source of the AD module's calculated LastLogonDate) IS
    # replicated, so every DC returns the same value and the audit is reproducible. To limit
    # replication traffic, a DC only rewrites it when the stored value is older than
    # msDS-LogonTimeSyncInterval (default 14 days) minus a random 0-5 day offset. The value
    # can therefore trail the true last logon by up to about 14 days. Against 90- and
    # 180-day thresholds that imprecision is acceptable, and identifying stale accounts is
    # exactly what the attribute was designed for. Findings that land inside the tolerance
    # window of a threshold are annotated so an analyst can confirm them against per-DC
    # lastLogon before disabling a production account.
    #
    # The raw FILETIME is read instead of LastLogonDate so the engine controls conversion
    # and handles the never-logged-on case explicitly.

    try {
        $domainObject = Get-ADObject -Identity $Domain.DistinguishedName -Properties 'msDS-LogonTimeSyncInterval' @AD
        $configured   = $domainObject.'msDS-LogonTimeSyncInterval'
        if ($null -ne $configured -and [int]$configured -gt 0) { $script:LogonSyncIntervalDays = [int]$configured }
    }
    catch {
        Write-Verbose '[Module A] msDS-LogonTimeSyncInterval unreadable; assuming the 14-day default.'
    }
    $tolerance = $script:LogonSyncIntervalDays
    Write-Verbose ('[Module A] Replication tolerance: {0} days.' -f $tolerance)

    $now   = Get-Date
    $users = @(Get-ADUser -LDAPFilter $FilterEnabledUsers -Properties lastLogonTimestamp, whenCreated @AD)
    Write-Verbose ('[Module A] Evaluating {0} enabled accounts.' -f $users.Count)

    foreach ($user in $users) {
        $lastLogon = ConvertFrom-SentinelFileTime -Value $user.lastLogonTimestamp

        if ($null -ne $lastLogon) {
            $inactiveDays = [int][Math]::Floor(($now - $lastLogon).TotalDays)
            $findingId = $null
            $threshold = 0
            $basis     = ''
            if ($inactiveDays -ge $HipaaInactivityDays) {
                $findingId = 'IAM-02'
                $threshold = $HipaaInactivityDays
                $basis     = ('exceeds the {0}-day HIPAA termination-control threshold' -f $HipaaInactivityDays)
            }
            elseif ($inactiveDays -ge $PciInactivityDays) {
                $findingId = 'IAM-01'
                $threshold = $PciInactivityDays
                $basis     = ('exceeds the PCI DSS {0}-day inactivity threshold' -f $PciInactivityDays)
            }

            if ($findingId) {
                $description = ('Enabled account inactive for {0} days (replicated lastLogonTimestamp {1:yyyy-MM-dd}); {2}.' -f $inactiveDays, $lastLogon, $basis)
                if (($inactiveDays - $threshold) -lt $tolerance) {
                    $description += (' Result is within the {0}-day replication tolerance of the threshold; confirm against per-DC lastLogon before disabling.' -f $tolerance)
                }
                Add-SentinelFinding -FindingID $findingId -TargetIdentity $user.SamAccountName -IssueDescription $description -Module 'A'
            }
            else {
                Write-Verbose ('[Module A] {0}: active ({1} days since last logon).' -f $user.SamAccountName, $inactiveDays)
            }
        }
        else {
            $ageDays = [int][Math]::Floor(($now - $user.whenCreated).TotalDays)
            if ($ageDays -ge $PciInactivityDays) {
                Add-SentinelFinding -FindingID 'IAM-03' -TargetIdentity $user.SamAccountName -Module 'A' `
                    -IssueDescription ('Enabled account created {0:yyyy-MM-dd} ({1} days ago) has no recorded logon; access was provisioned but never used.' -f $user.whenCreated, $ageDays)
            }
            else {
                Write-Verbose ('[Module A] {0}: never logged on, provisioned {1} days ago (inside onboarding window).' -f $user.SamAccountName, $ageDays)
            }
        }
    }
}

#endregion

#region ---------------------------------------------------------------- Module B: Privileged access

$ModuleB = {
    # Groups are resolved by well-known SID/RID rather than name, so the review still works
    # on localized or renamed directories:
    #   Domain Admins = <domain SID>-512, Enterprise Admins = <root SID>-519,
    #   Administrators = S-1-5-32-544 (BUILTIN).
    # Membership is expanded transitively with LDAP_MATCHING_RULE_IN_CHAIN
    # (1.2.840.113556.1.4.1941), resolved server-side in a single query per group. objectClass
    # "user" also matches computer and managed service accounts, which are equally dangerous
    # in these groups. primaryGroupID is queried separately because primary-group membership
    # never appears in memberOf and is a known way to hide Domain Admins rights.
    $targets = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $targets.Add([pscustomobject]@{ Label = 'Domain Admins'; Sid = ('{0}-512' -f $Domain.DomainSID.Value); Rid = 512; Server = $AD.Server; Local = $true })
    if ($null -ne $RootDomain) {
        $rootIsLocal = ($RootDomain.DNSRoot -eq $Domain.DNSRoot)
        $eaServer = $AD.Server
        if (-not $rootIsLocal) { $eaServer = $RootDomain.PDCEmulator }
        $targets.Add([pscustomobject]@{ Label = 'Enterprise Admins'; Sid = ('{0}-519' -f $RootDomain.DomainSID.Value); Rid = 519; Server = $eaServer; Local = $rootIsLocal })
    }
    $targets.Add([pscustomobject]@{ Label = 'Administrators'; Sid = 'S-1-5-32-544'; Rid = $null; Server = $AD.Server; Local = $true })

    $privileged = @{}
    foreach ($target in $targets) {
        try {
            $group = Get-ADGroup -Identity $target.Sid -Properties member -Server $target.Server
        }
        catch {
            Write-Warning ("[Module B] Privileged group '{0}' ({1}) could not be resolved: {2}" -f $target.Label, $target.Sid, $_.Exception.Message)
            continue
        }

        $direct = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($memberDn in $group.member) { [void]$direct.Add([string]$memberDn) }

        $resolved = New-Object -TypeName 'System.Collections.Generic.List[object]'
        if ($target.Local) {
            $escapedDn = ConvertTo-LdapFilterValue -Value $group.DistinguishedName
            $chain = @(Get-ADObject -LDAPFilter ('(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={0}))' -f $escapedDn) `
                        -Properties sAMAccountName, userAccountControl -Server $target.Server)
            foreach ($obj in $chain) {
                $how = 'nested'
                if ($direct.Contains([string]$obj.DistinguishedName)) { $how = 'direct' }
                $resolved.Add([pscustomobject]@{ Object = $obj; How = $how })
            }
            if ($target.Rid) {
                $primary = @(Get-ADObject -LDAPFilter ('(&(objectClass=user)(primaryGroupID={0}))' -f $target.Rid) `
                              -Properties sAMAccountName, userAccountControl -Server $target.Server)
                foreach ($obj in $primary) { $resolved.Add([pscustomobject]@{ Object = $obj; How = 'primary group' }) }
            }
        }
        else {
            # Group lives in another domain of the forest; resolve through that domain's DC.
            foreach ($obj in @(Get-ADGroupMember -Identity $group -Recursive -Server $target.Server)) {
                $how = 'nested'
                if ($direct.Contains([string]$obj.DistinguishedName)) { $how = 'direct' }
                $resolved.Add([pscustomobject]@{ Object = $obj; How = $how })
            }
        }
        Write-Verbose ('[Module B] {0}: {1} effective principal path(s).' -f $target.Label, $resolved.Count)

        foreach ($item in $resolved) {
            $obj = $item.Object
            $dn  = [string]$obj.DistinguishedName
            if (-not $privileged.ContainsKey($dn)) {
                $state = 'state unknown'
                if ($null -ne $obj.userAccountControl) {
                    $state = 'enabled'
                    if (([int]$obj.userAccountControl -band 2) -eq 2) { $state = 'disabled' }
                }
                $privileged[$dn] = [pscustomobject]@{
                    Sam         = [string]$obj.sAMAccountName
                    ObjectClass = [string]$obj.objectClass
                    State       = $state
                    Paths       = (New-Object -TypeName 'System.Collections.Generic.List[string]')
                }
            }
            $path = '{0} [{1}]' -f $target.Label, $item.How
            if (-not $privileged[$dn].Paths.Contains($path)) { $privileged[$dn].Paths.Add($path) }
        }
    }

    $script:PrivilegedPrincipalCount = $privileged.Count

    foreach ($dn in @($privileged.Keys | Sort-Object)) {
        $rec = $privileged[$dn]
        if ($AdminWhitelist -contains $rec.Sam) {
            Write-Verbose ('[Module B] {0}: approved ({1}).' -f $rec.Sam, ($rec.Paths -join '; '))
            continue
        }
        $classLabel = switch ($rec.ObjectClass) {
            'user'                            { 'User' }
            'computer'                        { 'Computer account' }
            'msDS-GroupManagedServiceAccount' { 'Group managed service account' }
            'msDS-ManagedServiceAccount'      { 'Managed service account' }
            default                           { $rec.ObjectClass }
        }
        $description = ("{0} '{1}' ({2}) holds unauthorized privileged membership: {3}. Principal is not on the approved administrator whitelist ({4})." -f `
                        $classLabel, $rec.Sam, $rec.State, ($rec.Paths -join '; '), ($AdminWhitelist -join ', '))
        Add-SentinelFinding -FindingID 'PRV-01' -TargetIdentity $rec.Sam -IssueDescription $description -Module 'B'
    }
}

#endregion

#region ---------------------------------------------------------------- Module C: Credential hygiene

$ModuleC = {
    $policy       = Get-ADDefaultDomainPasswordPolicy @AD
    $policyTarget = 'Default Domain Policy ({0})' -f $Domain.DNSRoot

    $fgppNote = ''
    try {
        $psos = @(Get-ADFineGrainedPasswordPolicy -Filter * @AD)
        if ($psos.Count -gt 0) {
            $fgppNote = (' Note: {0} fine-grained password policy object(s) exist and may override this setting for targeted groups ({1}).' -f $psos.Count, (($psos | ForEach-Object { $_.Name }) -join ', '))
        }
    }
    catch {
        Write-Verbose '[Module C] Fine-grained password policies could not be enumerated.'
    }
    Write-Verbose ('[Module C] Policy: MinLength={0} Complexity={1} History={2} MaxAge={3} LockoutThreshold={4} LockoutDuration={5} Reversible={6}' -f `
        $policy.MinPasswordLength, $policy.ComplexityEnabled, $policy.PasswordHistoryCount, $policy.MaxPasswordAge,
        $policy.LockoutThreshold, $policy.LockoutDuration, $policy.ReversibleEncryptionEnabled)

    # ---- Account lockout (PCI DSS 8.3.4) ------------------------------------------------
    $lockThreshold = [int]$policy.LockoutThreshold
    $lockDuration  = [TimeSpan]$policy.LockoutDuration
    # A zero or out-of-range duration means "locked until an administrator unlocks", which
    # satisfies the 30-minute minimum.
    $lockUntilAdmin = ($lockDuration.Ticks -le 0) -or ($lockDuration -eq [TimeSpan]::MaxValue)
    if ($lockThreshold -eq 0) {
        Add-SentinelFinding -FindingID 'PWD-03' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription ('Account lockout is disabled (LockoutThreshold = 0); unlimited online password guessing and password spraying are possible.' + $fgppNote)
    }
    elseif ($lockThreshold -gt 10) {
        Add-SentinelFinding -FindingID 'PWD-03' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription (('LockoutThreshold is {0} invalid attempts; PCI DSS requires lockout after no more than 10.' -f $lockThreshold) + $fgppNote)
    }
    elseif (-not $lockUntilAdmin -and $lockDuration.TotalMinutes -lt 30) {
        Add-SentinelFinding -FindingID 'PWD-03' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription (('LockoutDuration is {0:N0} minute(s); PCI DSS requires at least 30 minutes or administrator unlock.' -f $lockDuration.TotalMinutes) + $fgppNote)
    }

    # ---- Minimum length (PCI DSS 8.3.6) --------------------------------------------------
    if ([int]$policy.MinPasswordLength -lt 12) {
        Add-SentinelFinding -FindingID 'PWD-04' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription (('MinPasswordLength is {0}; PCI DSS 4.0 requires at least 12 characters.' -f $policy.MinPasswordLength) + $fgppNote)
    }

    # ---- Complexity (PCI DSS 8.3.6) ------------------------------------------------------
    if (-not $policy.ComplexityEnabled) {
        Add-SentinelFinding -FindingID 'PWD-05' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription ('Password complexity is disabled; passwords are not required to mix character classes.' + $fgppNote)
    }

    # ---- Reversible encryption, policy level (PCI DSS 8.3.2) ----------------------------
    if ($policy.ReversibleEncryptionEnabled) {
        Add-SentinelFinding -FindingID 'PWD-06' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription ('Domain policy stores passwords using reversible encryption, which is functionally equivalent to plaintext for anyone who can read the directory database.' + $fgppNote)
    }

    # ---- History (PCI DSS 8.3.7) ---------------------------------------------------------
    if ([int]$policy.PasswordHistoryCount -lt 4) {
        Add-SentinelFinding -FindingID 'PWD-07' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription (('PasswordHistoryCount is {0}; PCI DSS forbids reuse of any of the last four passwords.' -f $policy.PasswordHistoryCount) + $fgppNote)
    }

    # ---- Maximum age (PCI DSS 8.3.9) -----------------------------------------------------
    $maxAge = [TimeSpan]$policy.MaxPasswordAge
    $maxAgeNever = ($maxAge.Ticks -le 0) -or ($maxAge -eq [TimeSpan]::MaxValue)
    if ($maxAgeNever) {
        Add-SentinelFinding -FindingID 'PWD-08' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription ('MaxPasswordAge is unlimited; passwords never expire domain-wide. Applies where passwords are the sole authentication factor.' + $fgppNote)
    }
    elseif ($maxAge.TotalDays -gt 90) {
        Add-SentinelFinding -FindingID 'PWD-08' -TargetIdentity $policyTarget -Module 'C' `
            -IssueDescription (('MaxPasswordAge is {0:N0} days; PCI DSS requires 90 days or less where passwords are the sole authentication factor.' -f $maxAge.TotalDays) + $fgppNote)
    }

    # ---- Per-account flags (single server-side filtered query) ---------------------------
    #   0x10000 DONT_EXPIRE_PASSWORD | 0x20 PASSWD_NOTREQD | 0x80 ENCRYPTED_TEXT_PWD_ALLOWED
    $flagFilter = "(&$LdapPerson$LdapEnabled(|(userAccountControl:1.2.840.113556.1.4.803:=65536)(userAccountControl:1.2.840.113556.1.4.803:=32)(userAccountControl:1.2.840.113556.1.4.803:=128)))"
    $flagged = @(Get-ADUser -LDAPFilter $flagFilter -Properties userAccountControl, pwdLastSet @AD)
    Write-Verbose ('[Module C] {0} enabled account(s) carry weak credential flags.' -f $flagged.Count)
    $now = Get-Date

    foreach ($u in $flagged) {
        $uac    = [int]$u.userAccountControl
        $pwdSet = ConvertFrom-SentinelFileTime -Value $u.pwdLastSet
        $pwdAgeText = 'password has never been set or must change at next logon'
        if ($null -ne $pwdSet) {
            $pwdAgeText = ('password last set {0:yyyy-MM-dd} ({1} days ago)' -f $pwdSet, [int][Math]::Floor(($now - $pwdSet).TotalDays))
        }

        if (($uac -band 0x10000) -ne 0) {
            Add-SentinelFinding -FindingID 'PWD-01' -TargetIdentity $u.SamAccountName -Module 'C' `
                -IssueDescription ('DONT_EXPIRE_PASSWORD (UAC 0x10000) is set, overriding the domain maximum password age; {0}.' -f $pwdAgeText)
        }
        if (($uac -band 0x20) -ne 0) {
            Add-SentinelFinding -FindingID 'PWD-02' -TargetIdentity $u.SamAccountName -Module 'C' `
                -IssueDescription ('PASSWD_NOTREQD (UAC 0x20) is set; the account may be assigned an empty password regardless of domain policy; {0}.' -f $pwdAgeText)
        }
        if (($uac -band 0x80) -ne 0) {
            Add-SentinelFinding -FindingID 'PWD-06' -TargetIdentity $u.SamAccountName -Module 'C' `
                -IssueDescription ('ENCRYPTED_TEXT_PWD_ALLOWED (UAC 0x80) is set; the password is stored with reversible encryption; {0}.' -f $pwdAgeText)
        }
    }
}

#endregion

#region ---------------------------------------------------------------- Module D: Kerberos exposure

$ModuleD = {
    # DESIGN NOTE - PROTECTED USERS IS REPORTED AS CONTEXT, NOT USED AS AN EXCLUSION
    # Kerberoasting works because any authenticated principal can request a service ticket
    # (TGS-REP) for any SPN, and part of that ticket is encrypted with a key derived from the
    # service account's password, which can then be cracked offline. Protected Users hardens
    # a member when it acts as a CLIENT (no NTLM, no DES/RC4 pre-authentication, no
    # delegation, 4-hour TGT lifetime). It does not stop other principals from requesting
    # tickets for the member's SPNs, and Microsoft advises against placing service accounts
    # in the group. Excluding members would hide real exposure, so every enabled SPN-bearing
    # user account is reported and Protected Users membership is recorded in the finding.
    # The controls that actually reduce the risk (gMSA, long random passwords, AES-only
    # encryption types) are evaluated instead.
    #
    # objectCategory=person excludes computer accounts and gMSAs, whose machine-generated
    # 120-character passwords are not practical to crack. krbtgt (disabled, SPN kadmin/changepw)
    # is excluded explicitly.

    $protectedDns = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    $protectedUsersAvailable = $false
    try {
        $pu = Get-ADGroup -Identity ('{0}-525' -f $Domain.DomainSID.Value) @AD
        $protectedUsersAvailable = $true
        $escapedPu = ConvertTo-LdapFilterValue -Value $pu.DistinguishedName
        foreach ($m in @(Get-ADObject -LDAPFilter ('(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={0}))' -f $escapedPu) @AD)) {
            [void]$protectedDns.Add([string]$m.DistinguishedName)
        }
    }
    catch {
        Write-Verbose '[Module D] Protected Users group not present (requires a Windows Server 2012 R2 or later PDC emulator).'
    }

    $now = Get-Date
    $spnFilter = "(&$LdapPerson$LdapEnabled(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))"
    $spnUsers  = @(Get-ADUser -LDAPFilter $spnFilter -Properties servicePrincipalName, 'msDS-SupportedEncryptionTypes', pwdLastSet, adminCount @AD)
    Write-Verbose ('[Module D] {0} enabled user account(s) with SPNs.' -f $spnUsers.Count)

    foreach ($u in $spnUsers) {
        $spnList  = (@($u.servicePrincipalName) -join ', ')
        $encTypes = $u.'msDS-SupportedEncryptionTypes'
        if ($null -eq $encTypes -or [int]$encTypes -eq 0) {
            $encText = 'msDS-SupportedEncryptionTypes is unset, so the KDC may issue RC4-HMAC tickets that crack quickly offline'
        }
        elseif (([int]$encTypes -band 0x4) -ne 0) {
            $encText = ('RC4-HMAC is explicitly permitted (msDS-SupportedEncryptionTypes = 0x{0:X})' -f [int]$encTypes)
        }
        else {
            $encText = ('encryption is AES-only (0x{0:X}), which raises cracking cost but the ticket remains attackable offline' -f [int]$encTypes)
        }

        $pwdSet = ConvertFrom-SentinelFileTime -Value $u.pwdLastSet
        $pwdText = 'password age unknown'
        if ($null -ne $pwdSet) {
            $pwdText = ('password last set {0:yyyy-MM-dd} ({1} days ago)' -f $pwdSet, [int][Math]::Floor(($now - $pwdSet).TotalDays))
        }

        $puText = 'Protected Users group unavailable in this domain'
        if ($protectedUsersAvailable) {
            if ($protectedDns.Contains([string]$u.DistinguishedName)) {
                $puText = 'Member of Protected Users (does not mitigate Kerberoasting of its SPNs)'
            }
            else {
                $puText = 'Not a member of Protected Users'
            }
        }

        $privText = ''
        if ([int]$u.adminCount -eq 1) {
            $privText = ' adminCount = 1: the account is or was privileged, so a cracked password may yield elevated rights.'
        }

        $description = ('User account exposes SPN(s) [{0}]; any authenticated user can request a crackable service ticket. {1}; {2}. {3}.{4}' -f `
                        $spnList, $encText, $pwdText, $puText, $privText)
        Add-SentinelFinding -FindingID 'KERB-01' -TargetIdentity $u.SamAccountName -IssueDescription $description -Module 'D'
    }

    # AS-REP roasting: DONT_REQ_PREAUTH (UAC 0x400000).
    $asrepFilter = "(&$LdapPerson$LdapEnabled(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
    foreach ($u in @(Get-ADUser -LDAPFilter $asrepFilter @AD)) {
        Add-SentinelFinding -FindingID 'KERB-02' -TargetIdentity $u.SamAccountName -Module 'D' `
            -IssueDescription 'DONT_REQ_PREAUTH (UAC 0x400000) is set; any network client can request an AS-REP for this account without credentials and crack it offline.'
    }
}

#endregion

#region ---------------------------------------------------------------- Module E: Workforce reconciliation

$ModuleE = {
    if (-not (Test-Path -LiteralPath $HRLedgerPath -PathType Leaf)) {
        Write-Warning ("[Module E] HR training ledger not found at '{0}'. Workforce reconciliation skipped." -f $HRLedgerPath)
        return 'SKIPPED: HR ledger not found'
    }

    $ledger = @(Import-Csv -LiteralPath $HRLedgerPath)
    if ($ledger.Count -eq 0) {
        Write-Warning '[Module E] HR training ledger contains no records. Workforce reconciliation skipped.'
        return 'SKIPPED: HR ledger is empty'
    }

    $required = @('SamAccountName', 'EmployeeEmail', 'Department', 'Role', 'LastTrainingCompletedDate')
    $headers  = @($ledger[0].PSObject.Properties | ForEach-Object { $_.Name })
    $missing  = @($required | Where-Object { $headers -notcontains $_ })
    if ($missing.Count -gt 0) {
        throw ('HR ledger is missing required column(s): {0}' -f ($missing -join ', '))
    }

    # Index HR rows by both keys (PowerShell hashtables are case-insensitive).
    $bySam   = @{}
    $byEmail = @{}
    for ($i = 0; $i -lt $ledger.Count; $i++) {
        $sam   = ([string]$ledger[$i].SamAccountName).Trim()
        $email = ([string]$ledger[$i].EmployeeEmail).Trim()
        if ($sam) {
            if ($bySam.ContainsKey($sam)) {
                Write-Warning ("[Module E] Duplicate SamAccountName '{0}' at CSV line {1}; the first occurrence is used." -f $sam, ($i + 2))
            }
            else {
                $bySam[$sam] = $i
            }
        }
        if ($email -and -not $byEmail.ContainsKey($email)) { $byEmail[$email] = $i }
    }
    $matchedRows = New-Object -TypeName 'System.Collections.Generic.HashSet[int]'

    # Resolve workforce scope.
    $scopeDns = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($ou in $WorkforceOU) {
        $ouDn = $ou
        if ($ou -notmatch '=') { $ouDn = 'OU={0},{1}' -f $ou, $Domain.DistinguishedName }
        try {
            $null = Get-ADOrganizationalUnit -Identity $ouDn @AD
            $scopeDns.Add($ouDn)
        }
        catch {
            Write-Warning ("[Module E] Workforce OU '{0}' not found; it will not be reconciled." -f $ouDn)
        }
    }
    if ($scopeDns.Count -eq 0) {
        throw 'None of the configured workforce OUs exist. Check -WorkforceOU.'
    }

    $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    $now  = Get-Date

    # ---- AD -> HR: every active workforce identity must have current training ------------
    foreach ($scopeDn in $scopeDns) {
        $scopeLabel = ($scopeDn -split '(?<!\\),')[0]
        $users = @(Get-ADUser -LDAPFilter $FilterEnabledUsers -SearchBase $scopeDn -SearchScope Subtree -Properties mail @AD)
        foreach ($u in $users) {
            if (-not $seen.Add([string]$u.DistinguishedName)) { continue }
            $script:WorkforceAudited++

            $rowIndex = $null
            $matchKey = $null
            if ($bySam.ContainsKey([string]$u.SamAccountName)) {
                $rowIndex = $bySam[[string]$u.SamAccountName]; $matchKey = 'SamAccountName'
            }
            elseif ($u.UserPrincipalName -and $byEmail.ContainsKey([string]$u.UserPrincipalName)) {
                $rowIndex = $byEmail[[string]$u.UserPrincipalName]; $matchKey = 'UserPrincipalName'
            }
            elseif ($u.mail -and $byEmail.ContainsKey([string]$u.mail)) {
                $rowIndex = $byEmail[[string]$u.mail]; $matchKey = 'mail'
            }

            if ($null -eq $rowIndex) {
                Add-SentinelFinding -FindingID 'TRN-02' -TargetIdentity $u.SamAccountName -Module 'E' `
                    -IssueDescription ('Enabled workforce account in {0} has no record in the HR training ledger (checked SamAccountName, UserPrincipalName and mail). No evidence of security awareness training exists.' -f $scopeLabel)
                continue
            }

            [void]$matchedRows.Add([int]$rowIndex)
            $row       = $ledger[$rowIndex]
            $rawDate   = [string]$row.LastTrainingCompletedDate
            $completed = ConvertTo-SentinelDate -Value $rawDate

            if ($null -eq $completed) {
                Add-SentinelFinding -FindingID 'TRN-02' -TargetIdentity $u.SamAccountName -Module 'E' `
                    -IssueDescription ("HR record matched on {0}, but LastTrainingCompletedDate '{1}' is blank or unparseable; training cannot be evidenced." -f $matchKey, $rawDate)
                continue
            }
            if ($completed -gt $now) {
                Add-SentinelFinding -FindingID 'TRN-02' -TargetIdentity $u.SamAccountName -Module 'E' `
                    -IssueDescription ('HR record matched on {0}, but LastTrainingCompletedDate {1:yyyy-MM-dd} is in the future; the record is unreliable as training evidence.' -f $matchKey, $completed)
                continue
            }

            $ageDays = [int][Math]::Floor(($now - $completed).TotalDays)
            if ($ageDays -gt $TrainingValidityDays) {
                Add-SentinelFinding -FindingID 'TRN-01' -TargetIdentity $u.SamAccountName -Module 'E' `
                    -IssueDescription ('Last security awareness training completed {0:yyyy-MM-dd} ({1} days ago); the {2}-day requirement is exceeded by {3} days. Department: {4}; Role: {5}.' -f `
                        $completed, $ageDays, $TrainingValidityDays, ($ageDays - $TrainingValidityDays), $row.Department, $row.Role)
            }
            else {
                Write-Verbose ('[Module E] {0}: training current ({1} days old, matched on {2}).' -f $u.SamAccountName, $ageDays, $matchKey)
            }
        }
    }

    # ---- HR -> AD: outer-join remainder (records with no in-scope identity) ---------------
    for ($i = 0; $i -lt $ledger.Count; $i++) {
        if ($matchedRows.Contains($i)) { continue }
        $row   = $ledger[$i]
        $sam   = ([string]$row.SamAccountName).Trim()
        $email = ([string]$row.EmployeeEmail).Trim()
        $label = $sam
        if (-not $label) { $label = $email }
        if (-not $label) { $label = 'HR CSV line {0}' -f ($i + 2) }

        $clauses = @()
        if ($sam) { $clauses += ('(sAMAccountName={0})' -f (ConvertTo-LdapFilterValue -Value $sam)) }
        if ($email) {
            $escapedEmail = ConvertTo-LdapFilterValue -Value $email
            $clauses += ('(userPrincipalName={0})' -f $escapedEmail)
            $clauses += ('(mail={0})' -f $escapedEmail)
        }
        if ($clauses.Count -eq 0) {
            Add-SentinelFinding -FindingID 'TRN-03' -TargetIdentity $label -Module 'E' `
                -IssueDescription 'HR record has neither SamAccountName nor EmployeeEmail and cannot be reconciled to any identity.'
            continue
        }

        $adMatch = @(Get-ADUser -LDAPFilter ('(&{0}(|{1}))' -f $LdapPerson, ($clauses -join '')) @AD)
        if ($adMatch.Count -eq 0) {
            Add-SentinelFinding -FindingID 'TRN-03' -TargetIdentity $label -Module 'E' `
                -IssueDescription ('HR training record (Department: {0}; Role: {1}) has no matching Active Directory identity (searched sAMAccountName, userPrincipalName and mail). The person was never provisioned, was deleted without an HR update, or the ledger key is wrong.' -f $row.Department, $row.Role)
        }
        elseif (@($adMatch | Where-Object { $_.Enabled }).Count -eq 0) {
            Write-Verbose ('[Module E] {0}: HR record maps to a disabled AD account (expected for departed staff).' -f $label)
        }
        else {
            $enabledMatch = @($adMatch | Where-Object { $_.Enabled })[0]
            Add-SentinelFinding -FindingID 'TRN-03' -TargetIdentity $label -Module 'E' `
                -IssueDescription ("HR record maps to enabled AD account '{0}' outside the audited workforce OUs ({1}); review workforce scoping or OU placement." -f $enabledMatch.SamAccountName, $enabledMatch.DistinguishedName)
        }
    }
}

#endregion

#region ---------------------------------------------------------------- Execution, scoring and output

Invoke-SentinelModule -Key 'A' -Name 'Inactivity & Dormancy Audit'         -Body $ModuleA
Invoke-SentinelModule -Key 'B' -Name 'Privileged Access Review'            -Body $ModuleB
Invoke-SentinelModule -Key 'C' -Name 'Credential Hygiene & Policy'         -Body $ModuleC
Invoke-SentinelModule -Key 'D' -Name 'Kerberos Exposure'                   -Body $ModuleD
Invoke-SentinelModule -Key 'E' -Name 'Workforce Compliance Reconciliation' -Body $ModuleE

# Penalty-deduction scoring: Critical -15, High -10, Medium -5, Low 0; clamped to 0-100.
$penalty = 0
foreach ($finding in $script:Findings) { $penalty += $script:SeverityPenalty[$finding.Severity] }
$score = [int][Math]::Max(0, [Math]::Min(100, 100 - $penalty))
$grade = Get-SentinelGrade -Score $score

$sortedFindings = @($script:Findings | Sort-Object @{ Expression = { $script:SeverityRank[$_.Severity] } }, FindingID, TargetIdentity)

$csvPath    = Join-Path -Path $OutputDirectory -ChildPath 'Sentinel_Findings_Phase1.csv'
$csvColumns = @('Timestamp', 'FindingID', 'TargetIdentity', 'Severity', 'IssueDescription', 'HIPAA_Citation', 'PCIDSS_Citation', 'RemediationAction')
$csvStatus  = $csvPath
try {
    if ($sortedFindings.Count -gt 0) {
        $sortedFindings | Select-Object -Property $csvColumns |
            Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -Force
    }
    else {
        Set-Content -LiteralPath $csvPath -Value (($csvColumns | ForEach-Object { '"{0}"' -f $_ }) -join ',') -Encoding UTF8
    }
    Write-Verbose ('[Output] {0} finding(s) written to {1}.' -f $sortedFindings.Count, $csvPath)
}
catch {
    $csvStatus = 'NOT WRITTEN - {0}' -f $_.Exception.Message
    Write-Warning ("Failed to write findings CSV to '{0}': {1}" -f $csvPath, $_.Exception.Message)
}

Show-SentinelDashboard -Findings $sortedFindings -Score $score -Grade $grade -Penalty $penalty -CsvStatus $csvStatus

if ($PassThru) {
    $sortedFindings
}

#endregion
