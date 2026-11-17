#Requires -Version 5.1
<#
.SYNOPSIS
    AD-Sentinel Core Security, Risk Assessment, Disaster Recovery Gate, and Governance Module.
.DESCRIPTION
    Provides read-only Active Directory compliance auditing, contextual 5x5 risk scoring with
    STRIDE and CIA Triad classification, fail-closed Windows Server Backup verification,
    read-only remediation previews, historical delta comparison, and automated notifications.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region ---------------------------------------------------------------- Regulatory & STRIDE/CIA Baseline Catalog

$Sect = [char]0x00A7
$CFR  = "45 CFR $Sect"

$script:SentinelCatalog = [ordered]@{
    'IAM-01' = @{
        Title          = 'Dormant Account Exceeds 90-Day Inactivity Threshold'
        Category       = 'Account Lifecycle'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing', 'Elevation of Privilege')
        CIA            = @('Confidentiality', 'Integrity')
        BaseLikelihood = 3
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(4)(ii)(C) - Access Establishment and Modification; $CFR 164.308(a)(1)(ii)(D) - Information System Activity Review"
        PCIDSS         = 'Req 8.2.6 - Inactive user accounts removed or disabled within 90 days'
        Recommendation = 'Validate employment status with department manager. If unapproved, disable account (Disable-ADAccount) and move to quarantine OU.'
    }
    'IAM-02' = @{
        Title          = 'Stale Account Exceeds 180-Day Termination Control Threshold'
        Category       = 'Account Lifecycle'
        BaseSeverity   = 'High'
        STRIDE         = @('Spoofing', 'Repudiation', 'Information Disclosure')
        CIA            = @('Confidentiality', 'Integrity')
        BaseLikelihood = 4
        BaseImpact     = 4
        HIPAA          = "$CFR 164.308(a)(3)(ii)(C) - Termination Procedures; $CFR 164.308(a)(4)(ii)(C) - Access Establishment and Modification"
        PCIDSS         = 'Req 8.2.6 - Inactive user accounts removed or disabled within 90 days; Req 8.2.5 - Access for terminated users immediately revoked'
        Recommendation = 'Disable account immediately, revoke group memberships, and reconcile with HR termination records.'
    }
    'IAM-03' = @{
        Title          = 'Provisioned Account Never Used Beyond Onboarding Window'
        Category       = 'Account Lifecycle'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing')
        CIA            = @('Confidentiality')
        BaseLikelihood = 3
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(4)(ii)(B) - Access Authorization; $CFR 164.308(a)(4)(ii)(C) - Access Establishment and Modification"
        PCIDSS         = 'Req 8.2.6 - Inactive user accounts removed or disabled within 90 days; Req 8.2.4 - User ID lifecycle changes authorized'
        Recommendation = 'Verify originating onboarding ticket. Disable unclaimed account until workforce member starts.'
    }
    'IAM-04' = @{
        Title          = 'Enabled Account for Workforce Member Marked Separated by HR'
        Category       = 'Account Lifecycle'
        BaseSeverity   = 'High'
        STRIDE         = @('Spoofing', 'Information Disclosure', 'Repudiation')
        CIA            = @('Confidentiality', 'Integrity')
        BaseLikelihood = 4
        BaseImpact     = 4
        HIPAA          = "$CFR 164.308(a)(3)(ii)(C) - Termination Procedures"
        PCIDSS         = 'Req 8.2.5 - Access for terminated users immediately revoked'
        Recommendation = 'Confirm the separation date with HR, then disable the account through the approved offboarding change process and review account activity since the separation date.'
    }
    'PRV-01' = @{
        Title          = 'Unauthorized Privileged Group Membership'
        Category       = 'Privileged Access'
        BaseSeverity   = 'Critical'
        STRIDE         = @('Elevation of Privilege', 'Tampering', 'Repudiation', 'Information Disclosure')
        CIA            = @('Confidentiality', 'Integrity', 'Availability')
        BaseLikelihood = 4
        BaseImpact     = 5
        HIPAA          = "$CFR 164.308(a)(4)(i) - Information Access Management; $CFR 164.308(a)(4)(ii)(B) - Access Authorization; $CFR 164.312(a)(1) - Access Control"
        PCIDSS         = 'Req 7.2.1 - Access control model defined; Req 7.2.2 - Least privilege by job function; Req 7.2.4 - User accounts and privileges reviewed'
        Recommendation = 'Remove principal from the immediate granting group. Issue separate dedicated Tier-0 admin account if administrative duties are justified.'
    }
    'PWD-01' = @{
        Title          = 'Password Never Expires Flag Set on Interactive Account'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing', 'Information Disclosure')
        CIA            = @('Confidentiality')
        BaseLikelihood = 3
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.9 - Passwords changed at least every 90 days when used as the sole factor'
        Recommendation = 'Clear PasswordNeverExpires flag (Set-ADUser -PasswordNeverExpires $false) for human users; enforce scheduled rotation or gMSA for service accounts.'
    }
    'PWD-02' = @{
        Title          = 'Password Not Required Flag Set (PASSWD_NOTREQD)'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'High'
        STRIDE         = @('Spoofing', 'Repudiation', 'Elevation of Privilege')
        CIA            = @('Confidentiality', 'Integrity')
        BaseLikelihood = 4
        BaseImpact     = 4
        HIPAA          = "$CFR 164.312(d) - Person or Entity Authentication; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.1 - All user access authenticated with at least one factor'
        Recommendation = 'Clear PasswordNotRequired flag (Set-ADUser -PasswordNotRequired $false) and verify strong password or badge-tap SSO for kiosks.'
    }
    'PWD-03' = @{
        Title          = 'Account Lockout Policy Insufficient'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'High'
        STRIDE         = @('Spoofing')
        CIA            = @('Confidentiality')
        BaseLikelihood = 4
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(5)(ii)(C) - Log-in Monitoring; $CFR 164.312(d) - Person or Entity Authentication"
        PCIDSS         = 'Req 8.3.4 - Lockout after no more than 10 invalid attempts for at least 30 minutes'
        Recommendation = 'Configure Default Domain Policy LockoutThreshold <= 10 and LockoutDuration >= 30 minutes.'
    }
    'PWD-04' = @{
        Title          = 'Minimum Password Length Below 12 Characters'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing')
        CIA            = @('Confidentiality')
        BaseLikelihood = 3
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.6 - Minimum password length of 12 characters'
        Recommendation = 'Increase MinPasswordLength to at least 12 characters (14+ recommended) in Default Domain Policy or FGPP.'
    }
    'PWD-05' = @{
        Title          = 'Password Complexity Disabled'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'High'
        STRIDE         = @('Spoofing')
        CIA            = @('Confidentiality')
        BaseLikelihood = 4
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.6 - Passwords contain both numeric and alphabetic characters'
        Recommendation = 'Enable ComplexityEnabled in the domain password policy.'
    }
    'PWD-06' = @{
        Title          = 'Reversible Password Encryption Enabled'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'Critical'
        STRIDE         = @('Information Disclosure', 'Spoofing', 'Elevation of Privilege')
        CIA            = @('Confidentiality', 'Integrity')
        BaseLikelihood = 4
        BaseImpact     = 5
        HIPAA          = "$CFR 164.312(a)(2)(iv) - Encryption and Decryption; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.2 - Strong cryptography renders authentication factors unreadable in storage'
        Recommendation = 'Disable reversible encryption at policy and user levels and rotate affected passwords immediately.'
    }
    'PWD-07' = @{
        Title          = 'Password History Below Four Generations'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing')
        CIA            = @('Confidentiality')
        BaseLikelihood = 2
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.7 - New passwords may not match any of the last four'
        Recommendation = 'Set PasswordHistoryCount to at least 4 (24 recommended).'
    }
    'PWD-08' = @{
        Title          = 'Maximum Password Age Exceeds 90 Days Without MFA/FGPP'
        Category       = 'Authentication Controls'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing')
        CIA            = @('Confidentiality')
        BaseLikelihood = 2
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.9 - Passwords changed at least every 90 days when used as the sole factor'
        Recommendation = 'Set MaxPasswordAge <= 90 days or document MFA / Fine-Grained Password Policy compensating controls.'
    }
    'KERB-01' = @{
        Title          = 'Kerberoastable Service Principal on User Account'
        Category       = 'Kerberos Attack Surface'
        BaseSeverity   = 'High'
        STRIDE         = @('Information Disclosure', 'Spoofing', 'Elevation of Privilege')
        CIA            = @('Confidentiality', 'Integrity', 'Availability')
        BaseLikelihood = 3
        BaseImpact     = 4
        HIPAA          = "$CFR 164.312(a)(1) - Access Control; $CFR 164.312(d) - Person or Entity Authentication; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.6.3 - Application and system account passwords protected against misuse; Req 8.3.2 - Strong cryptography; Req 7.2.5 - Least privilege'
        Recommendation = 'Do NOT blindly delete production SPNs. First enforce AES-only Kerberos encryption (msDS-SupportedEncryptionTypes = 0x18), rotate to a 25+ char password, and plan migration to a Group Managed Service Account (gMSA).'
    }
    'KERB-02' = @{
        Title          = 'Kerberos Pre-Authentication Disabled (AS-REP Roastable)'
        Category       = 'Kerberos Attack Surface'
        BaseSeverity   = 'High'
        STRIDE         = @('Information Disclosure', 'Spoofing')
        CIA            = @('Confidentiality', 'Integrity')
        BaseLikelihood = 4
        BaseImpact     = 4
        HIPAA          = "$CFR 164.312(d) - Person or Entity Authentication; $CFR 164.308(a)(5)(ii)(D) - Password Management"
        PCIDSS         = 'Req 8.3.1 - All user access authenticated; Req 8.3.2 - Strong cryptography for authentication factors'
        Recommendation = 'Enable Kerberos pre-authentication (Set-ADAccountControl -DoesNotRequirePreAuth $false) and rotate the account password.'
    }
    'TRN-01' = @{
        Title          = 'Annual Security Awareness Training Overdue'
        Category       = 'Workforce Training Compliance'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing', 'Information Disclosure')
        CIA            = @('Confidentiality')
        BaseLikelihood = 3
        BaseImpact     = 2
        HIPAA          = "$CFR 164.308(a)(5)(i) - Security Awareness and Training"
        PCIDSS         = 'Req 12.6.3 - Security awareness training upon hire and at least every 12 months'
        Recommendation = 'Enroll workforce member in annual HIPAA/PCI refresher module, send automated reminder, and notify department manager if overdue > 30 days.'
    }
    'TRN-02' = @{
        Title          = 'No Verifiable Training Record for Active Workforce Member'
        Category       = 'Workforce Training Compliance'
        BaseSeverity   = 'Medium'
        STRIDE         = @('Spoofing', 'Repudiation')
        CIA            = @('Confidentiality', 'Integrity')
        BaseLikelihood = 3
        BaseImpact     = 3
        HIPAA          = "$CFR 164.308(a)(5)(i) - Security Awareness and Training; $CFR 164.308(a)(3)(ii)(B) - Workforce Clearance Procedure"
        PCIDSS         = 'Req 12.6.3 - Security awareness training upon hire and at least every 12 months'
        Recommendation = 'Verify active employment with HR. If employed, assign baseline onboarding training immediately; if departed, disable AD account.'
    }
    'TRN-03' = @{
        Title          = 'Orphaned or Out-of-Scope HR Training Record'
        Category       = 'Workforce Training Compliance'
        BaseSeverity   = 'Low'
        STRIDE         = @('Repudiation')
        CIA            = @('Integrity')
        BaseLikelihood = 1
        BaseImpact     = 2
        HIPAA          = "$CFR 164.308(a)(3)(ii)(B) - Workforce Clearance Procedure"
        PCIDSS         = 'Req 8.2.4 - User ID lifecycle changes authorized and managed'
        Recommendation = 'Reconcile HR/LMS roster key against Active Directory or archive departed employee training record.'
    }
}

$script:LegacySeverityPenalty = @{ Critical = 15; High = 10; Medium = 5; Low = 0 }
$script:findingCounter = 0

#endregion

#region ---------------------------------------------------------------- Configuration & Conversion Helpers

function Import-SentinelConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ConfigPath = (Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'config\sentinel.config.json')
    )
    if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
        $raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
        return ($raw | ConvertFrom-Json)
    }
    throw "AD-Sentinel configuration file not found at '$ConfigPath'."
}

function ConvertTo-LdapFilterValue {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    return ($Value -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00')
}

function Get-SentinelPropertyValue {
    <#
    .SYNOPSIS
        Strict-mode-safe property reader. Returns $null instead of throwing when a property
        or dictionary key is absent (unset AD attributes, partial mock objects, old JSON).
    #>
    param(
        [Parameter(Mandatory = $false, Position = 0)][AllowNull()][object]$InputObject,
        [Parameter(Mandatory = $true, Position = 1)][string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
        return $null
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function ConvertTo-SentinelUserRecord {
    <#
    .SYNOPSIS
        Converts an ADUser, hashtable, or PSCustomObject into a fixed-shape user record so the
        audit engine never touches a missing property under Set-StrictMode.
    #>
    param([Parameter(Mandatory = $true)][object]$InputObject)

    $uacInt = 0
    $uacRaw = Get-SentinelPropertyValue -InputObject $InputObject -Name 'userAccountControl'
    if ($null -ne $uacRaw) { [void][int]::TryParse([string]$uacRaw, [ref]$uacInt) }

    $enabledRaw = Get-SentinelPropertyValue -InputObject $InputObject -Name 'Enabled'
    $enabled = (($uacInt -band 2) -eq 0)
    if ($null -ne $enabledRaw) { $enabled = [bool]$enabledRaw }

    $adminInt = 0
    $adminRaw = Get-SentinelPropertyValue -InputObject $InputObject -Name 'adminCount'
    if ($null -ne $adminRaw) { [void][int]::TryParse([string]$adminRaw, [ref]$adminInt) }

    $pgInt = 0
    $pgRaw = Get-SentinelPropertyValue -InputObject $InputObject -Name 'primaryGroupID'
    if ($null -ne $pgRaw) { [void][int]::TryParse([string]$pgRaw, [ref]$pgInt) }

    $spns = [string[]]@(@(Get-SentinelPropertyValue -InputObject $InputObject -Name 'servicePrincipalName') | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $memberOf = [string[]]@(@(Get-SentinelPropertyValue -InputObject $InputObject -Name 'memberOf') | Where-Object { $_ } | ForEach-Object { [string]$_ })

    $record = [ordered]@{
        sAMAccountName       = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'sAMAccountName')
        userPrincipalName    = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'userPrincipalName')
        mail                 = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'mail')
        displayName          = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'displayName')
        title                = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'title')
        department           = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'department')
        description          = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'description')
        userAccountControl   = $uacInt
        lastLogonTimestamp   = (Get-SentinelPropertyValue -InputObject $InputObject -Name 'lastLogonTimestamp')
        pwdLastSet           = (Get-SentinelPropertyValue -InputObject $InputObject -Name 'pwdLastSet')
        whenCreated          = (Get-SentinelPropertyValue -InputObject $InputObject -Name 'whenCreated')
        servicePrincipalName = $spns
        adminCount           = $adminInt
        primaryGroupID       = $pgInt
        memberOf             = $memberOf
        DistinguishedName    = [string](Get-SentinelPropertyValue -InputObject $InputObject -Name 'DistinguishedName')
        Enabled              = $enabled
    }
    $record['msDS-SupportedEncryptionTypes'] = (Get-SentinelPropertyValue -InputObject $InputObject -Name 'msDS-SupportedEncryptionTypes')
    return [pscustomobject]$record
}

function ConvertTo-SentinelSnapshot {
    <#
    .SYNOPSIS
        Normalizes a raw snapshot (live AD query results or injected MockData, including an
        empty or partial hashtable) into the fixed shape the audit engine expects.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][AllowNull()][object]$RawSnapshot,
        [Parameter(Mandatory = $true)][pscustomobject]$Config,
        [Parameter(Mandatory = $false)][switch]$IsSynthetic
    )

    $users = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($rawUser in @(Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'Users')) {
        if ($null -eq $rawUser) { continue }
        $rec = ConvertTo-SentinelUserRecord -InputObject $rawUser
        if (-not [string]::IsNullOrWhiteSpace($rec.sAMAccountName)) { $users.Add($rec) }
    }

    $groups = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($rawGroup in @(Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'PrivilegedGroups')) {
        if ($null -eq $rawGroup) { continue }
        $transitive = New-Object -TypeName 'System.Collections.Generic.List[object]'
        foreach ($tu in @(Get-SentinelPropertyValue -InputObject $rawGroup -Name 'TransitiveUsers')) {
            if ($null -eq $tu) { continue }
            $transitive.Add([pscustomobject]@{
                sAMAccountName    = [string](Get-SentinelPropertyValue -InputObject $tu -Name 'sAMAccountName')
                DistinguishedName = [string](Get-SentinelPropertyValue -InputObject $tu -Name 'DistinguishedName')
            })
        }
        $subGroups = New-Object -TypeName 'System.Collections.Generic.List[object]'
        foreach ($sg in @(Get-SentinelPropertyValue -InputObject $rawGroup -Name 'NestedSubGroups')) {
            if ($null -eq $sg) { continue }
            $subGroups.Add([pscustomobject]@{
                sAMAccountName    = [string](Get-SentinelPropertyValue -InputObject $sg -Name 'sAMAccountName')
                DistinguishedName = [string](Get-SentinelPropertyValue -InputObject $sg -Name 'DistinguishedName')
                member            = [string[]]@(@(Get-SentinelPropertyValue -InputObject $sg -Name 'member') | Where-Object { $_ } | ForEach-Object { [string]$_ })
            })
        }
        $rid = $null
        $ridRaw = Get-SentinelPropertyValue -InputObject $rawGroup -Name 'Rid'
        $ridInt = 0
        if ($null -ne $ridRaw -and [int]::TryParse([string]$ridRaw, [ref]$ridInt) -and $ridInt -gt 0) { $rid = $ridInt }
        $groups.Add([pscustomobject]@{
            Label             = [string](Get-SentinelPropertyValue -InputObject $rawGroup -Name 'Label')
            Sid               = [string](Get-SentinelPropertyValue -InputObject $rawGroup -Name 'Sid')
            Rid               = $rid
            DistinguishedName = [string](Get-SentinelPropertyValue -InputObject $rawGroup -Name 'DistinguishedName')
            DirectMemberDNs   = [string[]]@(@(Get-SentinelPropertyValue -InputObject $rawGroup -Name 'DirectMemberDNs') | Where-Object { $_ } | ForEach-Object { [string]$_ })
            TransitiveUsers   = $transitive.ToArray()
            NestedSubGroups   = $subGroups.ToArray()
        })
    }

    $hasInlineHr = $false
    $hrRows = @()
    if ($null -ne $RawSnapshot) {
        if ($RawSnapshot -is [System.Collections.IDictionary]) { $hasInlineHr = $RawSnapshot.Contains('HRLedgerRows') }
        else { $hasInlineHr = ($null -ne $RawSnapshot.PSObject.Properties['HRLedgerRows']) }
    }
    if ($hasInlineHr) {
        $hrRows = @(@(Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'HRLedgerRows') | Where-Object { $null -ne $_ })
    }

    $domainRoot = [string](Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'DomainDNSRoot')
    if ([string]::IsNullOrWhiteSpace($domainRoot)) { $domainRoot = [string]$Config.Environment.ExpectedDomain }
    $serverName = [string](Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'Server')
    if ([string]::IsNullOrWhiteSpace($serverName)) { $serverName = if ($IsSynthetic) { 'OFFLINE-SYNTHETIC' } else { 'unknown' } }
    $syncDays = 14
    $syncRaw = Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'LogonSyncIntervalDays'
    $syncInt = 0
    if ($null -ne $syncRaw -and [int]::TryParse([string]$syncRaw, [ref]$syncInt) -and $syncInt -gt 0) { $syncDays = $syncInt }

    $warnings = [string[]]@(@(Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'SnapshotWarnings') | Where-Object { $_ } | ForEach-Object { [string]$_ })

    return [pscustomobject]@{
        DomainDNSRoot         = $domainRoot
        DomainDN              = [string](Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'DomainDN')
        Server                = $serverName
        LogonSyncIntervalDays = $syncDays
        Users                 = $users.ToArray()
        PasswordPolicy        = (Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'PasswordPolicy')
        FineGrainedPolicies   = @(@(Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'FineGrainedPolicies') | Where-Object { $null -ne $_ })
        PrivilegedGroups      = $groups.ToArray()
        ProtectedUserDNs      = [string[]]@(@(Get-SentinelPropertyValue -InputObject $RawSnapshot -Name 'ProtectedUserDNs') | Where-Object { $_ } | ForEach-Object { [string]$_ })
        HasInlineHRLedger     = [bool]$hasInlineHr
        HRLedgerRows          = $hrRows
        SnapshotWarnings      = $warnings
        IsSynthetic           = [bool]$IsSynthetic
    }
}

function ConvertFrom-SentinelFileTime {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTime]) { return $Value }
    $ticks = [int64]0
    if (-not [int64]::TryParse([string]$Value, [ref]$ticks)) { return (ConvertTo-SentinelDate -Value ([string]$Value)) }
    if ($ticks -le 0 -or $ticks -eq [int64]::MaxValue) { return $null }
    try { return [DateTime]::FromFileTime($ticks) } catch { return $null }
}

function ConvertTo-SentinelDate {
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $formats = [string[]]@('yyyy-MM-dd', "yyyy-MM-dd'T'HH:mm:ss", 'yyyy-MM-dd HH:mm:ss', 'yyyy/MM/dd', 'MM/dd/yyyy', 'M/d/yyyy')
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $styles  = [Globalization.DateTimeStyles]::AssumeLocal
    $parsed  = [DateTime]::MinValue
    if ([DateTime]::TryParseExact($Value.Trim(), $formats, $culture, $styles, [ref]$parsed)) { return $parsed }
    if ([DateTime]::TryParse($Value.Trim(), $culture, $styles, [ref]$parsed)) { return $parsed }
    return $null
}

function Get-SentinelRiskRating {
    param([Parameter(Mandatory = $true)][ValidateRange(1, 25)][int]$RiskScore)
    if ($RiskScore -ge 20) { return 'Critical' }
    if ($RiskScore -ge 12) { return 'High' }
    if ($RiskScore -ge 6)  { return 'Medium' }
    return 'Low'
}

function Get-SentinelLegacyGrade {
    param([Parameter(Mandatory = $true)][int]$Score)
    if ($Score -ge 90) { return 'A' }
    if ($Score -ge 80) { return 'B' }
    if ($Score -ge 70) { return 'C' }
    if ($Score -ge 60) { return 'D' }
    return 'F'
}

#endregion

#region ---------------------------------------------------------------- Contextual Risk Engine (STRIDE + CIA + 5x5)

function Get-SentinelContextualRisk {
    <#
    .SYNOPSIS
        Computes transparent, evidence-backed 5x5 Likelihood x Impact scores, STRIDE threat
        classifications, and CIA Triad impacts for a discovered security finding.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ $script:SentinelCatalog.Contains($_) })]
        [string]$FindingID,

        [Parameter(Mandatory = $false)]
        [hashtable]$Context = @{}
    )

    $base       = $script:SentinelCatalog[$FindingID]
    $likelihood = [int]$base.BaseLikelihood
    $impact     = [int]$base.BaseImpact
    $severity   = [string]$base.BaseSeverity
    $rationale  = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $rationale.Add(('Base ({0}): L={1}, I={2}' -f $FindingID, $likelihood, $impact))

    $isPrivileged = [bool]($Context['IsPrivileged'] -or ($Context['AdminCount'] -eq 1))
    $isService    = [bool]$Context['IsServiceAccount']

    switch ($FindingID) {
        'IAM-01' {
            $days = [int]$Context['InactiveDays']
            if ($days -ge 135) {
                $likelihood = [Math]::Min(5, $likelihood + 1)
                $rationale.Add("Inactivity ($days days) exceeds mid-tier threshold (+1 Likelihood)")
            }
            if ($Context['MissingHRRecord']) {
                $impact = [Math]::Min(5, $impact + 1)
                $rationale.Add('No matching HR roster record found (+1 Impact)')
            }
        }
        'IAM-02' {
            $days = [int]$Context['InactiveDays']
            if ($Context['MissingHRRecord']) {
                $likelihood = [Math]::Min(5, $likelihood + 1)
                $rationale.Add('Account absent from HR roster (likely unrevoked termination) (+1 Likelihood)')
            }
            if ($days -ge 365) {
                $impact = [Math]::Min(5, $impact + 1)
                $rationale.Add("Dormant > 1 year ($days days) (+1 Impact)")
            }
        }
        'IAM-04' {
            if ($Context['LogonAfterSeparation']) {
                $likelihood = 5
                $rationale.Add('Sign-in recorded after the HR separation date (L=5)')
            }
            if ($Context['SeparationDateUnknown']) {
                $rationale.Add('HR marks the person separated but gives no separation date; exposure window is unknown')
            }
        }
        'PRV-01' {
            $impact = 5
            if ($Context['IsNested']) {
                $likelihood = 5
                $rationale.Add('Privilege granted via nested group inheritance (harder to spot in basic reviews) (L=5, I=5)')
            }
            else {
                $rationale.Add('Direct unapproved Tier-0 privilege grants full domain control (L=4, I=5)')
            }
        }
        'PWD-01' {
            $pwdAge = [int]$Context['PasswordAgeDays']
            if ($isService) {
                if ($pwdAge -gt 180) {
                    $likelihood = 4; $impact = 4
                    $rationale.Add("Service account password unrotated for $pwdAge days (L=4, I=4)")
                }
                else {
                    $likelihood = 3; $impact = 4
                    $rationale.Add("Service account with non-expiring password (pwd age: $pwdAge days) (L=3, I=4)")
                }
            }
            elseif ($pwdAge -gt 180) {
                $likelihood = 4; $impact = 4
                $rationale.Add("Interactive account password never expires and is $pwdAge days old (L=4, I=4)")
            }
            else {
                $rationale.Add("Interactive account has DONT_EXPIRE_PASSWORD set (pwd age: $pwdAge days)")
            }
        }
        'PWD-02' {
            if ($Context['IsKiosk']) {
                $likelihood = 5; $impact = 4
                $rationale.Add('Shared physical intake kiosk with PASSWD_NOTREQD exposed in clinic lobby (L=5, I=4)')
            }
        }
        'KERB-01' {
            $allowsRc4  = [bool]$Context['AllowsRC4']
            $aesOnly    = [bool]$Context['AesOnly']
            $pwdAge     = [int]$Context['PasswordAgeDays']

            if ($allowsRc4) {
                $likelihood = [Math]::Min(5, $likelihood + 1)
                $rationale.Add('RC4-HMAC (0x17) permitted; tickets crack rapidly offline on commodity GPUs (+1 Likelihood)')
            }
            elseif ($aesOnly) {
                $likelihood = [Math]::Max(1, $likelihood - 1)
                $rationale.Add('Restricted to AES-only (0x18), increasing offline cracking cost (-1 Likelihood)')
            }

            if ($pwdAge -gt 180) {
                $likelihood = [Math]::Min(5, $likelihood + 1)
                $rationale.Add("Service password age is $pwdAge days (+1 Likelihood)")
            }

            if (-not $isPrivileged -and $aesOnly -and $pwdAge -le 90) {
                $impact   = 3
                $severity = 'Medium'
                $rationale.Add('Unprivileged service account with AES-only and recent password rotation (Impact=3, Severity=Medium)')
            }
            elseif ($Context['IsClinicalEMR']) {
                $impact = [Math]::Max($impact, 4)
                $rationale.Add('Backs clinical EMR synchronization (High healthcare operational & ePHI impact)')
            }
        }
        'TRN-01' {
            $overdueDays = [int]$Context['OverdueByDays']
            if ($overdueDays -gt 90) {
                $likelihood = [Math]::Min(5, $likelihood + 1)
                $rationale.Add("Training overdue by $overdueDays days (+1 Likelihood)")
            }
            if ($Context['Role'] -match 'Manager|Physician|Admin|Nurse') {
                $impact = [Math]::Min(5, $impact + 1)
                $rationale.Add("Clinical/administrative role ($($Context['Role'])) handles ePHI directly (+1 Impact)")
            }
        }
    }

    if ($isPrivileged -and $FindingID -ne 'PRV-01') {
        $impact   = 5
        $severity = if ($severity -eq 'Medium') { 'High' } else { $severity }
        $rationale.Add('Account holds administrative privilege (adminCount=1 or Tier-0 member) -> Impact elevated to 5')
    }

    $likelihood = [Math]::Max(1, [Math]::Min(5, $likelihood))
    $impact     = [Math]::Max(1, [Math]::Min(5, $impact))
    $score      = $likelihood * $impact
    $rating     = Get-SentinelRiskRating -RiskScore $score

    return [pscustomobject]@{
        Severity       = $severity
        STRIDE         = ($base.STRIDE -join ', ')
        STRIDEList     = [string[]]$base.STRIDE
        CIA            = ($base.CIA -join ', ')
        CIAList        = [string[]]$base.CIA
        Likelihood     = $likelihood
        Impact         = $impact
        RiskScore      = $score
        RiskScoreText  = ('{0}/25' -f $score)
        RiskRating     = $rating
        RiskRationale  = ($rationale -join '; ')
    }
}

#endregion

#region ---------------------------------------------------------------- Single-Pass AD Snapshot & Audit Engine

function Get-SentinelADSnapshot {
    <#
    .SYNOPSIS
        Retrieves all required Active Directory domain, policy, group, and user data in a
        consolidated, read-only pass, or returns injected MockData for unit testing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][pscustomobject]$Config,
        [Parameter(Mandatory = $false)][string]$Server,
        [Parameter(Mandatory = $false)][hashtable]$MockData
    )

    # Supplying -MockData (even $null or an empty hashtable) ALWAYS selects offline mode.
    # The live directory is never queried as a fallback for missing mock keys.
    if ($PSBoundParameters.ContainsKey('MockData')) {
        Write-Verbose '[AD-Snapshot] Using injected synthetic MockData (offline mode; no directory contact).'
        return (ConvertTo-SentinelSnapshot -RawSnapshot $MockData -Config $Config -IsSynthetic)
    }

    if (-not (Get-Module -Name ActiveDirectory)) {
        Import-Module -Name ActiveDirectory -ErrorAction Stop -Verbose:$false
    }

    $adParams = @{}
    if ($Server) { $adParams['Server'] = $Server }
    $domain = Get-ADDomain @adParams
    $forest = Get-ADForest @adParams
    if (-not $adParams.ContainsKey('Server')) {
        $adParams['Server'] = $domain.PDCEmulator
    }

    $syncInterval = 14
    try {
        $domObj = Get-ADObject -Identity $domain.DistinguishedName -Properties 'msDS-LogonTimeSyncInterval' @adParams
        if ($null -ne $domObj.'msDS-LogonTimeSyncInterval' -and [int]$domObj.'msDS-LogonTimeSyncInterval' -gt 0) {
            $syncInterval = [int]$domObj.'msDS-LogonTimeSyncInterval'
        }
    }
    catch {
        Write-Verbose '[AD-Snapshot] Using default 14-day msDS-LogonTimeSyncInterval.'
    }

    $snapshotWarnings = New-Object -TypeName 'System.Collections.Generic.List[string]'

    # Get-ADForest has no RootDomainSid property. Resolve the forest root domain SID explicitly.
    $rootDomainSid = $null
    try {
        if ([string]$forest.RootDomain -ieq [string]$domain.DNSRoot) {
            $rootDomainSid = $domain.DomainSID.Value
        }
        else {
            $rootDomain = Get-ADDomain -Identity $forest.RootDomain -Server $forest.RootDomain
            $rootDomainSid = $rootDomain.DomainSID.Value
        }
    }
    catch {
        $snapshotWarnings.Add(('Forest root domain SID could not be resolved ({0}); Enterprise Admins and Schema Admins were not reviewed.' -f $_.Exception.Message))
    }

    $userProps = @(
        'sAMAccountName', 'userPrincipalName', 'mail', 'displayName', 'title', 'department',
        'description', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated',
        'servicePrincipalName', 'msDS-SupportedEncryptionTypes', 'adminCount', 'primaryGroupID',
        'memberOf', 'DistinguishedName', 'Enabled', 'ObjectGUID'
    )
    $allUsers = @(Get-ADUser -LDAPFilter '(&(objectCategory=person)(objectClass=user))' -Properties $userProps @adParams)

    $pwdPolicy = Get-ADDefaultDomainPasswordPolicy @adParams
    $fgpps = @()
    try { $fgpps = @(Get-ADFineGrainedPasswordPolicy -Filter * @adParams) } catch {}

    # Resolve Tier-0 and Built-in Privileged Groups + immediate members for path tracking
    $groupSpecs = New-Object -TypeName 'System.Collections.Generic.List[hashtable]'
    $groupSpecs.Add(@{ Label = 'Domain Admins'; Sid = ('{0}-512' -f $domain.DomainSID.Value); Rid = 512 })
    if ($rootDomainSid) {
        $groupSpecs.Add(@{ Label = 'Enterprise Admins'; Sid = ('{0}-519' -f $rootDomainSid); Rid = 519 })
    }
    $groupSpecs.Add(@{ Label = 'Administrators'; Sid = 'S-1-5-32-544'; Rid = $null })
    if ([bool](Get-SentinelPropertyValue -InputObject $Config.Scoping -Name 'AuditExtendedTier0Groups')) {
        if ($rootDomainSid) {
            $groupSpecs.Add(@{ Label = 'Schema Admins'; Sid = ('{0}-518' -f $rootDomainSid); Rid = 518 })
        }
        $groupSpecs.Add(@{ Label = 'Backup Operators';  Sid = 'S-1-5-32-551'; Rid = $null })
        $groupSpecs.Add(@{ Label = 'Account Operators'; Sid = 'S-1-5-32-548'; Rid = $null })
        $groupSpecs.Add(@{ Label = 'Server Operators';  Sid = 'S-1-5-32-549'; Rid = $null })
    }

    $privilegedGroups = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($spec in $groupSpecs) {
        try {
            $grp = Get-ADGroup -Identity $spec.Sid -Properties member @adParams
            $escapedDn = ConvertTo-LdapFilterValue -Value $grp.DistinguishedName
            $chainUsers = @(Get-ADObject -LDAPFilter ('(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={0}))' -f $escapedDn) `
                            -Properties sAMAccountName, userAccountControl, memberOf, DistinguishedName @adParams)

            # Resolve child groups inside this privileged group so we can report the exact intermediate group name
            $childGroups = @(Get-ADGroup -LDAPFilter ('(memberOf:1.2.840.113556.1.4.1941:={0})' -f $escapedDn) `
                             -Properties member, sAMAccountName @adParams)

            $privilegedGroups.Add([pscustomobject]@{
                Label             = $spec.Label
                Sid               = $spec.Sid
                Rid               = $spec.Rid
                DistinguishedName = $grp.DistinguishedName
                DirectMemberDNs   = [string[]]@(@(Get-SentinelPropertyValue -InputObject $grp -Name 'member') | Where-Object { $_ } | ForEach-Object { [string]$_ })
                TransitiveUsers   = $chainUsers
                NestedSubGroups   = $childGroups
            })
        }
        catch {
            # A privileged group that cannot be read is a coverage gap, not a clean result.
            $snapshotWarnings.Add(('Privileged group {0} ({1}) could not be read: {2}' -f $spec.Label, $spec.Sid, $_.Exception.Message))
        }
    }

    # Protected Users (RID 525)
    $protectedUserDNs = @()
    try {
        $pu = Get-ADGroup -Identity ('{0}-525' -f $domain.DomainSID.Value) @adParams
        $escPu = ConvertTo-LdapFilterValue -Value $pu.DistinguishedName
        $protectedUserDNs = [string[]]@(Get-ADObject -LDAPFilter ('(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={0}))' -f $escPu) @adParams |
            ForEach-Object { [string]$_.DistinguishedName })
    }
    catch {}

    $rawSnapshot = @{
        DomainDNSRoot         = $domain.DNSRoot
        DomainDN              = $domain.DistinguishedName
        Server                = $adParams['Server']
        LogonSyncIntervalDays = $syncInterval
        Users                 = $allUsers
        PasswordPolicy        = $pwdPolicy
        FineGrainedPolicies   = $fgpps
        PrivilegedGroups      = $privilegedGroups.ToArray()
        ProtectedUserDNs      = $protectedUserDNs
        SnapshotWarnings      = $snapshotWarnings.ToArray()
    }
    return (ConvertTo-SentinelSnapshot -RawSnapshot $rawSnapshot -Config $Config)
}

function Invoke-SentinelAuditEngine {
    <#
    .SYNOPSIS
        Executes all five discovery modules (A-E) against an AD snapshot and returns
        enriched findings, module telemetry, legacy score, and contextual risk summaries.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][pscustomobject]$Config,
        [Parameter(Mandatory = $true)][pscustomobject]$Snapshot
    )

    $auditStart     = Get-Date
    $auditTimestamp = $auditStart.ToString("yyyy-MM-dd'T'HH:mm:sszzz")
    $findings       = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $moduleStatus   = [ordered]@{}

    # Accept either a normalized snapshot or a raw one (older callers); normalize if needed.
    if ($null -eq $Snapshot.PSObject.Properties['HasInlineHRLedger']) {
        $Snapshot = ConvertTo-SentinelSnapshot -RawSnapshot $Snapshot -Config $Config
    }

    $allUsers     = @($Snapshot.Users)
    $enabledUsers = @($allUsers | Where-Object { $_.Enabled })

    # Synthetic creation-date tags ([SimCreatedDaysAgo:N] in the description attribute) are a lab
    # aid only. They are ignored unless Lab.AllowSyntheticDateTags is true AND the snapshot is
    # synthetic or the connected domain is the configured lab domain.
    $allowSimTags = $false
    $labCfg = Get-SentinelPropertyValue -InputObject $Config -Name 'Lab'
    if ($null -ne $labCfg -and [bool](Get-SentinelPropertyValue -InputObject $labCfg -Name 'AllowSyntheticDateTags')) {
        if ($Snapshot.IsSynthetic -or ([string]$Snapshot.DomainDNSRoot -ieq [string]$Config.Environment.ExpectedDomain)) {
            $allowSimTags = $true
        }
    }

    # Pre-index HR Ledger so Module A and Module E can both reference it in O(1) time
    $hrBySam   = @{}
    $hrByEmail = @{}
    $hrRows    = @()
    $hrRawRows = @()
    $hrExists  = $false
    if ($Snapshot.HasInlineHRLedger) {
        $hrRawRows = @($Snapshot.HRLedgerRows)
        $hrExists  = $true
    }
    else {
        $hrPath = [string]$Config.Environment.HRLedgerPath
        if (-not [string]::IsNullOrWhiteSpace($hrPath) -and (Test-Path -LiteralPath $hrPath -PathType Leaf)) {
            $hrRawRows = @(Import-Csv -LiteralPath $hrPath)
            $hrExists  = $true
        }
    }
    if ($hrExists) {
        # Fixed-shape HR rows: optional columns (EmploymentStatus, TerminationDate) read safely.
        $hrRows = @($hrRawRows | Where-Object { $null -ne $_ } | ForEach-Object {
            [pscustomobject]@{
                SamAccountName            = [string](Get-SentinelPropertyValue -InputObject $_ -Name 'SamAccountName')
                EmployeeEmail             = [string](Get-SentinelPropertyValue -InputObject $_ -Name 'EmployeeEmail')
                Department                = [string](Get-SentinelPropertyValue -InputObject $_ -Name 'Department')
                Role                      = [string](Get-SentinelPropertyValue -InputObject $_ -Name 'Role')
                LastTrainingCompletedDate = [string](Get-SentinelPropertyValue -InputObject $_ -Name 'LastTrainingCompletedDate')
                EmploymentStatus          = [string](Get-SentinelPropertyValue -InputObject $_ -Name 'EmploymentStatus')
                TerminationDate           = [string](Get-SentinelPropertyValue -InputObject $_ -Name 'TerminationDate')
            }
        })
        for ($i = 0; $i -lt $hrRows.Count; $i++) {
            $s = ([string]$hrRows[$i].SamAccountName).Trim()
            $e = ([string]$hrRows[$i].EmployeeEmail).Trim()
            if ($s -and -not $hrBySam.ContainsKey($s))   { $hrBySam[$s]   = $i }
            if ($e -and -not $hrByEmail.ContainsKey($e)) { $hrByEmail[$e] = $i }
        }
    }

    # Helper to identify service/kiosk accounts so Module A and Module C handle them accurately
    function Test-IsServiceOrKioskAccount {
        param($UserObj)
        foreach ($svcOu in $Config.Scoping.ServiceAccountOUs) {
            if ($UserObj.DistinguishedName -match ('OU={0}\b' -f [Regex]::Escape($svcOu))) { return $true }
        }
        $spns = @($UserObj.servicePrincipalName | Where-Object { $_ })
        if ($spns.Count -gt 0 -and $UserObj.sAMAccountName -ne 'krbtgt') { return $true }
        if ($UserObj.sAMAccountName -match '^(svc_|svc-|s_|kiosk_)') { return $true }
        return $false
    }

    # Helper to emit an enriched finding (initialized in $script: scope for Set-StrictMode -Version Latest)
    $script:findingCounter = 0
    $addFinding = {
        param(
            [string]$FindingID,
            [string]$TargetIdentity,
            [string]$IssueDescription,
            [string]$Module,
            [hashtable]$RiskContext = @{},
            [hashtable]$RemediationMeta = @{}
        )
        $script:findingCounter++
        $entry = $script:SentinelCatalog[$FindingID]
        $risk  = Get-SentinelContextualRisk -FindingID $FindingID -Context $RiskContext

        $findings.Add([pscustomobject]@{
            RecordID          = ('FND-{0:D3}' -f $script:findingCounter)
            Timestamp         = $auditTimestamp
            FindingID         = $FindingID
            FindingTitle      = $entry.Title
            Category          = $entry.Category
            Module            = $Module
            TargetIdentity    = $TargetIdentity
            Severity          = $risk.Severity
            STRIDE            = $risk.STRIDE
            CIA               = $risk.CIA
            Likelihood        = $risk.Likelihood
            Impact            = $risk.Impact
            RiskScore         = $risk.RiskScore
            RiskScoreText     = $risk.RiskScoreText
            RiskRating        = $risk.RiskRating
            RiskRationale     = $risk.RiskRationale
            IssueDescription  = $IssueDescription
            HIPAA_Citation    = $entry.HIPAA
            PCIDSS_Citation   = $entry.PCIDSS
            RemediationAction = $entry.Recommendation
            RemediationMeta   = $RemediationMeta
        })
    }

    # First resolve Privileged Principals (Module B data) so other modules know who is privileged
    $privilegedMap = @{}
    $swB = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($grp in $Snapshot.PrivilegedGroups) {
            $directSet = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($dn in $grp.DirectMemberDNs) { [void]$directSet.Add([string]$dn) }

            foreach ($u in $grp.TransitiveUsers) {
                $uDn = [string]$u.DistinguishedName
                $how = 'nested'
                $grantingGroup = $grp.Label
                if ($directSet.Contains($uDn)) {
                    $how = 'direct'
                }
                else {
                    # Find the specific child group that holds this user
                    foreach ($sub in $grp.NestedSubGroups) {
                        if (@($sub.member) -contains $uDn) {
                            $grantingGroup = $sub.sAMAccountName
                            $how = ('nested via {0}' -f $sub.sAMAccountName)
                            break
                        }
                    }
                }

                if (-not $privilegedMap.ContainsKey($uDn)) {
                    $privilegedMap[$uDn] = [pscustomobject]@{
                        Sam            = [string]$u.sAMAccountName
                        DN             = $uDn
                        Paths          = New-Object -TypeName 'System.Collections.Generic.List[string]'
                        GrantingGroups = New-Object -TypeName 'System.Collections.Generic.List[string]'
                        IsNested       = ($how -like 'nested*')
                    }
                }
                $pathLabel = '{0} [{1}]' -f $grp.Label, $how
                if (-not $privilegedMap[$uDn].Paths.Contains($pathLabel)) {
                    $privilegedMap[$uDn].Paths.Add($pathLabel)
                }
                if (-not $privilegedMap[$uDn].GrantingGroups.Contains($grantingGroup)) {
                    $privilegedMap[$uDn].GrantingGroups.Add($grantingGroup)
                }
                if ($how -like 'nested*') { $privilegedMap[$uDn].IsNested = $true }
            }

            if ($grp.Rid) {
                foreach ($u in ($allUsers | Where-Object { $_.primaryGroupID -eq $grp.Rid })) {
                    $uDn = [string]$u.DistinguishedName
                    if (-not $privilegedMap.ContainsKey($uDn)) {
                        $privilegedMap[$uDn] = [pscustomobject]@{
                            Sam            = [string]$u.sAMAccountName
                            DN             = $uDn
                            Paths          = New-Object -TypeName 'System.Collections.Generic.List[string]'
                            GrantingGroups = New-Object -TypeName 'System.Collections.Generic.List[string]'
                            IsNested       = $false
                        }
                    }
                    $privilegedMap[$uDn].Paths.Add(('{0} [primaryGroupID={1}]' -f $grp.Label, $grp.Rid))
                }
            }
        }

        $bBefore = $findings.Count
        foreach ($dn in ($privilegedMap.Keys | Sort-Object)) {
            $rec = $privilegedMap[$dn]
            if ($Config.Scoping.AdminWhitelist -contains $rec.Sam) { continue }
            $desc = ("Principal '{0}' holds unapproved administrative privilege: {1}. Immediate granting group(s): {2}." -f `
                $rec.Sam, ($rec.Paths -join '; '), ($rec.GrantingGroups -join ', '))
            & $addFinding -FindingID 'PRV-01' -TargetIdentity $rec.Sam -IssueDescription $desc -Module 'B' `
                -RiskContext @{ IsPrivileged = $true; IsNested = $rec.IsNested } `
                -RemediationMeta @{ GrantingGroups = [string[]]$rec.GrantingGroups }
        }
        $swB.Stop()
        $bStatus = 'Completed'
        $bDetail = ''
        if (@($Snapshot.SnapshotWarnings).Count -gt 0) {
            $bStatus = 'Partial'
            $bDetail = (@($Snapshot.SnapshotWarnings) -join ' | ')
        }
        elseif (@($Snapshot.PrivilegedGroups).Count -eq 0) {
            $bStatus = 'Skipped'
            $bDetail = 'No privileged group data in snapshot'
        }
        $moduleStatus['B'] = [pscustomobject]@{ Name = 'Privileged Access Review'; Status = $bStatus; Detail = $bDetail; Findings = ($findings.Count - $bBefore); ElapsedSeconds = [Math]::Round($swB.Elapsed.TotalSeconds, 3) }
    }
    catch {
        $swB.Stop()
        $moduleStatus['B'] = [pscustomobject]@{ Name = 'Privileged Access Review'; Status = 'Failed'; Detail = $_.Exception.Message; Findings = 0; ElapsedSeconds = [Math]::Round($swB.Elapsed.TotalSeconds, 3) }
    }

    # Module A: Inactivity & Dormancy Audit (separating human accounts from service target accounts)
    $swA = [System.Diagnostics.Stopwatch]::StartNew()
    $aBefore = $findings.Count
    try {
        $now       = Get-Date
        $tolerance = [int]$Snapshot.LogonSyncIntervalDays
        $pciDays   = [int]$Config.AuditThresholds.PciInactivityDays
        $hipaaDays = [int]$Config.AuditThresholds.HipaaInactivityDays

        foreach ($u in $enabledUsers) {
            $isSvc = Test-IsServiceOrKioskAccount -UserObj $u
            if ($isSvc) {
                # Service accounts receiving TGS tickets may not update lastLogonTimestamp; their password rotation is audited in Module C/D.
                continue
            }

            $lastLogon   = ConvertFrom-SentinelFileTime -Value $u.lastLogonTimestamp
            $pwdLastSet  = ConvertFrom-SentinelFileTime -Value $u.pwdLastSet
            $pwdAgeDays  = if ($null -ne $pwdLastSet) { [int][Math]::Floor(($now - $pwdLastSet).TotalDays) } else { -1 }
            $missingInHr = $hrExists -and (-not $hrBySam.ContainsKey([string]$u.sAMAccountName))
            $isPriv      = $privilegedMap.ContainsKey([string]$u.DistinguishedName) -or ([int]$u.adminCount -eq 1)

            if ($null -ne $lastLogon) {
                $inactiveDays = [int][Math]::Floor(($now - $lastLogon).TotalDays)
                $fId = $null
                $thresh = 0
                if ($inactiveDays -ge $hipaaDays) {
                    $fId = 'IAM-02'; $thresh = $hipaaDays
                }
                elseif ($inactiveDays -ge $pciDays) {
                    $fId = 'IAM-01'; $thresh = $pciDays
                }

                if ($fId) {
                    $desc = ('Enabled workforce account inactive for {0} days (lastLogonTimestamp: {1:yyyy-MM-dd}; password age: {2} days).' -f `
                        $inactiveDays, $lastLogon, $(if ($pwdAgeDays -ge 0) { $pwdAgeDays } else { 'unknown' }))
                    if (($inactiveDays - $thresh) -lt $tolerance) {
                        $desc += (' Within {0}-day replication sync window; verify per-DC lastLogon before disabling.' -f $tolerance)
                    }
                    & $addFinding -FindingID $fId -TargetIdentity $u.sAMAccountName -IssueDescription $desc -Module 'A' `
                        -RiskContext @{ InactiveDays = $inactiveDays; PasswordAgeDays = $pwdAgeDays; MissingHRRecord = $missingInHr; IsPrivileged = $isPriv } `
                        -RemediationMeta @{ Action = 'DisableAccount'; InactiveDays = $inactiveDays }
                }
            }
            else {
                # Support testable synthetic creation age via description tag [SimCreatedDaysAgo:N] or actual whenCreated
                $createdDate = $now
                $createdParsed = ConvertFrom-SentinelFileTime -Value $u.whenCreated
                if ($null -ne $createdParsed) { $createdDate = $createdParsed }
                $usedSimTag = $false
                if ($allowSimTags -and ([string]$u.description -match '\[SimCreatedDaysAgo:(\d{1,4})\]')) {
                    $createdDate = $now.AddDays(-[int]$Matches[1])
                    $usedSimTag  = $true
                }
                $ageDays = [int][Math]::Floor(($now - $createdDate).TotalDays)
                if ($ageDays -ge $pciDays) {
                    $desc = ('Enabled account provisioned {0:yyyy-MM-dd} ({1} days ago) has no recorded logon (lastLogonTimestamp is null).' -f $createdDate, $ageDays)
                    if ($usedSimTag) { $desc += ' Creation date is SIMULATED by a lab description tag.' }
                    & $addFinding -FindingID 'IAM-03' -TargetIdentity $u.sAMAccountName -IssueDescription $desc -Module 'A' `
                        -RiskContext @{ InactiveDays = $ageDays; MissingHRRecord = $missingInHr; IsPrivileged = $isPriv } `
                        -RemediationMeta @{ Action = 'DisableAccount'; ProvisionedDaysAgo = $ageDays }
                }
            }
        }
        $swA.Stop()
        $moduleStatus['A'] = [pscustomobject]@{ Name = 'Inactivity & Dormancy Audit'; Status = 'Completed'; Detail = ''; Findings = ($findings.Count - $aBefore); ElapsedSeconds = [Math]::Round($swA.Elapsed.TotalSeconds, 3) }
    }
    catch {
        $swA.Stop()
        $moduleStatus['A'] = [pscustomobject]@{ Name = 'Inactivity & Dormancy Audit'; Status = 'Failed'; Detail = $_.Exception.Message; Findings = 0; ElapsedSeconds = [Math]::Round($swA.Elapsed.TotalSeconds, 3) }
    }

    # Module C: Credential Hygiene & Domain Policy
    $swC = [System.Diagnostics.Stopwatch]::StartNew()
    $cBefore = $findings.Count
    try {
        $pol = $Snapshot.PasswordPolicy
        $polTarget = 'Default Domain Policy ({0})' -f $Snapshot.DomainDNSRoot
        $fgppCount = @($Snapshot.FineGrainedPolicies).Count
        $fgppNote  = if ($fgppCount -gt 0) { " ($fgppCount Fine-Grained Password Policy object(s) present)." } else { '' }

        if ($null -ne $pol) {
            $lockThresh = [int]$pol.LockoutThreshold
            $lockDur    = [TimeSpan]$pol.LockoutDuration
            $lockAdmin  = ($lockDur.Ticks -le 0) -or ($lockDur -eq [TimeSpan]::MaxValue)
            if ($lockThresh -eq 0 -or $lockThresh -gt [int]$Config.AuditThresholds.MaxLockoutThreshold -or (-not $lockAdmin -and $lockDur.TotalMinutes -lt [int]$Config.AuditThresholds.MinLockoutDurationMinutes)) {
                & $addFinding -FindingID 'PWD-03' -TargetIdentity $polTarget -Module 'C' `
                    -IssueDescription ("Account lockout policy is insufficient (LockoutThreshold=$lockThresh, LockoutDuration=$($lockDur.TotalMinutes) min)." + $fgppNote)
            }
            if ([int]$pol.MinPasswordLength -lt [int]$Config.AuditThresholds.MinPasswordLength) {
                & $addFinding -FindingID 'PWD-04' -TargetIdentity $polTarget -Module 'C' `
                    -IssueDescription ("MinPasswordLength is $($pol.MinPasswordLength); minimum required is $($Config.AuditThresholds.MinPasswordLength)." + $fgppNote)
            }
            if (-not $pol.ComplexityEnabled) {
                & $addFinding -FindingID 'PWD-05' -TargetIdentity $polTarget -Module 'C' `
                    -IssueDescription ('Password complexity is disabled on Default Domain Policy.' + $fgppNote)
            }
            if ($pol.ReversibleEncryptionEnabled) {
                & $addFinding -FindingID 'PWD-06' -TargetIdentity $polTarget -Module 'C' `
                    -IssueDescription ('Reversible password encryption is enabled at the domain policy level.' + $fgppNote)
            }
            if ([int]$pol.PasswordHistoryCount -lt [int]$Config.AuditThresholds.MinPasswordHistory) {
                & $addFinding -FindingID 'PWD-07' -TargetIdentity $polTarget -Module 'C' `
                    -IssueDescription ("PasswordHistoryCount is $($pol.PasswordHistoryCount); minimum required is $($Config.AuditThresholds.MinPasswordHistory)." + $fgppNote)
            }
            $maxAge = [TimeSpan]$pol.MaxPasswordAge
            if ($maxAge.Ticks -le 0 -or $maxAge -eq [TimeSpan]::MaxValue -or $maxAge.TotalDays -gt [int]$Config.AuditThresholds.MaxPasswordAgeDays) {
                & $addFinding -FindingID 'PWD-08' -TargetIdentity $polTarget -Module 'C' `
                    -IssueDescription ("MaxPasswordAge is $($maxAge.TotalDays) days (threshold: $($Config.AuditThresholds.MaxPasswordAgeDays) days)." + $fgppNote)
            }
        }

        $now = Get-Date
        foreach ($u in $enabledUsers) {
            $uac    = [int]$u.userAccountControl
            $pwdSet = ConvertFrom-SentinelFileTime -Value $u.pwdLastSet
            $pwdAge = if ($null -ne $pwdSet) { [int][Math]::Floor(($now - $pwdSet).TotalDays) } else { 0 }
            $isSvc  = Test-IsServiceOrKioskAccount -UserObj $u
            $isPriv = $privilegedMap.ContainsKey([string]$u.DistinguishedName) -or ([int]$u.adminCount -eq 1)

            if (($uac -band 0x10000) -ne 0) {
                & $addFinding -FindingID 'PWD-01' -TargetIdentity $u.sAMAccountName -Module 'C' `
                    -IssueDescription ('DONT_EXPIRE_PASSWORD (UAC 0x10000) is set; password last set {0} days ago ({1}).' -f $pwdAge, $(if ($isSvc) { 'Service/Kiosk Account' } else { 'Workforce Account' })) `
                    -RiskContext @{ IsServiceAccount = $isSvc; PasswordAgeDays = $pwdAge; IsPrivileged = $isPriv } `
                    -RemediationMeta @{ IsServiceAccount = $isSvc }
            }
            if (($uac -band 0x20) -ne 0) {
                $isKiosk = ($u.sAMAccountName -match 'kiosk') -or ($u.title -match 'Kiosk')
                & $addFinding -FindingID 'PWD-02' -TargetIdentity $u.sAMAccountName -Module 'C' `
                    -IssueDescription ('PASSWD_NOTREQD (UAC 0x20) is set; account permits blank passwords bypassing policy.') `
                    -RiskContext @{ IsKiosk = $isKiosk; IsPrivileged = $isPriv }
            }
            if (($uac -band 0x80) -ne 0) {
                & $addFinding -FindingID 'PWD-06' -TargetIdentity $u.sAMAccountName -Module 'C' `
                    -IssueDescription ('ENCRYPTED_TEXT_PWD_ALLOWED (UAC 0x80) is set on account.') `
                    -RiskContext @{ IsPrivileged = $isPriv }
            }
        }
        $swC.Stop()
        $cStatus = 'Completed'
        $cDetail = ''
        if ($null -eq $pol) {
            $cStatus = 'Partial'
            $cDetail = 'Default domain password policy unavailable; only per-account flags were checked'
        }
        $moduleStatus['C'] = [pscustomobject]@{ Name = 'Credential Hygiene & Policy'; Status = $cStatus; Detail = $cDetail; Findings = ($findings.Count - $cBefore); ElapsedSeconds = [Math]::Round($swC.Elapsed.TotalSeconds, 3) }
    }
    catch {
        $swC.Stop()
        $moduleStatus['C'] = [pscustomobject]@{ Name = 'Credential Hygiene & Policy'; Status = 'Failed'; Detail = $_.Exception.Message; Findings = 0; ElapsedSeconds = [Math]::Round($swC.Elapsed.TotalSeconds, 3) }
    }

    # Module D: Kerberos Attack Surface (Context-Aware SPN & Encryption Evaluation)
    $swD = [System.Diagnostics.Stopwatch]::StartNew()
    $dBefore = $findings.Count
    try {
        $now = Get-Date
        foreach ($u in $enabledUsers) {
            if ($u.sAMAccountName -eq 'krbtgt') { continue }
            $spns = @($u.servicePrincipalName | Where-Object { $_ })
            $isPriv = $privilegedMap.ContainsKey([string]$u.DistinguishedName) -or ([int]$u.adminCount -eq 1)

            if ($spns.Count -gt 0) {
                $enc = [int]$(if ($null -ne $u.'msDS-SupportedEncryptionTypes') { $u.'msDS-SupportedEncryptionTypes' } else { 0 })
                $allowsRc4 = ($enc -eq 0) -or (($enc -band 0x4) -ne 0)
                $aesOnly   = ($enc -gt 0) -and (($enc -band 0x4) -eq 0) -and (($enc -band 0x18) -ne 0)
                $pwdSet    = ConvertFrom-SentinelFileTime -Value $u.pwdLastSet
                $pwdAge    = if ($null -ne $pwdSet) { [int][Math]::Floor(($now - $pwdSet).TotalDays) } else { 999 }
                $inPu      = @($Snapshot.ProtectedUserDNs) -contains [string]$u.DistinguishedName
                $isEmr     = ($u.sAMAccountName -match 'emr') -or (($spns -join ',') -match 'emr')

                $encLabel = if ($enc -eq 0) { 'Unset (defaults to RC4-HMAC 0x17 fallback)' } elseif ($allowsRc4) { ('RC4 permitted (0x{0:X})' -f $enc) } else { ('AES-only enforced (0x{0:X})' -f $enc) }
                $desc = ('User account exposes SPN(s) [{0}]. Encryption: {1}; Password age: {2} days; Privileged: {3}; Protected Users: {4}.' -f `
                    ($spns -join ', '), $encLabel, $pwdAge, $isPriv, $inPu)

                & $addFinding -FindingID 'KERB-01' -TargetIdentity $u.sAMAccountName -IssueDescription $desc -Module 'D' `
                    -RiskContext @{
                        AllowsRC4        = $allowsRc4
                        AesOnly          = $aesOnly
                        PasswordAgeDays  = $pwdAge
                        IsPrivileged     = $isPriv
                        IsServiceAccount = $true
                        IsClinicalEMR    = $isEmr
                    } `
                    -RemediationMeta @{
                        SafeAction       = 'EnforceAesEncryptionAndRotatePassword'
                        SPNs             = $spns
                        AesOnly          = $aesOnly
                        IsServiceAccount = $true
                    }
            }

            if (([int]$u.userAccountControl -band 0x400000) -ne 0) {
                & $addFinding -FindingID 'KERB-02' -TargetIdentity $u.sAMAccountName -Module 'D' `
                    -IssueDescription 'Kerberos Pre-Authentication is disabled (DONT_REQ_PREAUTH / UAC 0x400000); vulnerable to offline AS-REP Roasting.' `
                    -RiskContext @{ IsPrivileged = $isPriv }
            }
        }
        $swD.Stop()
        $moduleStatus['D'] = [pscustomobject]@{ Name = 'Kerberos Attack Surface'; Status = 'Completed'; Detail = ''; Findings = ($findings.Count - $dBefore); ElapsedSeconds = [Math]::Round($swD.Elapsed.TotalSeconds, 3) }
    }
    catch {
        $swD.Stop()
        $moduleStatus['D'] = [pscustomobject]@{ Name = 'Kerberos Attack Surface'; Status = 'Failed'; Detail = $_.Exception.Message; Findings = 0; ElapsedSeconds = [Math]::Round($swD.Elapsed.TotalSeconds, 3) }
    }

    # Module E: Workforce Compliance Reconciliation (Single-Pass O(1) Lookup)
    $swE = [System.Diagnostics.Stopwatch]::StartNew()
    $eBefore = $findings.Count
    $workforceAudited = 0
    try {
        if (-not $hrExists -or $hrRows.Count -eq 0) {
            $swE.Stop()
            $moduleStatus['E'] = [pscustomobject]@{ Name = 'Workforce Compliance Reconciliation'; Status = 'Skipped'; Detail = 'HR ledger missing or empty'; Findings = 0; ElapsedSeconds = [Math]::Round($swE.Elapsed.TotalSeconds, 3) }
        }
        else {
            # Pre-index all AD users by Sam, UPN, and mail for O(1) reverse lookup
            $adBySam   = @{}
            $adByEmail = @{}
            foreach ($u in $allUsers) {
                if ($u.sAMAccountName)    { $adBySam[[string]$u.sAMAccountName] = $u }
                if ($u.userPrincipalName) { $adByEmail[[string]$u.userPrincipalName] = $u }
                if ($u.mail)              { $adByEmail[[string]$u.mail] = $u }
            }

            $matchedHrIndices = New-Object -TypeName 'System.Collections.Generic.HashSet[int]'
            $now = Get-Date
            $validDays = [int]$Config.AuditThresholds.TrainingValidityDays

            foreach ($u in $enabledUsers) {
                $idx = $null
                if ($hrBySam.ContainsKey([string]$u.sAMAccountName)) { $idx = $hrBySam[[string]$u.sAMAccountName] }
                elseif ($u.userPrincipalName -and $hrByEmail.ContainsKey([string]$u.userPrincipalName)) { $idx = $hrByEmail[[string]$u.userPrincipalName] }
                elseif ($u.mail -and $hrByEmail.ContainsKey([string]$u.mail)) { $idx = $hrByEmail[[string]$u.mail] }

                $isPriv = $privilegedMap.ContainsKey([string]$u.DistinguishedName) -or ([int]$u.adminCount -eq 1)

                # Offboarding check (any OU): HR marks the person separated but the account is enabled.
                if ($null -ne $idx) {
                    $hrRow = $hrRows[$idx]
                    if (([string]$hrRow.EmploymentStatus).Trim() -match '^(Terminated|Separated|Offboarded|Inactive)$') {
                        [void]$matchedHrIndices.Add([int]$idx)
                        $sepDate    = ConvertTo-SentinelDate -Value ([string]$hrRow.TerminationDate)
                        $lastSeen   = ConvertFrom-SentinelFileTime -Value $u.lastLogonTimestamp
                        $logonAfter = ($null -ne $sepDate) -and ($null -ne $lastSeen) -and ($lastSeen -gt $sepDate)
                        $sepText    = if ($null -ne $sepDate) { $sepDate.ToString('yyyy-MM-dd') } else { 'not recorded' }
                        $seenText   = if ($null -ne $lastSeen) { $lastSeen.ToString('yyyy-MM-dd') } else { 'never / unknown' }
                        $desc = ("HR ledger marks '{0}' as {1} (separation date: {2}) but the directory account is still enabled. Last recorded sign-in: {3}." -f `
                            $u.sAMAccountName, ([string]$hrRow.EmploymentStatus).Trim(), $sepText, $seenText)
                        if ($logonAfter) { $desc += ' A sign-in was recorded AFTER the separation date.' }
                        & $addFinding -FindingID 'IAM-04' -TargetIdentity $u.sAMAccountName -IssueDescription $desc -Module 'E' `
                            -RiskContext @{ LogonAfterSeparation = $logonAfter; SeparationDateUnknown = ($null -eq $sepDate); IsPrivileged = $isPriv } `
                            -RemediationMeta @{ Action = 'OffboardingReview'; SeparationDate = $sepText; LastLogon = $seenText; LogonAfterSeparation = $logonAfter }
                        continue
                    }
                }

                $inWorkforceOu = $false
                foreach ($ouName in $Config.Scoping.WorkforceOUs) {
                    if ($u.DistinguishedName -match ('OU={0}\b' -f [Regex]::Escape($ouName))) {
                        $inWorkforceOu = $true; break
                    }
                }
                if (-not $inWorkforceOu) { continue }
                $workforceAudited++

                if ($null -eq $idx) {
                    & $addFinding -FindingID 'TRN-02' -TargetIdentity $u.sAMAccountName -Module 'E' `
                        -IssueDescription ("Enabled workforce member in '$($u.department)' ($($u.title)) has no record in HR_Training_Ledger.csv.") `
                        -RiskContext @{ IsPrivileged = $isPriv; Role = [string]$u.title } `
                        -RemediationMeta @{ Department = [string]$u.department; Role = [string]$u.title; Email = [string]$u.userPrincipalName; Action = 'EnrollOnboardingCourse' }
                    continue
                }

                [void]$matchedHrIndices.Add([int]$idx)
                $row = $hrRows[$idx]
                $completed = ConvertTo-SentinelDate -Value ([string]$row.LastTrainingCompletedDate)

                if ($null -eq $completed -or $completed -gt $now) {
                    & $addFinding -FindingID 'TRN-02' -TargetIdentity $u.sAMAccountName -Module 'E' `
                        -IssueDescription ("HR record exists for '$($u.sAMAccountName)', but LastTrainingCompletedDate '$($row.LastTrainingCompletedDate)' is missing or invalid.") `
                        -RiskContext @{ IsPrivileged = $isPriv; Role = [string]$row.Role } `
                        -RemediationMeta @{ Department = [string]$row.Department; Role = [string]$row.Role; Email = [string]$row.EmployeeEmail; Action = 'EnrollOnboardingCourse' }
                    continue
                }

                $ageDays = [int][Math]::Floor(($now - $completed).TotalDays)
                if ($ageDays -gt $validDays) {
                    $overdueBy = $ageDays - $validDays
                    & $addFinding -FindingID 'TRN-01' -TargetIdentity $u.sAMAccountName -Module 'E' `
                        -IssueDescription ("Security awareness training completed {0:yyyy-MM-dd} ({1} days ago; overdue by {2} days). Dept: {3}; Role: {4}." -f $completed, $ageDays, $overdueBy, $row.Department, $row.Role) `
                        -RiskContext @{ OverdueByDays = $overdueBy; Role = [string]$row.Role; IsPrivileged = $isPriv } `
                        -RemediationMeta @{ Department = [string]$row.Department; Role = [string]$row.Role; Email = [string]$row.EmployeeEmail; OverdueDays = $overdueBy; Action = 'SendRefresherReminder' }
                }
            }

            # Reverse reconciliation (HR -> AD) using our in-memory hashtable
            for ($i = 0; $i -lt $hrRows.Count; $i++) {
                if ($matchedHrIndices.Contains($i)) { continue }
                $row = $hrRows[$i]
                # A separated person with no directory account is the expected end state, not a finding.
                if (([string]$row.EmploymentStatus).Trim() -match '^(Terminated|Separated|Offboarded|Inactive)$') { continue }
                $sam = ([string]$row.SamAccountName).Trim()
                $em  = ([string]$row.EmployeeEmail).Trim()
                $lbl = if ($sam) { $sam } elseif ($em) { $em } else { "HR_Row_$($i+2)" }

                $adUser = $null
                if ($sam -and $adBySam.ContainsKey($sam)) { $adUser = $adBySam[$sam] }
                elseif ($em -and $adByEmail.ContainsKey($em)) { $adUser = $adByEmail[$em] }

                if ($null -eq $adUser) {
                    & $addFinding -FindingID 'TRN-03' -TargetIdentity $lbl -Module 'E' `
                        -IssueDescription ("HR training record (Dept: $($row.Department); Role: $($row.Role)) has no matching Active Directory account.") `
                        -RiskContext @{ Role = [string]$row.Role }
                }
            }

            $swE.Stop()
            $moduleStatus['E'] = [pscustomobject]@{ Name = 'Workforce Compliance Reconciliation'; Status = 'Completed'; Detail = ''; Findings = ($findings.Count - $eBefore); ElapsedSeconds = [Math]::Round($swE.Elapsed.TotalSeconds, 3) }
        }
    }
    catch {
        $swE.Stop()
        $moduleStatus['E'] = [pscustomobject]@{ Name = 'Workforce Compliance Reconciliation'; Status = 'Failed'; Detail = $_.Exception.Message; Findings = 0; ElapsedSeconds = [Math]::Round($swE.Elapsed.TotalSeconds, 3) }
    }

    # Dual Scoring Calculation:
    # 1. Legacy Compliance Score (100 - Severity Penalties)
    $legacyPenalty = 0
    foreach ($f in $findings) {
        $legacyPenalty += [int]$script:LegacySeverityPenalty[$f.Severity]
    }
    $provisionalScore = [int][Math]::Max(0, [Math]::Min(100, 100 - $legacyPenalty))

    # Coverage gate: a score is only meaningful when every module actually ran over real data.
    #   Incomplete -> a module failed or the snapshot holds no identities: NO score, grade INCOMPLETE.
    #   Partial    -> a module was skipped or ran with reduced inputs: score shown as provisional.
    $coverageNotes = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $failedMods  = @($moduleStatus.Keys | Where-Object { $moduleStatus[$_].Status -eq 'Failed' })
    $reducedMods = @($moduleStatus.Keys | Where-Object { $moduleStatus[$_].Status -in @('Skipped', 'Partial') })
    foreach ($k in $failedMods)  { $coverageNotes.Add(('Module {0} ({1}) failed: {2}' -f $k, $moduleStatus[$k].Name, $moduleStatus[$k].Detail)) }
    foreach ($k in $reducedMods) { $coverageNotes.Add(('Module {0} ({1}) {2}: {3}' -f $k, $moduleStatus[$k].Name, $moduleStatus[$k].Status.ToLower(), $moduleStatus[$k].Detail)) }
    if ($allUsers.Count -eq 0) { $coverageNotes.Add('Snapshot contains no identities; nothing was audited.') }

    $coverageStatus = 'Complete'
    if ($failedMods.Count -gt 0 -or $allUsers.Count -eq 0) { $coverageStatus = 'Incomplete' }
    elseif ($reducedMods.Count -gt 0) { $coverageStatus = 'Partial' }

    $legacyScore = $provisionalScore
    $legacyGrade = Get-SentinelLegacyGrade -Score $provisionalScore
    if ($coverageStatus -eq 'Incomplete') {
        $legacyScore = $null
        $legacyGrade = 'INCOMPLETE'
    }

    # Identity inventory for the application layer (no secrets; directory metadata only)
    $identityInventory = @($allUsers | ForEach-Object {
        $invUser = $_
        $invDn   = [string]$invUser.DistinguishedName
        $invPriv = $privilegedMap.ContainsKey($invDn) -or ([int]$invUser.adminCount -eq 1)
        $invType = 'Workforce'
        if (Test-IsServiceOrKioskAccount -UserObj $invUser) {
            $invType = if ($invUser.sAMAccountName -match 'kiosk') { 'Kiosk' } else { 'Service' }
        }
        elseif ($invPriv) { $invType = 'Administrator' }
        $invHr = 'Unknown'
        if ($hrExists) {
            $invHr = 'Not in HR records'
            if ($hrBySam.ContainsKey([string]$invUser.sAMAccountName)) {
                $invHrRow = $hrRows[$hrBySam[[string]$invUser.sAMAccountName]]
                $invHr = if (([string]$invHrRow.EmploymentStatus).Trim() -match '^(Terminated|Separated|Offboarded|Inactive)$') { 'Separated' } else { 'Active' }
            }
        }
        $invLogon = ConvertFrom-SentinelFileTime -Value $invUser.lastLogonTimestamp
        $invPwd   = ConvertFrom-SentinelFileTime -Value $invUser.pwdLastSet
        $invMade  = ConvertFrom-SentinelFileTime -Value $invUser.whenCreated
        [pscustomobject]@{
            SamAccountName  = [string]$invUser.sAMAccountName
            DisplayName     = [string]$invUser.displayName
            Title           = [string]$invUser.title
            Department      = [string]$invUser.department
            Email           = if ($invUser.userPrincipalName) { [string]$invUser.userPrincipalName } else { [string]$invUser.mail }
            Enabled         = [bool]$invUser.Enabled
            AccountType     = $invType
            Privileged      = [bool]$invPriv
            HRStatus        = $invHr
            LastLogon       = if ($null -ne $invLogon) { $invLogon.ToString('yyyy-MM-dd') } else { $null }
            PasswordLastSet = if ($null -ne $invPwd)   { $invPwd.ToString('yyyy-MM-dd') }   else { $null }
            Created         = if ($null -ne $invMade)  { $invMade.ToString('yyyy-MM-dd') }  else { $null }
            Groups          = [string[]]@($invUser.memberOf | ForEach-Object { (([string]$_ -split '(?<!\\),')[0]) -replace '^CN=', '' })
        }
    })

    # 2. Contextual 5x5 Risk Metrics
    $maxRiskScore = 0
    $avgRiskScore = 0.0
    if ($findings.Count -gt 0) {
        $maxRiskScore = [int]($findings | Measure-Object -Property RiskScore -Maximum).Maximum
        $avgRiskScore = [Math]::Round(($findings | Measure-Object -Property RiskScore -Average).Average, 2)
    }

    $sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $sortedFindings = @($findings | Sort-Object @{ Expression = { $sevRank[$_.Severity] } }, @{ Expression = { -$_.RiskScore } }, FindingID, TargetIdentity)

    return [pscustomobject]@{
        Timestamp                = $auditTimestamp
        Domain                   = $Snapshot.DomainDNSRoot
        DomainController         = $Snapshot.Server
        TotalUsers               = $allUsers.Count
        EnabledUsers             = $enabledUsers.Count
        PrivilegedPrincipalCount = $privilegedMap.Count
        WorkforceAudited         = $workforceAudited
        IsSynthetic              = [bool]$Snapshot.IsSynthetic
        LegacyScore              = $legacyScore
        LegacyGrade              = $legacyGrade
        LegacyPenalty            = $legacyPenalty
        ProvisionalScore         = $provisionalScore
        CoverageStatus           = $coverageStatus
        ScoreReliable            = ($coverageStatus -eq 'Complete')
        CoverageNotes            = $coverageNotes.ToArray()
        MaxRiskScore             = $maxRiskScore
        AverageRiskScore         = $avgRiskScore
        ModuleStatus             = $moduleStatus
        Findings                 = $sortedFindings
        IdentityInventory        = $identityInventory
    }
}

#endregion

#region ---------------------------------------------------------------- Fail-Closed Disaster Recovery Safety Gate

function Test-SentinelBackupSafetyGate {
    <#
    .SYNOPSIS
        Fail-closed Disaster Recovery Safety Gate for AD-Sentinel 2.0.
    .DESCRIPTION
        Evaluates Windows Server Backup metadata and reports three distinct states:
          1. BackupDetected   - Whether any backup record with a valid timestamp exists.
          2. MetadataSuitable - Whether the latest backup has explicit terminal completion
                                health evidence, is within MaxBackupAgeHours, and explicitly
                                includes SystemState or ActiveDirectory.
          3. RecoveryVerified - Always $false unless verified out-of-band; passing
                                -ConfirmRecoveryVerified or having catalog metadata does not
                                prove a successful Active Directory restore test.
        Because live Active Directory remediation is disabled in this development baseline,
        Allowed is strictly $false and Status is strictly 'BLOCKED' across all code paths.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Config,

        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$SimulatedBackupSets,

        [Parameter(Mandatory = $false)]
        [switch]$SimulateCommandMissing,

        [Parameter(Mandatory = $false)]
        [switch]$ConfirmRecoveryVerified
    )

    $now       = Get-Date
    $maxHours  = [double]$Config.DisasterRecoveryGate.MaxBackupAgeHours
    $requireAD = [bool]$Config.DisasterRecoveryGate.RequireSystemStateOrAD
    $isSim     = $PSBoundParameters.ContainsKey('SimulatedBackupSets') -or [bool]$SimulateCommandMissing

    $result = [ordered]@{
        Timestamp             = $now.ToString("yyyy-MM-dd'T'HH:mm:sszzz")
        Allowed               = $false
        Status                = 'BLOCKED'
        ReasonCode            = 'UNKNOWN'
        Message               = 'Safety Gate initialized in fail-closed state.'
        BackupDetected        = $false
        MetadataSuitable      = $false
        RecoveryVerified      = $false
        RecoveryReadiness     = 'NONE'
        IsSimulated           = $isSim
        ConfirmSwitchSupplied = [bool]$ConfirmRecoveryVerified
        BackupTime            = $null
        BackupAgeHours        = $null
        SystemStateIncluded   = $false
        BackupTarget          = $null
    }

    try {
        $backupSets = $null

        if ($SimulateCommandMissing) {
            $result.ReasonCode        = 'WB_TOOLING_MISSING'
            $result.RecoveryReadiness = 'TOOLING_UNAVAILABLE'
            $result.Message           = 'SAFETY GATE: BLOCKED - Get-WBBackupSet cmdlet unavailable (simulated missing tooling). Install Windows-Server-Backup feature.'
            return [pscustomobject]$result
        }
        elseif ($PSBoundParameters.ContainsKey('SimulatedBackupSets')) {
            $backupSets = $SimulatedBackupSets
        }
        else {
            $wbCmd = Get-Command -Name 'Get-WBBackupSet' -ErrorAction SilentlyContinue
            if ($null -eq $wbCmd) {
                $result.ReasonCode        = 'WB_TOOLING_MISSING'
                $result.RecoveryReadiness = 'TOOLING_UNAVAILABLE'
                $result.Message           = 'SAFETY GATE: BLOCKED - Get-WBBackupSet cmdlet unavailable. Install Windows-Server-Backup feature.'
                return [pscustomobject]$result
            }
            $backupSets = @(Get-WBBackupSet -ErrorAction Stop)
        }

        if ($null -eq $backupSets -or @($backupSets).Count -eq 0) {
            $result.ReasonCode        = 'NO_BACKUP_FOUND'
            $result.RecoveryReadiness = 'NONE'
            $result.Message           = 'SAFETY GATE: BLOCKED - No Windows Server backup sets found. Remediation prohibited.'
            return [pscustomobject]$result
        }

        # Filter for backup records containing a valid, parseable BackupTime property
        $validTimedSets = New-Object -TypeName 'System.Collections.Generic.List[object]'
        foreach ($bs in @($backupSets)) {
            if ($null -eq $bs) {
                continue
            }
            $timeProp = $bs.PSObject.Properties['BackupTime']
            if ($null -eq $timeProp -or $null -eq $timeProp.Value) {
                continue
            }
            $parsedTime = [DateTime]::MinValue
            if ($timeProp.Value -is [DateTime]) {
                $parsedTime = [DateTime]$timeProp.Value
            }
            elseif (-not [DateTime]::TryParse([string]$timeProp.Value, [ref]$parsedTime)) {
                continue
            }
            if ($parsedTime -gt [DateTime]::MinValue) {
                $validTimedSets.Add($bs)
            }
        }

        if ($validTimedSets.Count -eq 0) {
            $result.ReasonCode        = 'BACKUP_METADATA_INVALID'
            $result.RecoveryReadiness = 'INVALID_METADATA'
            $result.Message           = 'SAFETY GATE: BLOCKED - Backup records lack a valid BackupTime timestamp.'
            return [pscustomobject]$result
        }

        $latest = @($validTimedSets | Sort-Object -Property { [DateTime]$_.BackupTime } -Descending)[0]
        $bTime  = [DateTime]$latest.BackupTime
        $ageHrs = [Math]::Round(($now - $bTime).TotalHours, 2)

        $result.BackupDetected = $true
        $result.BackupTime     = $bTime.ToString("yyyy-MM-dd'T'HH:mm:sszzz")
        $result.BackupAgeHours = $ageHrs

        $targetProp = $latest.PSObject.Properties['BackupTarget']
        if ($null -ne $targetProp -and $null -ne $targetProp.Value) {
            $result.BackupTarget = [string]$targetProp.Value
        }

        # Reject future timestamps caused by clock skew or malformed metadata
        if ($ageHrs -lt -0.25) {
            $result.ReasonCode        = 'BACKUP_TIMESTAMP_FUTURE'
            $result.RecoveryReadiness = 'INVALID_TIMESTAMP'
            $result.Message           = ('SAFETY GATE: BLOCKED - Backup timestamp ({0:yyyy-MM-dd HH:mm}) is in the future ({1}h).' -f $bTime, $ageHrs)
            return [pscustomobject]$result
        }

        # Evaluate backup completion health using a fail-closed allowlist.
        # Documented Microsoft.Windows.ServerBackup.Commands.WBBackupSet objects natively
        # expose BackupTime, BackupTarget, RecoverableItems, Volume, Application, VersionId, and
        # SnapshotId, but do NOT natively expose job completion state (which resides on WBJob).
        # Missing health metadata is therefore treated as unverified ($isHealthy = $false).
        $isHealthy            = $false
        $hasExplicitFailure   = $false
        $hasPositiveState     = $false
        $observedStateStrings = New-Object -TypeName 'System.Collections.Generic.List[string]'

        $validProp = $latest.PSObject.Properties['IsValid']
        if ($null -ne $validProp) {
            if ($null -eq $validProp.Value -or ($validProp.Value -isnot [bool]) -or ($validProp.Value -eq $false)) {
                $hasExplicitFailure = $true
            }
        }

        $hrProp = $latest.PSObject.Properties['HResult']
        if ($null -ne $hrProp) {
            $hrVal = 0
            if ($null -eq $hrProp.Value -or (-not [int]::TryParse([string]$hrProp.Value, [ref]$hrVal)) -or ($hrVal -ne 0)) {
                $hasExplicitFailure = $true
            }
        }

        $errProp = $latest.PSObject.Properties['LastError']
        if ($null -ne $errProp) {
            $errVal = 0
            if ($null -eq $errProp.Value -or (-not [int]::TryParse([string]$errProp.Value, [ref]$errVal)) -or ($errVal -ne 0)) {
                $hasExplicitFailure = $true
            }
        }

        foreach ($stateField in @('BackupState', 'Status', 'JobState')) {
            $sp = $latest.PSObject.Properties[$stateField]
            if ($null -ne $sp) {
                $stateText = if ($null -ne $sp.Value) { ([string]$sp.Value).Trim() } else { '' }
                $displayVal = if ($stateText.Length -gt 0) { $stateText } else { '<empty>' }
                $observedStateStrings.Add(('{0}={1}' -f $stateField, $displayVal))

                if ($stateText -match '^(Succeeded|Success|Completed)$') {
                    $hasPositiveState = $true
                }
                else {
                    $hasExplicitFailure = $true
                }
            }
        }

        $isHealthy = ($hasPositiveState -and (-not $hasExplicitFailure))

        if ($hasExplicitFailure) {
            $stateSummary = if ($observedStateStrings.Count -gt 0) {
                ($observedStateStrings -join ', ')
            }
            else {
                'IsValid/HResult/LastError failure indicator set'
            }
            $result.ReasonCode        = 'BACKUP_FAILED_OR_INCOMPLETE'
            $result.RecoveryReadiness = 'UNHEALTHY_BACKUP'
            $result.Message           = ('SAFETY GATE: BLOCKED - Latest backup set reports a failed, incomplete, running, or unrecognized status ({0}).' -f $stateSummary)
            return [pscustomobject]$result
        }

        if (-not $isHealthy) {
            $result.ReasonCode        = 'BACKUP_HEALTH_UNVERIFIED'
            $result.RecoveryReadiness = 'HEALTH_UNVERIFIED'
            $result.Message           = 'SAFETY GATE: BLOCKED - Backup record lacks explicit completion health evidence (missing verified job status).'
            return [pscustomobject]$result
        }

        # Evaluate SystemState / Active Directory recovery capability.
        # NEVER treat a C: volume backup alone as evidence of recoverable Active Directory System State.
        $hasSystemState = $false
        $recItemsProp = $latest.PSObject.Properties['RecoverableItems']
        if ($null -ne $recItemsProp -and $null -ne $recItemsProp.Value) {
            foreach ($item in @($recItemsProp.Value)) {
                $itemText = ([string]$item).Trim()
                if ($itemText -match '^(SystemState|System State|ActiveDirectory|Active Directory)$') {
                    $hasSystemState = $true
                    break
                }
            }
        }
        if (-not $hasSystemState) {
            $appProp = $latest.PSObject.Properties['Application']
            if ($null -ne $appProp -and $null -ne $appProp.Value) {
                foreach ($app in @($appProp.Value)) {
                    $appText = ([string]$app).Trim()
                    if ($appText -match '^(SystemState|System State|ActiveDirectory|Active Directory)$') {
                        $hasSystemState = $true
                        break
                    }
                }
            }
        }
        $result.SystemStateIncluded = $hasSystemState

        if ($ageHrs -gt $maxHours) {
            $result.ReasonCode        = 'BACKUP_STALE'
            $result.RecoveryReadiness = 'STALE_BACKUP'
            $result.Message           = ('SAFETY GATE: BLOCKED - Latest backup is stale ({0} hours old; max allowed is {1} hours). Remediation prohibited.' -f $ageHrs, $maxHours)
            return [pscustomobject]$result
        }

        if ($requireAD -and -not $hasSystemState) {
            $result.ReasonCode        = 'BACKUP_UNSUITABLE_NO_SYSTEMSTATE'
            $result.RecoveryReadiness = 'UNSUITABLE_VOLUME_ONLY'
            $result.Message           = 'SAFETY GATE: BLOCKED - Backup set does not explicitly include SystemState or Active Directory recovery components (C: volume backup alone is insufficient).'
            return [pscustomobject]$result
        }

        # Backup record is recent, healthy, and includes SystemState/AD metadata
        $result.MetadataSuitable = $true

        if ($isSim) {
            $result.Allowed           = $false
            $result.Status            = 'BLOCKED'
            $result.ReasonCode        = 'SIMULATED_BACKUP_BLOCKED'
            $result.RecoveryReadiness = 'SIMULATED_METADATA_ONLY'
            $result.Message           = ('SAFETY GATE: BLOCKED - Simulated SystemState backup metadata ({0}h old) is valid for testing only and cannot authorize live Active Directory changes.' -f $ageHrs)
            return [pscustomobject]$result
        }

        # Real backup metadata is suitable, but catalog presence and CLI switches do not prove a tested restore,
        # and live remediation is disabled in this development baseline.
        $result.Allowed           = $false
        $result.Status            = 'BLOCKED'
        $result.ReasonCode        = 'BACKUP_METADATA_PRESENT_RECOVERY_UNVERIFIED'
        $result.RecoveryReadiness = 'METADATA_SUITABLE_RESTORE_UNVERIFIED'
        $result.Message           = ('SAFETY GATE: BLOCKED - Recent SystemState/AD backup metadata detected ({0:yyyy-MM-dd HH:mm}, {1}h old), but backup metadata and switches do not prove verified restore readiness; live AD remediation remains disabled.' -f $bTime, $ageHrs)
        return [pscustomobject]$result
    }
    catch {
        $result.Allowed           = $false
        $result.Status            = 'BLOCKED'
        $result.ReasonCode        = 'GATE_EXCEPTION'
        $result.RecoveryReadiness = 'ERROR'
        $result.Message           = ('SAFETY GATE: BLOCKED - Verification error: {0}' -f $_.Exception.Message)
        return [pscustomobject]$result
    }
    finally {
        $logPath = $Config.DisasterRecoveryGate.GateAuditLogPath
        if (-not [string]::IsNullOrWhiteSpace($logPath)) {
            try {
                $logDir = Split-Path -Parent $logPath
                if (-not [string]::IsNullOrWhiteSpace($logDir) -and -not (Test-Path -LiteralPath $logDir -PathType Container)) {
                    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
                }
                $jsonLine = ([pscustomobject]$result | ConvertTo-Json -Compress)
                Add-Content -LiteralPath $logPath -Value $jsonLine -Encoding UTF8
            }
            catch {
                Write-Verbose "Unable to append to SafetyGate_Audit.jsonl: $($_.Exception.Message)"
            }
        }
    }
}

#endregion

#region ---------------------------------------------------------------- Safe, Read-Only Remediation Preview Engine

function Invoke-SentinelRemediation {
    <#
    .SYNOPSIS
        Evaluates security findings and provides informative remediation preview actions.
    .DESCRIPTION
        Maintains complete compatibility with Invoke-SentinelAssessment.ps1 (-DryRun).
        Safety Guarantee: For the current development version, all actual Active Directory
        modifications are disabled. Remediation outputs informative read-only previews
        without invoking any AD-changing cmdlets.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Config,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Findings,

        [Parameter(Mandatory = $false)]
        [string[]]$FindingIDFilter,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [switch]$ApproveRemediation,

        [Parameter(Mandatory = $false)]
        [switch]$ConfirmRecoveryVerified,

        [Parameter(Mandatory = $false)]
        [switch]$ApproveKerberosEncryptionChange,

        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$SimulatedBackupSets
    )

    $hasSimulatedParam = $PSBoundParameters.ContainsKey('SimulatedBackupSets')

    $gateParams = @{
        Config = $Config
    }
    if ($hasSimulatedParam) {
        $gateParams['SimulatedBackupSets'] = $SimulatedBackupSets
    }
    if ($ConfirmRecoveryVerified) {
        $gateParams['ConfirmRecoveryVerified'] = $true
    }

    $gate = Test-SentinelBackupSafetyGate @gateParams
    $actions = New-Object -TypeName 'System.Collections.Generic.List[object]'

    foreach ($f in @($Findings)) {
        if ($null -eq $f) {
            continue
        }
        if ($FindingIDFilter -and ($FindingIDFilter -notcontains $f.FindingID)) {
            continue
        }

        $target      = [string]$f.TargetIdentity
        $fId         = [string]$f.FindingID
        $plannedCmd  = ''
        $statusLabel = 'REMEDIATION_QUEUED_READ_ONLY'

        $isServiceTarget = $false
        if ($null -ne $f.PSObject.Properties['RemediationMeta'] -and $f.RemediationMeta -is [hashtable]) {
            if ([bool]$f.RemediationMeta['IsServiceAccount']) {
                $isServiceTarget = $true
            }
        }
        if ($target -match '^(svc_|svc-|s_|kiosk_)') {
            $isServiceTarget = $true
        }

        switch ($fId) {
            { $_ -in @('IAM-01', 'IAM-02', 'IAM-03', 'IAM-04') } {
                if ($isServiceTarget) {
                    $plannedCmd = "GOVERNANCE REVIEW: Service/kiosk account '$target' flagged for manual review; automated disable suppressed."
                    $statusLabel = 'GOVERNANCE_QUEUE'
                }
                else {
                    $plannedCmd = "Disable-ADAccount -Identity '$target' (Read-Only Preview - AD changes disabled in development mode)"
                }
            }
            'PRV-01' {
                $groups = @()
                if ($null -ne $f.PSObject.Properties['RemediationMeta'] -and $f.RemediationMeta -is [hashtable] -and $f.RemediationMeta['GrantingGroups']) {
                    $groups = @($f.RemediationMeta['GrantingGroups'])
                }
                else {
                    $groups = @('Domain Admins')
                }
                $plannedCmd = ("Remove-ADGroupMember -Identity '{0}' -Members '{1}' (Read-Only Preview)" -f ($groups -join ','), $target)
            }
            'PWD-01' {
                if ($isServiceTarget) {
                    $plannedCmd = "GOVERNANCE REVIEW: Skipped automated password expiration on service account '$target'; plan gMSA or scheduled rotation."
                    $statusLabel = 'GOVERNANCE_QUEUE'
                }
                else {
                    $plannedCmd = "Set-ADUser -Identity '$target' -PasswordNeverExpires `$false (Read-Only Preview)"
                }
            }
            'PWD-02' {
                if ($isServiceTarget) {
                    $plannedCmd = "GOVERNANCE REVIEW: Kiosk/service account '$target' has PASSWD_NOTREQD; validate badge-tap SSO before clearing flag."
                    $statusLabel = 'GOVERNANCE_QUEUE'
                }
                else {
                    $plannedCmd = "Set-ADUser -Identity '$target' -PasswordNotRequired `$false (Read-Only Preview)"
                }
            }
            'KERB-01' {
                if ($ApproveKerberosEncryptionChange) {
                    $plannedCmd = "Set-ADUser -Identity '$target' -Replace @{'msDS-SupportedEncryptionTypes' = 24} (Read-Only Preview - AES-only enforced)"
                }
                else {
                    $plannedCmd = "COMPATIBILITY REVIEW REQUIRED: Do not strip SPN or force AES-only on '$target' without validating application support and rotating password."
                    $statusLabel = 'GOVERNANCE_QUEUE'
                }
            }
            'KERB-02' {
                if ($isServiceTarget) {
                    $plannedCmd = "GOVERNANCE REVIEW: Service account '$target' has pre-auth disabled; verify client Kerberos compatibility."
                    $statusLabel = 'GOVERNANCE_QUEUE'
                }
                else {
                    $plannedCmd = "Set-ADAccountControl -Identity '$target' -DoesNotRequirePreAuth `$false (Read-Only Preview)"
                }
            }
            default {
                $plannedCmd = "Manual / Workflow governance required for $fId on '$target'."
                $statusLabel = 'GOVERNANCE_QUEUE'
            }
        }

        if ($DryRun) {
            $statusLabel = 'DRY_RUN_PREVIEW'
        }

        $actions.Add([pscustomobject]@{
            Timestamp      = (Get-Date).ToString("yyyy-MM-dd'T'HH:mm:sszzz")
            FindingID      = $fId
            TargetIdentity = $target
            Status         = $statusLabel
            Detail         = $plannedCmd
        })
    }

    return [pscustomobject]@{
        SafetyGate = $gate
        Actions    = $actions
    }
}

#endregion

#region ---------------------------------------------------------------- Automated Email Notifications & Training Follow-up

function Update-SentinelTrainingWorkflow {
    <#
    .SYNOPSIS
        Maintains the persistent LMS training follow-up queue for TRN-01 / TRN-02 findings.
    .DESCRIPTION
        Assignment and due dates are set once and preserved across scans, so an assignment
        becomes Overdue instead of silently resetting. Reminder status reflects what the
        notification step actually did (delivered, preview only, or nothing sent).
        Assignments whose finding is no longer reported are closed, not deleted.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][pscustomobject]$Config,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Findings,
        [Parameter(Mandatory = $false)][AllowEmptyCollection()][AllowNull()][object[]]$NotificationResults,
        [Parameter(Mandatory = $false)][switch]$NoPersist
    )

    $today   = (Get-Date).Date
    $outPath = [string]$Config.Environment.TrainingAssignmentsPath

    $existing = @{}
    if (-not [string]::IsNullOrWhiteSpace($outPath) -and (Test-Path -LiteralPath $outPath -PathType Leaf)) {
        foreach ($row in @(Import-Csv -LiteralPath $outPath)) {
            $rowId = [string](Get-SentinelPropertyValue -InputObject $row -Name 'AssignmentID')
            if ($rowId) { $existing[$rowId] = $row }
        }
    }

    $deliveredTo = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    $previewTo   = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($n in @($NotificationResults)) {
        if ($null -eq $n) { continue }
        if ([string](Get-SentinelPropertyValue -InputObject $n -Name 'MessageType') -notlike 'Training_Reminder_*') { continue }
        $rcpt  = [string](Get-SentinelPropertyValue -InputObject $n -Name 'Recipient')
        $state = [string](Get-SentinelPropertyValue -InputObject $n -Name 'Status')
        if (-not $rcpt) { continue }
        if ($state -eq 'DELIVERED') { [void]$deliveredTo.Add($rcpt) }
        elseif ($state -eq 'PREVIEW_ONLY') { [void]$previewTo.Add($rcpt) }
    }

    $trnFindings = @($Findings | Where-Object { $null -ne $_ -and $_.FindingID -in @('TRN-01', 'TRN-02') })
    $assignments = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $activeIds   = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($f in $trnFindings) {
        $meta   = Get-SentinelPropertyValue -InputObject $f -Name 'RemediationMeta'
        $course = if ($f.FindingID -eq 'TRN-01') { 'HIPAA-201: Annual Clinical Privacy & Security Refresher' } else { 'HIPAA-101: Mandatory New Workforce Security Onboarding' }
        $window = if ($f.FindingID -eq 'TRN-01') { 14 } else { 7 }
        $dept   = [string](Get-SentinelPropertyValue -InputObject $meta -Name 'Department')
        if (-not $dept) { $dept = 'Unassigned' }
        $email  = [string](Get-SentinelPropertyValue -InputObject $meta -Name 'Email')
        if (-not $email) { $email = ('{0}@{1}' -f $f.TargetIdentity, ([string]$Config.Environment.ExpectedDomain).ToLower()) }

        $assignmentId = ('LMS-{0}-{1}' -f $f.FindingID, $f.TargetIdentity)
        [void]$activeIds.Add($assignmentId)

        $assignedDate  = $today
        $dueDate       = $today.AddDays($window)
        $reminderCount = 0
        $lastReminder  = ''
        if ($existing.ContainsKey($assignmentId)) {
            $prev = $existing[$assignmentId]
            $prevClosed = [string](Get-SentinelPropertyValue -InputObject $prev -Name 'ClosedDate')
            if (-not $prevClosed) {
                $prevAssigned = ConvertTo-SentinelDate -Value ([string](Get-SentinelPropertyValue -InputObject $prev -Name 'AssignedDate'))
                $prevDue      = ConvertTo-SentinelDate -Value ([string](Get-SentinelPropertyValue -InputObject $prev -Name 'DueDate'))
                if ($null -ne $prevAssigned) { $assignedDate = $prevAssigned.Date }
                if ($null -ne $prevDue)      { $dueDate      = $prevDue.Date }
                $prevCount = 0
                if ([int]::TryParse([string](Get-SentinelPropertyValue -InputObject $prev -Name 'ReminderCount'), [ref]$prevCount)) { $reminderCount = $prevCount }
                $lastReminder = [string](Get-SentinelPropertyValue -InputObject $prev -Name 'LastReminderDate')
            }
        }
        if ($deliveredTo.Contains($email)) {
            $reminderCount++
            $lastReminder = $today.ToString('yyyy-MM-dd')
        }

        $daysOverdue = [int][Math]::Max(0, [Math]::Floor(($today - $dueDate).TotalDays))
        $status = 'Assigned - No Reminder Sent'
        if ($today -gt $dueDate) { $status = 'Overdue' }
        elseif ($reminderCount -gt 0) { $status = 'Reminder Sent' }
        elseif ($previewTo.Contains($email)) { $status = 'Assigned - Reminder Preview Only' }

        $assignments.Add([pscustomobject]@{
            AssignmentID     = $assignmentId
            SamAccountName   = [string]$f.TargetIdentity
            EmployeeEmail    = $email
            Department       = $dept
            FindingID        = [string]$f.FindingID
            AssignedCourse   = $course
            AssignedDate     = $assignedDate.ToString('yyyy-MM-dd')
            DueDate          = $dueDate.ToString('yyyy-MM-dd')
            DaysOverdue      = $daysOverdue
            ReminderCount    = $reminderCount
            LastReminderDate = $lastReminder
            Status           = $status
            ClosedDate       = ''
        })
    }

    # Keep history: assignments no longer flagged by the scan are closed, not dropped.
    foreach ($oldId in @($existing.Keys)) {
        if ($activeIds.Contains($oldId)) { continue }
        $old = $existing[$oldId]
        $oldClosed = [string](Get-SentinelPropertyValue -InputObject $old -Name 'ClosedDate')
        if (-not $oldClosed) { $oldClosed = $today.ToString('yyyy-MM-dd') }
        $oldCount = 0
        [void][int]::TryParse([string](Get-SentinelPropertyValue -InputObject $old -Name 'ReminderCount'), [ref]$oldCount)
        $assignments.Add([pscustomobject]@{
            AssignmentID     = $oldId
            SamAccountName   = [string](Get-SentinelPropertyValue -InputObject $old -Name 'SamAccountName')
            EmployeeEmail    = [string](Get-SentinelPropertyValue -InputObject $old -Name 'EmployeeEmail')
            Department       = [string](Get-SentinelPropertyValue -InputObject $old -Name 'Department')
            FindingID        = [string](Get-SentinelPropertyValue -InputObject $old -Name 'FindingID')
            AssignedCourse   = [string](Get-SentinelPropertyValue -InputObject $old -Name 'AssignedCourse')
            AssignedDate     = [string](Get-SentinelPropertyValue -InputObject $old -Name 'AssignedDate')
            DueDate          = [string](Get-SentinelPropertyValue -InputObject $old -Name 'DueDate')
            DaysOverdue      = 0
            ReminderCount    = $oldCount
            LastReminderDate = [string](Get-SentinelPropertyValue -InputObject $old -Name 'LastReminderDate')
            Status           = 'Closed - No Longer Flagged'
            ClosedDate       = $oldClosed
        })
    }

    if (-not $NoPersist -and -not [string]::IsNullOrWhiteSpace($outPath) -and $assignments.Count -gt 0) {
        $outDir = Split-Path -Parent $outPath
        if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -LiteralPath $outDir -PathType Container)) {
            New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        }
        $assignments | Export-Csv -LiteralPath $outPath -NoTypeInformation -Encoding UTF8 -Force
    }
    return $assignments
}

function Send-SentinelNotifications {
    <#
    .SYNOPSIS
        Dispatches automated security alerts, manager digests, and employee training reminders
        via SMTP or safe RFC 5322 .eml PickupDirectory capture with retry and ledger tracking.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][pscustomobject]$Config,
        [Parameter(Mandatory = $true)][pscustomobject]$AssessmentResult,
        [Parameter(Mandatory = $false)][psCredential]$SmtpCredential,
        # Builds the messages and returns PREVIEW_ONLY records. Nothing is written to a pickup
        # directory, no SMTP client is created, and the delivery ledger is not touched.
        [Parameter(Mandatory = $false)][switch]$PreviewOnly
    )

    $notifCfg = $Config.Notifications
    if (-not $notifCfg.Enabled) { return @() }

    $pickupDir = $notifCfg.PickupDirectory
    if (-not $PreviewOnly -and $notifCfg.DeliveryMode -eq 'PickupDirectory' -and -not (Test-Path -LiteralPath $pickupDir)) {
        New-Item -ItemType Directory -Path $pickupDir -Force | Out-Null
    }

    $messagesToSend = New-Object -TypeName 'System.Collections.Generic.List[object]'

    # 1. Critical / High Alert to Security Administrator
    $critHigh = @($AssessmentResult.Findings | Where-Object { $_.Severity -in @('Critical', 'High') })
    if ($critHigh.Count -gt 0) {
        $rows = ($critHigh | ForEach-Object { "  - [$($_.FindingID) | Risk $($_.RiskScoreText)] $($_.TargetIdentity): $($_.FindingTitle)" }) -join "`r`n"
        $messagesToSend.Add([pscustomobject]@{
            MessageType = 'SecOps_Critical_Alert'
            To          = $notifCfg.SecurityAdminAddress
            Subject     = ("[AD-SENTINEL ALERT] {0} Critical/High Finding(s) in {1} (Grade {2})" -f $critHigh.Count, $AssessmentResult.Domain, $AssessmentResult.LegacyGrade)
            Body        = ("AD-Sentinel detected {0} Critical/High security findings requiring administrative review:`r`n`r`n{1}`r`n`r`nCompliance Score: {2} (Grade {3}, coverage: {4}) | Max Contextual Risk: {5}/25" -f `
                           $critHigh.Count, $rows, $(if ($null -ne $AssessmentResult.LegacyScore) { '{0}/100' -f $AssessmentResult.LegacyScore } else { 'not available' }), $AssessmentResult.LegacyGrade, $AssessmentResult.CoverageStatus, $AssessmentResult.MaxRiskScore)
        })
    }

    # 2. Inactive Account Review Alert to Clinic Manager & HR
    $dormant = @($AssessmentResult.Findings | Where-Object { $_.FindingID -in @('IAM-01', 'IAM-02', 'IAM-03', 'IAM-04') })
    if ($dormant.Count -gt 0) {
        $rows = ($dormant | ForEach-Object { "  - $($_.TargetIdentity) ($($_.FindingID)): $($_.IssueDescription)" }) -join "`r`n"
        $messagesToSend.Add([pscustomobject]@{
            MessageType = 'Manager_Dormant_Account_Review'
            To          = $notifCfg.ClinicManagerAddress
            Subject     = ("[AD-SENTINEL REVIEW] {0} Inactive Account(s) Require Employment Verification" -f $dormant.Count)
            Body        = ("Please confirm whether the following dormant Active Directory accounts belong to active personnel or should be disabled immediately:`r`n`r`n{0}" -f $rows)
        })
    }

    # 3. Individual Training Reminders for Overdue/Missing Workforce Members (TRN-01 / TRN-02)
    $trn = @($AssessmentResult.Findings | Where-Object { $_.FindingID -in @('TRN-01', 'TRN-02') })
    foreach ($t in $trn) {
        $recipient = [string](Get-SentinelPropertyValue -InputObject (Get-SentinelPropertyValue -InputObject $t -Name 'RemediationMeta') -Name 'Email')
        if (-not $recipient) { $recipient = ('{0}@{1}' -f $t.TargetIdentity, ([string]$AssessmentResult.Domain).ToLower()) }
        $messagesToSend.Add([pscustomobject]@{
            MessageType = ('Training_Reminder_{0}' -f $t.FindingID)
            To          = $recipient
            Subject     = ("[ACTION REQUIRED] Mandatory HIPAA/PCI Security Training ({0})" -f $t.FindingID)
            Body        = ("Hello {0},`r`n`r`nOur compliance audit indicates your security awareness training requires attention:`r`n{1}`r`n`r`nRecommended Action: {2}" -f `
                           $t.TargetIdentity, $t.IssueDescription, $t.RemediationAction)
        })
    }

    $deliveryLog = New-Object -TypeName 'System.Collections.Generic.List[object]'

    if ($PreviewOnly) {
        foreach ($msg in $messagesToSend) {
            $deliveryLog.Add([pscustomobject]@{
                Timestamp    = (Get-Date).ToString("yyyy-MM-dd'T'HH:mm:sszzz")
                MessageType  = $msg.MessageType
                Recipient    = $msg.To
                Subject      = $msg.Subject
                DeliveryMode = 'Preview'
                Status       = 'PREVIEW_ONLY'
                Attempts     = 0
                TargetDetail = 'Not sent (preview only)'
            })
        }
        return $deliveryLog
    }

    foreach ($msg in $messagesToSend) {
        $attempt  = 0
        $sent     = $false
        $errText  = ''
        $artifact = ''

        while ($attempt -lt [int]$notifCfg.MaxRetryCount -and -not $sent) {
            $attempt++
            try {
                $mailMsg = New-Object -TypeName System.Net.Mail.MailMessage
                $mailMsg.From    = $notifCfg.FromAddress
                $mailMsg.To.Add($msg.To)
                $mailMsg.Subject = $msg.Subject
                $mailMsg.Body    = $msg.Body

                $smtp = New-Object -TypeName System.Net.Mail.SmtpClient
                if ($notifCfg.DeliveryMode -eq 'PickupDirectory') {
                    $smtp.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::SpecifiedPickupDirectory
                    $smtp.PickupDirectoryLocation = $pickupDir
                    $artifact = $pickupDir
                }
                else {
                    $smtp.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::Network
                    $smtp.Host           = $notifCfg.SmtpServer
                    $smtp.Port           = [int]$notifCfg.SmtpPort
                    $smtp.EnableSsl      = [bool]$notifCfg.UseSsl
                    if ($SmtpCredential) {
                        $smtp.Credentials = $SmtpCredential.GetNetworkCredential()
                    }
                    $artifact = ('{0}:{1}' -f $notifCfg.SmtpServer, $notifCfg.SmtpPort)
                }

                $smtp.Send($mailMsg)
                $mailMsg.Dispose()
                $sent = $true
            }
            catch {
                $errText = $_.Exception.Message
                if ($attempt -lt [int]$notifCfg.MaxRetryCount) {
                    Start-Sleep -Seconds ([int]$notifCfg.RetryDelaySeconds)
                }
            }
        }

        $deliveryLog.Add([pscustomobject]@{
            Timestamp    = (Get-Date).ToString("yyyy-MM-dd'T'HH:mm:sszzz")
            MessageType  = $msg.MessageType
            Recipient    = $msg.To
            Subject      = $msg.Subject
            DeliveryMode = $notifCfg.DeliveryMode
            Status       = if ($sent) { 'DELIVERED' } else { 'FAILED' }
            Attempts     = $attempt
            TargetDetail = if ($sent) { $artifact } else { $errText }
        })
    }

    if ($notifCfg.NotificationLedgerPath -and $deliveryLog.Count -gt 0) {
        $ledgerDir = Split-Path -Parent $notifCfg.NotificationLedgerPath
        if (-not (Test-Path -LiteralPath $ledgerDir)) { New-Item -ItemType Directory -Path $ledgerDir -Force | Out-Null }
        $append = Test-Path -LiteralPath $notifCfg.NotificationLedgerPath -PathType Leaf
        $deliveryLog | Export-Csv -LiteralPath $notifCfg.NotificationLedgerPath -NoTypeInformation -Encoding UTF8 -Append:$append
    }

    return $deliveryLog
}

#endregion

#region ---------------------------------------------------------------- Historical Delta & Local Event Hunting

function Compare-SentinelScanHistory {
    <#
    .SYNOPSIS
        Compares current assessment findings against the previous historical scan snapshot to
        identify New, Resolved, and Persistent findings and score trajectory.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][pscustomobject]$CurrentAssessment,
        [Parameter(Mandatory = $false)][pscustomobject]$PreviousAssessment
    )

    if ($null -eq $PreviousAssessment) {
        return [pscustomobject]@{
            HasBaseline        = $false
            PreviousTimestamp  = 'None (Initial Baseline)'
            PreviousScore      = $CurrentAssessment.LegacyScore
            ScoreDelta         = $null
            NewFindings        = @($CurrentAssessment.Findings | Where-Object { $null -ne $_ } | ForEach-Object { "$($_.FindingID):$($_.TargetIdentity)" })
            ResolvedFindings   = @()
            PersistentFindings = @()
        }
    }

    $currKeys = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    $prevKeys = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($f in @($CurrentAssessment.Findings)) {
        if ($null -ne $f) { [void]$currKeys.Add("$($f.FindingID):$($f.TargetIdentity)") }
    }
    foreach ($f in @(Get-SentinelPropertyValue -InputObject $PreviousAssessment -Name 'Findings')) {
        if ($null -ne $f) {
            [void]$prevKeys.Add(('{0}:{1}' -f (Get-SentinelPropertyValue -InputObject $f -Name 'FindingID'), (Get-SentinelPropertyValue -InputObject $f -Name 'TargetIdentity')))
        }
    }
    # A score delta is only reported when both scans produced a reliable-enough score.
    $prevScore  = Get-SentinelPropertyValue -InputObject $PreviousAssessment -Name 'LegacyScore'
    $currScore  = Get-SentinelPropertyValue -InputObject $CurrentAssessment -Name 'LegacyScore'
    $scoreDelta = $null
    if ($null -ne $prevScore -and $null -ne $currScore) { $scoreDelta = ([int]$currScore - [int]$prevScore) }

    $newList        = @($currKeys | Where-Object { -not $prevKeys.Contains($_) })
    $resolvedList   = @($prevKeys | Where-Object { -not $currKeys.Contains($_) })
    $persistentList = @($currKeys | Where-Object { $prevKeys.Contains($_) })

    return [pscustomobject]@{
        HasBaseline        = $true
        PreviousTimestamp  = [string](Get-SentinelPropertyValue -InputObject $PreviousAssessment -Name 'Timestamp')
        PreviousScore      = $prevScore
        ScoreDelta         = $scoreDelta
        NewFindings        = $newList
        ResolvedFindings   = $resolvedList
        PersistentFindings = $persistentList
    }
}

function Get-SentinelSecurityEvents {
    <#
    .SYNOPSIS
        Queries local Windows Security Event Log for high-risk Active Directory events
        (4769 RC4 Kerberos TGS requests, 4728/4732/4756 group additions, 4740 lockouts).
    #>
    [CmdletBinding()]
    param([int]$MaxEvents = 25, [int]$HoursBack = 168)

    $startTime = (Get-Date).AddHours(-$HoursBack)
    $results   = New-Object -TypeName 'System.Collections.Generic.List[object]'
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Security'
            Id        = @(4769, 4728, 4732, 4756, 4740)
            StartTime = $startTime
        } -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)

        foreach ($ev in $events) {
            $results.Add([pscustomobject]@{
                TimeCreated = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                EventID     = $ev.Id
                Message     = (($ev.Message -split "`r?`n")[0..2] -join ' ')
            })
        }
    }
    catch {
        Write-Verbose "[SecurityEvents] Unable to query Security event log: $($_.Exception.Message)"
    }
    return $results
}

#endregion

Export-ModuleMember -Function @(
    'Import-SentinelConfiguration',
    'Get-SentinelPropertyValue',
    'ConvertTo-SentinelUserRecord',
    'ConvertTo-SentinelSnapshot',
    'ConvertTo-LdapFilterValue',
    'ConvertFrom-SentinelFileTime',
    'ConvertTo-SentinelDate',
    'Get-SentinelContextualRisk',
    'Get-SentinelADSnapshot',
    'Invoke-SentinelAuditEngine',
    'Test-SentinelBackupSafetyGate',
    'Invoke-SentinelRemediation',
    'Update-SentinelTrainingWorkflow',
    'Send-SentinelNotifications',
    'Compare-SentinelScanHistory',
    'Get-SentinelSecurityEvents'
)
