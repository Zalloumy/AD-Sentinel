#Requires -Version 5.1
<#
.SYNOPSIS
    AD-Sentinel Phase 1 - Enterprise lab provisioning and compliance drift generator.

.DESCRIPTION
    Builds the Healthclinic.local AD-Sentinel test domain in five stages:

      1. Preflight  - elevation, ActiveDirectory module, lab-domain safety interlocks.
      2. Structure  - OU=Clinic-Staff, OU=Clinic-Admins, OU=Service-Accounts.
      3. Baseline   - compliant clinical workforce identities plus one approved tier-0 admin.
      4. Drift      - deliberate, auditable weaknesses ("test traps"):
                        * 95-day dormant identity  (PCI DSS 8.2.6)
                        * 210-day dormant identity (HIPAA termination controls)
                        * Billing contractor with PasswordNeverExpires
                        * Intake kiosk with PasswordNotRequired
                        * Front-desk receptionist injected into Domain Admins
                        * svc_emr_sync with a Kerberoastable SPN
      5. HR ledger  - synthetic HR_Training_Ledger.csv with two overdue staff members and one
                      record that has no matching AD identity.

    The script is idempotent. Every run reconciles each object to its defined state, so it
    doubles as a "reset lab" tool after remediation testing.

    SAFETY: this script intentionally weakens security posture. It refuses to run against any
    domain other than -ExpectedDomain, or against a directory holding more than 150 user
    objects, unless -AllowNonLabDomain is supplied. Run it only on an isolated lab.

.PARAMETER ExpectedDomain
    DNS name of the lab domain. Default: Healthclinic.local

.PARAMETER OutputDirectory
    Folder that receives HR_Training_Ledger.csv (and Lab_Credentials.csv when requested).
    Default: C:\AD-Sentinel

.PARAMETER ExportLabCredentials
    Writes generated account passwords to Lab_Credentials.csv, ACL-restricted to
    BUILTIN\Administrators and SYSTEM. Existing lab accounts get a password reset so the sheet
    is accurate. Lab use only.

.PARAMETER AllowNonLabDomain
    Overrides the domain-name and directory-size safety interlocks. Never use in production.

.EXAMPLE
    .\Setup-SentinelLab-Phase1.ps1 -Verbose

.EXAMPLE
    .\Setup-SentinelLab-Phase1.ps1 -ExportLabCredentials

.NOTES
    Project : AD-Sentinel - Phase 1 (CIS 4365, University of North Florida)
    Target  : Windows Server 2022 domain controller; Windows PowerShell 5.1 or PowerShell 7+
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$ExpectedDomain = 'Healthclinic.local',

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = 'C:\AD-Sentinel',

    [Parameter()]
    [switch]$ExportLabCredentials,

    [Parameter()]
    [switch]$AllowNonLabDomain
)

$ErrorActionPreference = 'Stop'

#region ---------------------------------------------------------------- Helper functions

function Write-LabStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('Info', 'Success', 'Warn', 'Trap', 'Header')][string]$Level = 'Info'
    )
    switch ($Level) {
        'Header'  { Write-Host ''; Write-Host ('=== {0} ===' -f $Message) -ForegroundColor Cyan }
        'Success' { Write-Host ('  [+]    {0}' -f $Message) -ForegroundColor Green }
        'Warn'    { Write-Host ('  [!]    {0}' -f $Message) -ForegroundColor Yellow }
        'Trap'    { Write-Host ('  [TRAP] {0}' -f $Message) -ForegroundColor Magenta }
        default   { Write-Host ('  [*]    {0}' -f $Message) }
    }
    Write-Verbose $Message
}

function Test-IsElevated {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-SentinelPassword {
    # Cryptographically random password generator with rejection sampling (no modulo bias).
    # Guarantees upper, lower, digit and symbol so it satisfies AD complexity at any length.
    param([ValidateRange(16, 128)][int]$Length = 20)

    $upper   = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower   = 'abcdefghijkmnopqrstuvwxyz'
    $digits  = '23456789'
    $symbols = '!@#$%^&*-_=+?'
    $charset = $upper + $lower + $digits + $symbols
    $limit   = 256 - (256 % $charset.Length)

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        do {
            $chars  = New-Object -TypeName 'char[]' -ArgumentList $Length
            $buffer = New-Object -TypeName 'byte[]' -ArgumentList 1
            for ($i = 0; $i -lt $Length; $i++) {
                do {
                    $rng.GetBytes($buffer)
                    $value = [int]$buffer[0]
                } while ($value -ge $limit)
                $chars[$i] = $charset[$value % $charset.Length]
            }
            $candidate = -join $chars
        } until (
            ($candidate -cmatch '[A-Z]') -and
            ($candidate -cmatch '[a-z]') -and
            ($candidate -match '[0-9]') -and
            ($candidate -match '[^A-Za-z0-9]')
        )
        return $candidate
    }
    finally {
        $rng.Dispose()
    }
}

function Set-SimulatedLastLogon {
    # lastLogonTimestamp is the REPLICATED logon attribute and the source of the AD module's
    # calculated LastLogonDate property. It is not a system-only attribute, so a Domain Admin
    # can write it to simulate historical activity. The simulated value persists until the
    # account authenticates again AND the stored value is older than
    # msDS-LogonTimeSyncInterval (default 14 days); the DC then overwrites it with the real
    # logon time. Do not sign in with the dormant lab accounts or the trap will be erased.
    # Re-running this script restores it.
    param(
        [Parameter(Mandatory = $true)][guid]$Identity,
        [Parameter(Mandatory = $true)][ValidateRange(0, 3650)][int]$DaysAgo,
        [Parameter(Mandatory = $true)][string]$Server
    )
    $targetDate = (Get-Date).AddDays(-$DaysAgo)
    $fileTime   = [int64]$targetDate.ToFileTime()

    Set-ADUser -Identity $Identity -Server $Server -Replace @{ lastLogonTimestamp = $fileTime }

    $readBack = Get-ADUser -Identity $Identity -Server $Server -Properties lastLogonTimestamp
    $stored   = [int64]$readBack.lastLogonTimestamp
    if ($stored -ne $fileTime) {
        throw ('Read-back verification failed (expected {0}, stored {1}).' -f $fileTime, $stored)
    }
    return $targetDate
}

#endregion

#region ---------------------------------------------------------------- 1. Preflight

Write-LabStatus -Message 'AD-Sentinel Phase 1 lab provisioning - preflight checks' -Level Header

if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    throw 'This script requires Windows. The ActiveDirectory module is not available on this platform.'
}

if (-not (Test-IsElevated)) {
    throw 'This script must run in an elevated session. Right-click PowerShell, choose "Run as administrator", and re-run.'
}
Write-LabStatus -Message 'Session is elevated.' -Level Success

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
Write-LabStatus -Message 'ActiveDirectory module loaded.' -Level Success

try {
    $domain = Get-ADDomain
}
catch {
    throw ('Unable to contact a domain controller for the current domain: {0}' -f $_.Exception.Message)
}

if ($domain.DNSRoot -ne $ExpectedDomain) {
    if (-not $AllowNonLabDomain) {
        $interlockMessage = ("SAFETY INTERLOCK: connected domain is '{0}' but the expected lab domain is '{1}'. " +
                             'This script deliberately introduces security weaknesses and will not run outside the lab. ' +
                             'Use -AllowNonLabDomain only on an isolated test domain.') -f $domain.DNSRoot, $ExpectedDomain
        throw $interlockMessage
    }
    Write-LabStatus -Message ("Safety interlock overridden: running against '{0}'." -f $domain.DNSRoot) -Level Warn
}

$DC        = $domain.PDCEmulator
$DomainDN  = $domain.DistinguishedName
$DnsSuffix = $domain.DNSRoot.ToLowerInvariant()
$DomainSid = $domain.DomainSID.Value

# Every read and write targets the PDC emulator so a create on one DC is never followed by a
# modify on another DC before replication has converged.
$existingUserCount = @(Get-ADUser -Filter * -ResultSetSize 151 -Server $DC).Count
if ($existingUserCount -gt 150 -and -not $AllowNonLabDomain) {
    throw ('SAFETY INTERLOCK: the directory holds more than 150 user objects, which is inconsistent ' +
           'with an isolated lab. Aborting without changes.')
}
Write-LabStatus -Message ('Connected to {0} via {1} ({2} existing user objects).' -f $domain.DNSRoot, $DC, $existingUserCount) -Level Success

try {
    if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }
}
catch {
    throw ("Unable to create output directory '{0}': {1}" -f $OutputDirectory, $_.Exception.Message)
}
Write-LabStatus -Message ('Output directory ready: {0}' -f $OutputDirectory) -Level Success

#endregion

#region ---------------------------------------------------------------- 2. Directory architecture

Write-LabStatus -Message 'Directory architecture' -Level Header

$ouDefinitions = [ordered]@{
    'Clinic-Staff'     = 'Clinical and administrative workforce accounts (AD-Sentinel lab)'
    'Clinic-Admins'    = 'Tier-0 IT administrator accounts (AD-Sentinel lab)'
    'Service-Accounts' = 'Non-human service, integration and kiosk accounts (AD-Sentinel lab)'
}

$ouPaths = @{}
foreach ($ouName in $ouDefinitions.Keys) {
    $ouDn = 'OU={0},{1}' -f $ouName, $DomainDN
    $existingOu = Get-ADOrganizationalUnit -LDAPFilter ('(ou={0})' -f $ouName) -SearchBase $DomainDN -SearchScope OneLevel -Server $DC
    if ($existingOu) {
        Write-LabStatus -Message ('OU already present: {0}' -f $ouDn)
    }
    else {
        # Accidental-deletion protection is disabled so the lab can be torn down easily.
        # Production OUs should keep ProtectedFromAccidentalDeletion = $true.
        New-ADOrganizationalUnit -Name $ouName -Path $DomainDN -Description $ouDefinitions[$ouName] `
            -ProtectedFromAccidentalDeletion $false -Server $DC
        Write-LabStatus -Message ('Created OU: {0}' -f $ouDn) -Level Success
    }
    $ouPaths[$ouName] = $ouDn
}

#endregion

#region ---------------------------------------------------------------- 3 & 4. Identity catalog

# Single source of truth for every lab identity. The same catalog drives account creation,
# drift injection, the HR ledger, and the expected-results summary.
#   LogonDaysAgo    : value written to lastLogonTimestamp (recent = active, 95/210 = dormant)
#   TrainingDaysAgo : age of last HR training record; $null = no HR record for this identity
$LabIdentities = @(
    [pscustomobject]@{
        Sam = 'da_admin'; Name = 'Marcus Hale (Tier-0 Admin)'; GivenName = 'Marcus'; Surname = 'Hale'
        Title = 'IT Systems Administrator'; Department = 'Information Technology'; OU = 'Clinic-Admins'
        Description = 'Named tier-0 domain administration account (approved)'
        Category = 'Approved Admin'; LogonDaysAgo = 1
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $true; Spn = $null
        TrainingDaysAgo = 30; Scenario = 'Whitelisted Domain Admins member'; ExpectedFindings = 'None'
    }
    [pscustomobject]@{
        Sam = 'jcarter'; Name = 'Julia Carter'; GivenName = 'Julia'; Surname = 'Carter'
        Title = 'Lead Physician'; Department = 'Clinical Services'; OU = 'Clinic-Staff'
        Description = 'Lead Physician - Family Medicine'
        Category = 'Baseline'; LogonDaysAgo = 2
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = 45; Scenario = 'Compliant baseline'; ExpectedFindings = 'None'
    }
    [pscustomobject]@{
        Sam = 'mnguyen'; Name = 'Michael Nguyen'; GivenName = 'Michael'; Surname = 'Nguyen'
        Title = 'Physician Assistant'; Department = 'Clinical Services'; OU = 'Clinic-Staff'
        Description = 'Physician Assistant - Family Medicine'
        Category = 'Baseline'; LogonDaysAgo = 1
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = 120; Scenario = 'Compliant baseline'; ExpectedFindings = 'None'
    }
    [pscustomobject]@{
        Sam = 'sokafor'; Name = 'Sarah Okafor'; GivenName = 'Sarah'; Surname = 'Okafor'
        Title = 'Registered Nurse'; Department = 'Nursing'; OU = 'Clinic-Staff'
        Description = 'Registered Nurse - Outpatient Care'
        Category = 'Baseline'; LogonDaysAgo = 3
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = 400; Scenario = 'Training 400 days old'; ExpectedFindings = 'TRN-01'
    }
    [pscustomobject]@{
        Sam = 'dreyes'; Name = 'Daniel Reyes'; GivenName = 'Daniel'; Surname = 'Reyes'
        Title = 'Office Manager'; Department = 'Practice Administration'; OU = 'Clinic-Staff'
        Description = 'Office Manager - Practice Operations'
        Category = 'Baseline'; LogonDaysAgo = 1
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = 520; Scenario = 'Training 520 days old'; ExpectedFindings = 'TRN-01'
    }
    [pscustomobject]@{
        Sam = 'lbrooks'; Name = 'Lisa Brooks'; GivenName = 'Lisa'; Surname = 'Brooks'
        Title = 'Medical Assistant'; Department = 'Clinical Services'; OU = 'Clinic-Staff'
        Description = 'Medical Assistant - Family Medicine'
        Category = 'Drift'; LogonDaysAgo = 95
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = 200; Scenario = 'Dormant 95 days (PCI 90-day)'; ExpectedFindings = 'IAM-01'
    }
    [pscustomobject]@{
        Sam = 'rpatel'; Name = 'Raj Patel'; GivenName = 'Raj'; Surname = 'Patel'
        Title = 'Radiologic Technologist'; Department = 'Imaging'; OU = 'Clinic-Staff'
        Description = 'Radiologic Technologist - Imaging'
        Category = 'Drift'; LogonDaysAgo = 210
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = $null; Scenario = 'Dormant 210 days; offboarded by HR only'; ExpectedFindings = 'IAM-02, TRN-02'
    }
    [pscustomobject]@{
        Sam = 'ctr_billing'; Name = 'Kevin Walsh (Contractor)'; GivenName = 'Kevin'; Surname = 'Walsh'
        Title = 'Medical Billing Contractor'; Department = 'Revenue Cycle'; OU = 'Clinic-Staff'
        Description = 'Third-party medical billing specialist'
        Category = 'Drift'; LogonDaysAgo = 4
        PasswordNeverExpires = $true; PasswordNotRequired = $false; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = 150; Scenario = 'PasswordNeverExpires'; ExpectedFindings = 'PWD-01'
    }
    [pscustomobject]@{
        Sam = 'amartinez'; Name = 'Ana Martinez'; GivenName = 'Ana'; Surname = 'Martinez'
        Title = 'Front Desk Receptionist'; Department = 'Patient Access'; OU = 'Clinic-Staff'
        Description = 'Front desk and patient check-in'
        Category = 'Drift'; LogonDaysAgo = 1
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $true; Spn = $null
        TrainingDaysAgo = 30; Scenario = 'Injected into Domain Admins'; ExpectedFindings = 'PRV-01'
    }
    [pscustomobject]@{
        Sam = 'kiosk_intake'; Name = 'Intake Kiosk'; GivenName = 'Intake'; Surname = 'Kiosk'
        Title = 'Shared Patient Intake Kiosk'; Department = 'Patient Access'; OU = 'Service-Accounts'
        Description = 'Shared lobby patient intake kiosk logon'
        Category = 'Drift'; LogonDaysAgo = 1
        PasswordNeverExpires = $false; PasswordNotRequired = $true; DomainAdmin = $false; Spn = $null
        TrainingDaysAgo = $null; Scenario = 'PasswordNotRequired'; ExpectedFindings = 'PWD-02'
    }
    [pscustomobject]@{
        Sam = 'svc_emr_sync'; Name = 'EMR Sync Service'; GivenName = 'EMR'; Surname = 'Sync'
        Title = 'Service Account - EMR Integration'; Department = 'Information Technology'; OU = 'Service-Accounts'
        Description = 'EMR integration engine service account'
        Category = 'Drift'; LogonDaysAgo = 1
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DomainAdmin = $false
        Spn = ('HTTP/emr.{0}' -f $DnsSuffix)
        TrainingDaysAgo = $null; Scenario = 'SPN on user account (Kerberoastable)'; ExpectedFindings = 'KERB-01'
    }
)

Write-LabStatus -Message 'Identity provisioning and drift injection' -Level Header

$daGroup = Get-ADGroup -Identity ('{0}-512' -f $DomainSid) -Properties member -Server $DC
$daDirectMembers = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($memberDn in $daGroup.member) { [void]$daDirectMembers.Add([string]$memberDn) }

$credentialSheet = New-Object -TypeName 'System.Collections.Generic.List[object]'

foreach ($identity in $LabIdentities) {
    $ouDn          = $ouPaths[$identity.OU]
    $upn           = '{0}@{1}' -f $identity.Sam, $DnsSuffix
    $plainPassword = $null

    # ---- Ensure the account exists with the defined attributes -----------------------------
    $user = Get-ADUser -LDAPFilter ('(sAMAccountName={0})' -f $identity.Sam) -Server $DC
    if (-not $user) {
        $plainPassword = New-SentinelPassword
        $newUserParams = @{
            Name                  = $identity.Name
            SamAccountName        = $identity.Sam
            UserPrincipalName     = $upn
            GivenName             = $identity.GivenName
            Surname               = $identity.Surname
            DisplayName           = $identity.Name
            Title                 = $identity.Title
            Department            = $identity.Department
            Company               = 'Healthclinic'
            Office                = 'Main Clinic'
            EmailAddress          = $upn
            Description           = $identity.Description
            Path                  = $ouDn
            AccountPassword       = (ConvertTo-SecureString -String $plainPassword -AsPlainText -Force)
            Enabled               = $true
            ChangePasswordAtLogon = $false
            Server                = $DC
            PassThru              = $true
        }
        $user = New-ADUser @newUserParams
        Write-LabStatus -Message ('Created {0}: {1} ({2})' -f $identity.Category.ToLower(), $identity.Sam, $identity.Title) -Level Success
    }
    else {
        $parentDn = ($user.DistinguishedName -split '(?<!\\),', 2)[1]
        if ($parentDn -ne $ouDn) {
            Move-ADObject -Identity $user.ObjectGUID -TargetPath $ouDn -Server $DC
            Write-LabStatus -Message ('Moved {0} into {1}' -f $identity.Sam, $ouDn)
        }
        Set-ADUser -Identity $user.ObjectGUID -Server $DC -GivenName $identity.GivenName -Surname $identity.Surname `
            -DisplayName $identity.Name -Title $identity.Title -Department $identity.Department -Company 'Healthclinic' `
            -Office 'Main Clinic' -EmailAddress $upn -UserPrincipalName $upn -Description $identity.Description
        Enable-ADAccount -Identity $user.ObjectGUID -Server $DC
        if ($ExportLabCredentials) {
            $plainPassword = New-SentinelPassword
            Set-ADAccountPassword -Identity $user.ObjectGUID -Reset -Server $DC `
                -NewPassword (ConvertTo-SecureString -String $plainPassword -AsPlainText -Force)
        }
        Write-LabStatus -Message ('Reconciled existing account: {0}' -f $identity.Sam)
    }

    $userGuid = $user.ObjectGUID
    $user     = Get-ADUser -Identity $userGuid -Server $DC

    # ---- Credential hygiene flags ---------------------------------------------------------
    # Baseline identities are explicitly reset to compliant values on every run. The kiosk
    # account is created WITH a strong password and PASSWD_NOTREQD is set afterwards: the
    # flag is the auditable misconfiguration, and the lab never holds a blank-password logon.
    Set-ADUser -Identity $userGuid -Server $DC `
        -PasswordNeverExpires $identity.PasswordNeverExpires `
        -PasswordNotRequired $identity.PasswordNotRequired
    if ($identity.PasswordNeverExpires) {
        Write-LabStatus -Message ('{0}: PasswordNeverExpires = True (DONT_EXPIRE_PASSWORD, UAC 0x10000)' -f $identity.Sam) -Level Trap
    }
    if ($identity.PasswordNotRequired) {
        Write-LabStatus -Message ('{0}: PasswordNotRequired = True (PASSWD_NOTREQD, UAC 0x20)' -f $identity.Sam) -Level Trap
    }

    # ---- Simulated logon history ----------------------------------------------------------
    try {
        $simulated = Set-SimulatedLastLogon -Identity $userGuid -DaysAgo $identity.LogonDaysAgo -Server $DC
        if ($identity.LogonDaysAgo -ge 90) {
            Write-LabStatus -Message ('{0}: lastLogonTimestamp set to {1:yyyy-MM-dd} ({2} days inactive)' -f $identity.Sam, $simulated, $identity.LogonDaysAgo) -Level Trap
        }
        else {
            Write-Verbose ('{0}: lastLogonTimestamp set to {1:yyyy-MM-dd} (active)' -f $identity.Sam, $simulated)
        }
    }
    catch {
        Write-LabStatus -Message ('{0}: could not seed lastLogonTimestamp ({1}). Dormancy results for this account will not match the design.' -f $identity.Sam, $_.Exception.Message) -Level Warn
    }

    # ---- Domain Admins membership ----------------------------------------------------------
    $isDaMember = $daDirectMembers.Contains([string]$user.DistinguishedName)
    if ($identity.DomainAdmin -and -not $isDaMember) {
        Add-ADGroupMember -Identity $daGroup -Members $user -Server $DC
        [void]$daDirectMembers.Add([string]$user.DistinguishedName)
        $isDaMember = $true
    }
    elseif (-not $identity.DomainAdmin -and $isDaMember) {
        Remove-ADGroupMember -Identity $daGroup -Members $user -Server $DC -Confirm:$false
        [void]$daDirectMembers.Remove([string]$user.DistinguishedName)
        Write-LabStatus -Message ('{0}: removed stray Domain Admins membership (baseline reset)' -f $identity.Sam)
    }
    if ($identity.DomainAdmin -and $isDaMember) {
        if ($identity.Category -eq 'Drift') {
            Write-LabStatus -Message ('{0}: direct member of Domain Admins (not whitelisted)' -f $identity.Sam) -Level Trap
        }
        else {
            Write-LabStatus -Message ('{0}: approved Domain Admins member' -f $identity.Sam) -Level Success
        }
    }

    # ---- Service Principal Name -----------------------------------------------------------
    if ($identity.Spn) {
        $spnHolders = @(Get-ADObject -LDAPFilter ('(servicePrincipalName={0})' -f $identity.Spn) -Server $DC)
        $foreign    = @($spnHolders | Where-Object { $_.ObjectGUID -ne $userGuid })
        if ($foreign.Count -gt 0) {
            Write-LabStatus -Message ("SPN '{0}' is already registered on {1}; skipped to avoid a duplicate SPN." -f $identity.Spn, $foreign[0].DistinguishedName) -Level Warn
        }
        elseif ($spnHolders.Count -eq 0) {
            Set-ADUser -Identity $userGuid -Server $DC -ServicePrincipalNames @{ Add = $identity.Spn }
            Write-LabStatus -Message ('{0}: SPN {1} registered (Kerberoasting surface)' -f $identity.Sam, $identity.Spn) -Level Trap
        }
        else {
            Write-LabStatus -Message ('{0}: SPN {1} already present (Kerberoasting surface)' -f $identity.Sam, $identity.Spn) -Level Trap
        }
    }

    if ($plainPassword) {
        $credentialSheet.Add([pscustomobject]@{
            SamAccountName    = $identity.Sam
            UserPrincipalName = $upn
            Password          = $plainPassword
        })
    }
}

#endregion

#region ---------------------------------------------------------------- 5. Synthetic HR training ledger

Write-LabStatus -Message 'Synthetic HR training ledger' -Level Header

# Orphaned HR record: a workforce member HR tracks but who has no AD identity.
$ghost = [pscustomobject]@{
    Sam = 'tmorales'; Department = 'Imaging'; Title = 'Radiology Scheduler'; TrainingDaysAgo = 80
}
if (Get-ADUser -LDAPFilter ('(sAMAccountName={0})' -f $ghost.Sam) -Server $DC) {
    Write-LabStatus -Message ("'{0}' exists in AD, so the orphaned-record test case will not behave as designed." -f $ghost.Sam) -Level Warn
}

$ledgerRows = New-Object -TypeName 'System.Collections.Generic.List[object]'
foreach ($identity in ($LabIdentities | Where-Object { $null -ne $_.TrainingDaysAgo })) {
    $ledgerRows.Add([pscustomobject]@{
        SamAccountName            = $identity.Sam
        EmployeeEmail             = '{0}@{1}' -f $identity.Sam, $DnsSuffix
        Department                = $identity.Department
        Role                      = $identity.Title
        LastTrainingCompletedDate = (Get-Date).AddDays(-$identity.TrainingDaysAgo).ToString('yyyy-MM-dd')
    })
}
$ledgerRows.Add([pscustomobject]@{
    SamAccountName            = $ghost.Sam
    EmployeeEmail             = '{0}@{1}' -f $ghost.Sam, $DnsSuffix
    Department                = $ghost.Department
    Role                      = $ghost.Title
    LastTrainingCompletedDate = (Get-Date).AddDays(-$ghost.TrainingDaysAgo).ToString('yyyy-MM-dd')
})

$ledgerPath = Join-Path -Path $OutputDirectory -ChildPath 'HR_Training_Ledger.csv'
$ledgerRows | Export-Csv -LiteralPath $ledgerPath -NoTypeInformation -Encoding UTF8 -Force
Write-LabStatus -Message ('HR ledger written: {0} ({1} records)' -f $ledgerPath, $ledgerRows.Count) -Level Success
Write-LabStatus -Message 'sokafor (400 days) and dreyes (520 days) are overdue for annual training.' -Level Trap
Write-LabStatus -Message 'tmorales has an HR record but no AD identity (orphan test case).' -Level Trap
Write-LabStatus -Message 'rpatel is intentionally absent from the ledger (offboarded by HR, still enabled in AD).' -Level Trap

if ($ExportLabCredentials -and $credentialSheet.Count -gt 0) {
    $credPath = Join-Path -Path $OutputDirectory -ChildPath 'Lab_Credentials.csv'
    $credentialSheet | Export-Csv -LiteralPath $credPath -NoTypeInformation -Encoding UTF8 -Force
    & icacls.exe $credPath /inheritance:r /grant:r '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-LabStatus -Message ('Could not restrict the ACL on {0}; protect or delete it manually.' -f $credPath) -Level Warn
    }
    else {
        Write-LabStatus -Message ('Lab credentials written (Administrators/SYSTEM only): {0}' -f $credPath) -Level Warn
    }
}
elseif ($credentialSheet.Count -gt 0) {
    Write-LabStatus -Message 'New account passwords were randomly generated and not stored. Re-run with -ExportLabCredentials if you need to sign in as a lab user.'
}

#endregion

#region ---------------------------------------------------------------- Summary

Write-LabStatus -Message 'Lab state and expected AD-Sentinel findings' -Level Header

$summary = New-Object -TypeName 'System.Collections.Generic.List[object]'
foreach ($identity in $LabIdentities) {
    $summary.Add([pscustomobject]@{
        Account          = $identity.Sam
        OU               = $identity.OU
        Role             = $identity.Title
        Scenario         = $identity.Scenario
        ExpectedFindings = $identity.ExpectedFindings
    })
}
$summary.Add([pscustomobject]@{
    Account          = $ghost.Sam
    OU               = '(HR ledger only)'
    Role             = $ghost.Title
    Scenario         = 'HR record with no AD identity'
    ExpectedFindings = 'TRN-03'
})

Write-Host ($summary | Format-Table -AutoSize | Out-String -Width 200)

Write-LabStatus -Message 'The domain password policy is left unchanged. On a default Server 2022 domain the audit will also report PWD-03 (lockout threshold 0) and PWD-04 (minimum length 7).'
Write-LabStatus -Message 'Built-in accounts are not modified; their real state may add findings (for example PasswordNeverExpires on Administrator).'
Write-LabStatus -Message 'Next step: .\Invoke-SentinelAudit-Phase1.ps1 -Verbose' -Level Success

#endregion
