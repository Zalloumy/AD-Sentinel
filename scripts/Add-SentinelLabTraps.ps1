#Requires -Version 5.1
<#
.SYNOPSIS
    Optional, non-destructive helper to add the two test traps missing from Claude's
    Setup-SentinelLab-Phase1.ps1:
      1. Nested group inheritance: 'amartinez' -> 'Clinic-IT-Support' -> 'Domain Admins'
      2. Never-used onboarding account ('nhire_pending') with [SimCreatedDaysAgo:105] for IAM-03
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [string]$ExpectedDomain = 'Healthclinic.local',

    [Parameter(Mandatory = $true)]
    [switch]$AuthorizeLabChanges
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -Verbose:$false

$domain = Get-ADDomain
if ($domain.DNSRoot -ne $ExpectedDomain) {
    throw "SAFETY INTERLOCK: Connected domain '$($domain.DNSRoot)' is not '$ExpectedDomain'."
}
$dc = $domain.PDCEmulator
$daGroup = Get-ADGroup -Identity ('{0}-512' -f $domain.DomainSID.Value) -Server $dc
$staffOu = "OU=Clinic-Staff,$($domain.DistinguishedName)"

# 1. Convert amartinez from Direct Domain Admin to Nested Domain Admin via 'Clinic-IT-Support'
$nestedGrpName = 'Clinic-IT-Support'
$nestedGrp = Get-ADGroup -LDAPFilter "(sAMAccountName=$nestedGrpName)" -Server $dc
if (-not $nestedGrp) {
    $nestedGrp = New-ADGroup -Name $nestedGrpName -SamAccountName $nestedGrpName -GroupScope Global `
        -GroupCategory Security -Path $staffOu -Description 'Intermediate IT support group (nested in Domain Admins)' `
        -Server $dc -PassThru
}
Add-ADGroupMember -Identity $daGroup -Members $nestedGrp -Server $dc -ErrorAction SilentlyContinue
Add-ADGroupMember -Identity $nestedGrp -Members 'amartinez' -Server $dc -ErrorAction SilentlyContinue
Remove-ADGroupMember -Identity $daGroup -Members 'amartinez' -Server $dc -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "[+] Configured 'amartinez' as a NESTED Domain Admin via '$nestedGrpName'." -ForegroundColor Green

# 2. Provision 'nhire_pending' with no lastLogonTimestamp and [SimCreatedDaysAgo:105] to test IAM-03
$nhire = Get-ADUser -LDAPFilter '(sAMAccountName=nhire_pending)' -Server $dc
if (-not $nhire) {
    # Random throw-away password (never stored). The account is meant to stay unused.
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object -TypeName 'byte[]' -ArgumentList 24
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $plain = 'Aa1!' + [Convert]::ToBase64String($bytes)
    $pwd = ConvertTo-SecureString -String $plain -AsPlainText -Force
    $plain = $null
    New-ADUser -Name 'Pending New Hire' -SamAccountName 'nhire_pending' `
        -UserPrincipalName "nhire_pending@$($domain.DNSRoot.ToLower())" `
        -Title 'Clinical Coordinator' -Department 'Clinical Services' `
        -Description 'Unclaimed onboarding account [SimCreatedDaysAgo:105]' `
        -Path $staffOu -AccountPassword $pwd -Enabled $true -Server $dc | Out-Null
    Write-Host "[+] Provisioned 'nhire_pending' (never logged on, [SimCreatedDaysAgo:105]) for IAM-03 testing." -ForegroundColor Green
}