<#
.SYNOPSIS
    Read-only pre-close Healthcare M&A Microsoft 365 & Entra ID readiness check.
.DESCRIPTION
    Mobtronic LLC companion PowerShell script for pre-close and Day-1 post-acquisition
    IT due diligence across clinics, DSOs, MSOs, behavioral health groups, and ASCs.

    Performs read-only public checks per domain:
      1. Microsoft Entra ID OpenID Connect tenant discovery
      2. GetUserRealm.srf federation posture (Managed vs. Federated)
      3. MX mail platform and external Secure Email Gateway (SEG) classification
      4. RFC 7208 SPF 10-DNS-lookup budget count (recursive include walk)
      5. DMARC policy enforcement (_dmarc.<domain>)

    Notice: Supports technical safeguard discovery aligned with 45 CFR § 164.312.
    Does not certify, ensure, or guarantee organizational HIPAA compliance.

    References:
      - https://mobtronic.org/packages/m365-ad-consolidation-readiness
      - https://mobtronic.org/checklist
      - https://mobtronic.org/benchmarks
.PARAMETER Domains
    One or more clinic domains to evaluate (e.g. -Domains clinic1.org, clinic2.com).
.PARAMETER OutputFormat
    Output format: Table (default) or Json.
.EXAMPLE
    ./Test-ClinicTenantReadiness.ps1 -Domains clinic-a.org, clinic-b.com -OutputFormat Json
.NOTES
    Copyright (c) 2026 Mobtronic LLC (https://mobtronic.org). MIT License.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Domains,

    [Parameter(Mandatory = $false)]
    [ValidateSet("Table", "Json")]
    [string]$OutputFormat = "Table"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-TxtStrings {
    param([string]$Name)
    try {
        $recs = Resolve-DnsName -Name $Name -Type TXT -ErrorAction Stop
        $out = @()
        foreach ($r in $recs) {
            if ($r.Strings) {
                $out += ($r.Strings -join "")
            }
        }
        return $out
    } catch {
        return @()
    }
}

function Get-SpfLookupCount {
    param(
        [string]$Domain,
        [int]$Depth = 0,
        [System.Collections.Generic.HashSet[string]]$Visited
    )
    if (-not $Visited) {
        $Visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    if ($Depth -gt 5 -or -not $Visited.Add($Domain)) {
        return @{ Present = $false; Record = $null; Lookups = 0; AllQualifier = $null; Multiple = $false }
    }

    $txts = Resolve-TxtStrings -Name $Domain
    $spfs = @($txts | Where-Object { $_ -match '^(?i)v=spf1\b' })
    if ($spfs.Count -eq 0) {
        return @{ Present = $false; Record = $null; Lookups = 0; AllQualifier = $null; Multiple = $false }
    }

    $record = $spfs[0]
    $tokens = $record -split '\s+'
    $count = 0
    $allQual = $null
    for ($i = 1; $i -lt $tokens.Count; $i++) {
        $tok = $tokens[$i].ToLowerInvariant()
        if ($Depth -eq 0 -and ($tok -in @("-all", "~all", "?all", "+all", "all"))) {
            $allQual = if ($tok -eq "all") { "+all" } else { $tok }
            continue
        }
        $bare = $tok.TrimStart("+", "-", "~", "?")
        if ($bare.StartsWith("include:")) {
            $count++
            $target = $bare.Substring(8).TrimEnd(".")
            if ($target -and $count -le 25) {
                $sub = Get-SpfLookupCount -Domain $target -Depth ($Depth + 1) -Visited $Visited
                $count += $sub.Lookups
            }
        } elseif ($bare.StartsWith("redirect=")) {
            $count++
            $target = $bare.Substring(9).TrimEnd(".")
            if ($target -and $count -le 25) {
                $sub = Get-SpfLookupCount -Domain $target -Depth ($Depth + 1) -Visited $Visited
                $count += $sub.Lookups
            }
        } elseif ($bare -match '^(a|mx|ptr)([:/].*)?$' -or $bare.StartsWith("exists:")) {
            $count++
        }
    }

    return @{
        Present      = $true
        Record       = $record
        Lookups      = $count
        AllQualifier = $allQual
        Multiple     = ($spfs.Count -gt 1)
    }
}

$results = @()
foreach ($rawDomain in $Domains) {
    $domain = $rawDomain.Trim().ToLowerInvariant() -replace '^https?://', '' -replace '/.*$', '' -replace '^www\.', ''

    # 1. Entra OpenID discovery
    $tenantId = $null
    $hasEntra = $false
    try {
        $oidc = Invoke-RestMethod -Uri "https://login.microsoftonline.com/$domain/v2.0/.well-known/openid-configuration" -TimeoutSec 6 -ErrorAction Stop
        if ($oidc.issuer -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
            $tenantId = $Matches[1].ToLowerInvariant()
            $hasEntra = $true
        }
    } catch { }

    # 2. GetUserRealm federation posture
    $namespaceType = "Unknown"
    $fedBrand = $null
    try {
        $realm = Invoke-RestMethod -Uri "https://login.microsoftonline.com/getuserrealm.srf?login=probe@$domain&json=1" -TimeoutSec 6 -ErrorAction Stop
        if ($realm.NameSpaceType) { $namespaceType = [string]$realm.NameSpaceType }
        if ($realm.FederationBrandName) { $fedBrand = [string]$realm.FederationBrandName }
        if ($namespaceType -in @("Managed", "Federated")) { $hasEntra = $true }
    } catch { }

    # 3. MX + SEG classification
    $mxHosts = @()
    try {
        $mxHosts = @(Resolve-DnsName -Name $domain -Type MX -ErrorAction Stop | Sort-Object Preference | ForEach-Object { $_.NameExchange.ToLowerInvariant().TrimEnd(".") })
    } catch { }
    $mxJoined = $mxHosts -join " "

    $gateway = "None detected"
    if ($mxJoined -match 'pphosted\.com|ppe-hosted\.com|proofpoint') { $gateway = "Proofpoint" }
    elseif ($mxJoined -match 'mimecast\.com') { $gateway = "Mimecast" }
    elseif ($mxJoined -match 'iphmx\.com|cisco\.com|ironport') { $gateway = "Cisco Secure Email" }
    elseif ($mxJoined -match 'barracudanetworks\.com|ess\.barracuda') { $gateway = "Barracuda" }

    # 4. SPF lookup budget
    $spf = Get-SpfLookupCount -Domain $domain
    $spfLower = if ($spf.Record) { $spf.Record.ToLowerInvariant() } else { "" }

    $platform = "Unclassified"
    if ($mxHosts.Count -gt 0) {
        if ($mxJoined -match 'mail\.protection\.outlook\.com|eo\.outlook\.com|mx\.microsoft') { $platform = "Microsoft 365" }
        elseif ($mxJoined -match 'aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com') { $platform = "Google Workspace" }
        elseif ($gateway -ne "None detected") {
            if ($spfLower -match 'spf\.protection\.outlook\.com' -and $spfLower -notmatch '_spf\.google\.com') { $platform = "Microsoft 365" }
            elseif ($spfLower -match '_spf\.google\.com' -and $spfLower -notmatch 'spf\.protection\.outlook\.com') { $platform = "Google Workspace" }
            else { $platform = "Unclassified" }
        } else {
            $platform = "Other / Self-Hosted"
        }
    }

    # 5. DMARC policy
    $dmarcPolicy = "not published"
    $dmarcRecs = @(Resolve-TxtStrings -Name "_dmarc.$domain" | Where-Object { $_ -match '^(?i)v=dmarc1\b' })
    if ($dmarcRecs.Count -gt 0 -and $dmarcRecs[0] -match '(?i)\bp=(reject|quarantine|none)\b') {
        $dmarcPolicy = $Matches[1].ToLowerInvariant()
    }

    $results += [PSCustomObject]@{
        Domain          = $domain
        HasEntraTenant  = $hasEntra
        EntraTenantId   = $tenantId
        NamespaceType   = $namespaceType
        FederationBrand = $fedBrand
        EmailPlatform   = $platform
        EmailGateway    = $gateway
        SpfLookups      = $spf.Lookups
        SpfOverLimit    = ($spf.Lookups -gt 10)
        DmarcPolicy     = $dmarcPolicy
    }
}

if ($OutputFormat -eq "Json") {
    @{
        publisher  = "Mobtronic LLC"
        references = @{
            readiness_package = "https://mobtronic.org/packages/m365-ad-consolidation-readiness"
            checklist         = "https://mobtronic.org/checklist"
            benchmarks        = "https://mobtronic.org/benchmarks"
        }
        results    = $results
    } | ConvertTo-Json -Depth 5
} else {
    $results | Format-Table -AutoSize
}
