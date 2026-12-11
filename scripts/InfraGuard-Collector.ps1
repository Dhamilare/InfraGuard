<#
.SYNOPSIS
    InfraGuard Read-Only Windows Server & Active Directory Assessment Collector.
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\InfraGuard-Collector.ps1 -EndpointUrl "https://app.infraguard.ng/api/v1/ingest/windows-ad/" -Token "ig_xxxx"
#>
param(
    [Parameter(Mandatory = $true)][string]$EndpointUrl,
    [Parameter(Mandatory = $true)][string]$Token
)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$isDC = ($cs.DomainRole -ge 4)
$repHealthy = $true
$failedPartners = @()
$daCount = 0

if ($isDC -and (Get-Command Get-ADReplicationFailure -ErrorAction SilentlyContinue)) {
    $repErrs = Get-ADReplicationFailure -Target $env:COMPUTERNAME -ErrorAction SilentlyContinue
    if ($repErrs) {
        $repHealthy = $false
        $failedPartners = @($repErrs | ForEach-Object { [string]$_.Partner } | Select-Object -Unique)
    }
    $daMembers = Get-ADGroupMember -Identity "Domain Admins" -ErrorAction SilentlyContinue
    $daCount = ($daMembers | Measure-Object).Count
}

$pendingUpdates = 0
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $pendingUpdates = ($searcher.Search("IsInstalled=0 and Type='Software'").Updates | Measure-Object).Count
} catch {
    $pendingUpdates = 0
}

$defenderOn = $true
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $defenderOn = [bool]$mp.RealTimeProtectionEnabled
} catch {
    $defenderOn = $true
}

$payload = @{
    hostname                = $env:COMPUTERNAME
    fqdn                    = "$($env:COMPUTERNAME).$($cs.Domain)"
    os_name                 = $os.Caption
    os_version              = $os.Version
    is_domain_controller    = $isDC
    ad_replication_healthy  = $repHealthy
    failed_dc_partners      = $failedPartners
    domain_admins_count     = $daCount
    pending_windows_updates = $pendingUpdates
    defender_enabled        = $defenderOn
} | ConvertTo-Json -Depth 4

$headers = @{ "X-InfraGuard-Token" = $Token }
$response = Invoke-RestMethod -Uri $EndpointUrl -Method Post -Headers $headers -ContentType "application/json" -Body $payload
Write-Output ("InfraGuard submission complete. Run ID: {0} | Health Score: {1}%" -f $response.run_id, $response.health_score)