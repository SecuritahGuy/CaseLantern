[CmdletBinding()]
param(
    [string]$OutputPath,
    [switch]$ApprovedDisposableLab
)

function New-Capability {
    param([string]$Id, [string]$Label, [string]$Outcome, [string]$ReasonCode, [int]$Observed, [string]$Pointer)
    $value = [ordered]@{
        id = $Id; label = $Label; outcome = $Outcome
        coverage = [ordered]@{ unit = 'checks'; expected = 1; observed = $Observed }
        source_references = @($Pointer)
    }
    if ($ReasonCode) { $value.reason_code = $ReasonCode }
    return [pscustomobject]$value
}

function Get-ServiceObservation {
    try {
        $service = Get-Service -Name 'W3SVC' -ErrorAction Stop
        if ($null -eq $service) { return @{ outcome = 'unavailable'; reason = 'source_unavailable'; finding = $null } }
        $state = [string]$service.Status
        if ($state -notin @('Running', 'Stopped', 'Paused', 'StartPending', 'StopPending', 'ContinuePending', 'PausePending')) {
            return @{ outcome = 'unknown'; reason = 'ambiguous_status_label'; finding = $null }
        }
        return @{ outcome = 'complete'; reason = ''; finding = [pscustomobject][ordered]@{
            capability_id = 'windows.iis.service_state'
            component_id = 'iis-w3svc'
            kind = 'configuration_observation'
            label = "World Wide Web Publishing Service state: $state"
            source_references = @('/findings/0')
        } }
    }
    catch [System.UnauthorizedAccessException] { return @{ outcome = 'access_denied'; reason = 'access_denied'; finding = $null } }
    catch [System.Security.SecurityException] { return @{ outcome = 'blocked'; reason = 'check_blocked'; finding = $null } }
    catch { return @{ outcome = 'unavailable'; reason = 'source_unavailable'; finding = $null } }
}

function Get-AuditChannelObservation {
    param([string]$LogName)
    try {
        $log = Get-WinEvent -ListLog $LogName -ErrorAction Stop
        if ($null -eq $log -or $null -eq $log.IsEnabled -or $log.IsEnabled -isnot [bool]) {
            return @{ outcome = 'unknown'; reason = 'ambiguous_status_label' }
        }
        if (-not $log.IsEnabled) { return @{ outcome = 'disabled'; reason = 'feature_disabled' } }
        return @{ outcome = 'complete'; reason = '' }
    }
    catch [System.UnauthorizedAccessException] { return @{ outcome = 'access_denied'; reason = 'access_denied' } }
    catch [System.Security.SecurityException] { return @{ outcome = 'blocked'; reason = 'check_blocked' } }
    catch { return @{ outcome = 'unavailable'; reason = 'audit_channel_unavailable' } }
}

function Invoke-CaseLanternCollection {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Destination)

    $collectionTime = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
    $service = Get-ServiceObservation
    $serviceCoverage = if ($service.outcome -eq 'complete') { 1 } else { 0 }
    $capabilities = @(
        (New-Capability -Id 'windows.iis.service_state' -Label 'IIS service state' -Outcome $service.outcome -ReasonCode $service.reason -Observed $serviceCoverage -Pointer '/capabilities/0')
    )
    $components = @()
    if ($service.finding) { $components = @([pscustomobject][ordered]@{
        id = 'iis-w3svc'; label = 'World Wide Web Publishing Service'; capability_id = 'windows.iis.service_state'
        source_references = @('/components/0')
    }) }
    $findings = @()
    if ($service.finding) { $findings = @($service.finding) }

    foreach ($spec in @(
        @{ id = 'windows.audit.security.channel_availability'; name = 'Security'; label = 'Security audit channel availability' },
        @{ id = 'windows.audit.system.channel_availability'; name = 'System'; label = 'System audit channel availability' }
    )) {
        $observation = Get-AuditChannelObservation -LogName $spec.name
        $observed = 0
        if ($observation.outcome -eq 'complete') { $observed = 1 }
        $capabilities += (New-Capability -Id $spec.id -Label $spec.label -Outcome $observation.outcome -ReasonCode $observation.reason -Observed $observed -Pointer "/capabilities/$($capabilities.Count)")
    }
    # Keep capability references self-consistent and confined to the export itself.
    if ($service.finding) { $capabilities[0].source_references += '/findings/0' }

    $analysisTime = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
    $document = [pscustomobject][ordered]@{
        schema = 'windows-evidence/v1alpha1'
        provider = [ordered]@{ id = 'caselantern.windows.readonly'; version = '0.4.0' }
        origin = [ordered]@{ kind = 'windows_host_export'; label = ('Windows host assessment ' + [char]0x00E9 + ' read-only') }
        collection_time = [ordered]@{ status = 'known'; time_utc = $collectionTime }
        analysis_time = [ordered]@{ status = 'known'; time_utc = $analysisTime }
        capabilities = @($capabilities)
        components = @($components)
        findings = @($findings)
    }
    $json = ConvertTo-Json -InputObject $document -Depth 10
    $created = $false
    $stream = $null
    try {
        $stream = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $created = $true
        $encoding = New-Object System.Text.UTF8Encoding($false)
        $bytes = $encoding.GetBytes($json + "`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $stream.Dispose(); $stream = $null
    }
    catch {
        if ($stream) { $stream.Dispose() }
        if ($created -and (Test-Path -LiteralPath $Destination -PathType Leaf)) { Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue }
        throw 'collector_output_failed'
    }
    return $document
}

if ($MyInvocation.InvocationName -ne '.') {
    if (-not $ApprovedDisposableLab) { [Console]::Error.WriteLine('approved_disposable_lab_required'); exit 2 }
    if (-not $OutputPath -or $OutputPath -notmatch '^[A-Za-z]:\\') { [Console]::Error.WriteLine('absolute_output_path_required'); exit 2 }
    try { Invoke-CaseLanternCollection -Destination $OutputPath | Out-Null }
    catch { [Console]::Error.WriteLine('collector_failed'); exit 1 }
}
