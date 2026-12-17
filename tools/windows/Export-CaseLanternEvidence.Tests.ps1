Describe 'CaseLantern Windows evidence collector mocks' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        . (Join-Path $PSScriptRoot 'Export-CaseLanternEvidence.ps1')
        if (-not $env:CASE_LANTERN_BIN -or -not (Test-Path -LiteralPath $env:CASE_LANTERN_BIN -PathType Leaf)) { throw 'case_lantern_binary_required' }

        function Invoke-MockedExport {
            param([string]$Name)
            $path = Join-Path $TestDrive "$Name.json"
            $document = Invoke-CaseLanternCollection -Destination $path
            $json = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($json.schema -ne 'windows-evidence/v1alpha1') { throw 'wrong schema' }
            if ($json.capabilities.Count -ne 3) { throw 'capability array was not preserved' }
            # Exercise a non-ASCII origin label in the synthetic import only.
            $json.origin.label = 'Synthetic Windows assessment ' + [char]0x00E9
            [IO.File]::WriteAllText($path, ($json | ConvertTo-Json -Depth 20), [Text.UTF8Encoding]::new($false))
            foreach ($capability in $json.capabilities) {
                foreach ($pointer in $capability.source_references) {
                    if (-not $pointer.StartsWith('/')) { throw 'unsafe source reference' }
                }
            }
            $reportDir = Join-Path $TestDrive "report-$Name"
                & $env:CASE_LANTERN_BIN import --input $path --out $reportDir
                if ($LASTEXITCODE -ne 0) { throw 'Go importer rejected generated export' }
                $report = [IO.File]::ReadAllText((Join-Path $reportDir 'report.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
                if ($report.evidence.origin_label.IndexOf([char]0x00E9) -lt 0) { throw 'Unicode label was not preserved' }
                if ($report.incident -ne 'undetermined') { throw 'Routine observations triggered incident review' }
                if ($report.source_kind -ne 'windows_evidence') { throw 'unexpected report source kind' }
                $html = [IO.File]::ReadAllText((Join-Path $reportDir 'report.html'), [Text.Encoding]::UTF8)
                if ($html.Contains('CASE_LANTERN_PRIVATE')) { throw 'private marker leaked to HTML' }
                if ($json.findings.Count -gt 0 -and $report.findings[0].capability_id -ne 'windows.iis.service_state') { throw 'finding capability attribution was lost' }
            return $json
        }
    }

    It 'exports successful service and channel checks with exact observations' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Get-WinEvent { [pscustomobject]@{ IsEnabled = $true } }
        $json = Invoke-MockedExport 'success'
        $json.capabilities[0].outcome | Should -Be 'complete'
        $(@($json.findings).Count) | Should -Be 1
        $json.findings[0].label | Should -Be 'World Wide Web Publishing Service state: Running'
    }

    It 'preserves denied access and continues other checks' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Get-WinEvent { if ($ListLog -eq 'Security') { throw [System.UnauthorizedAccessException]::new('private') }; [pscustomobject]@{ IsEnabled = $true } }
        $json = Invoke-MockedExport 'denied'
        $json.capabilities[1].outcome | Should -Be 'access_denied'
        $json.capabilities[2].outcome | Should -Be 'complete'
    }

    It 'preserves missing channels without leaking exception text' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Get-WinEvent { if ($ListLog -eq 'Security') { throw [System.IO.FileNotFoundException]::new('C:\private\eventlog') }; [pscustomobject]@{ IsEnabled = $true } }
        $json = Invoke-MockedExport 'missing'
        $json.capabilities[1].outcome | Should -Be 'unavailable'
        $raw = [IO.File]::ReadAllText((Join-Path $TestDrive 'missing.json'), [Text.Encoding]::UTF8)
        $raw.Contains('C:\private') | Should -Be $false
    }

    It 'preserves disabled channels' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Get-WinEvent { [pscustomobject]@{ IsEnabled = $false } }
        $json = Invoke-MockedExport 'disabled'
        $json.capabilities[1].outcome | Should -Be 'disabled'
        $json.capabilities[1].reason_code | Should -Be 'feature_disabled'
    }

    It 'preserves application blocked checks' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Get-WinEvent { if ($ListLog -eq 'Security') { throw [System.Security.SecurityException]::new('blocked') }; [pscustomobject]@{ IsEnabled = $true } }
        $json = Invoke-MockedExport 'blocked'
        $json.capabilities[1].outcome | Should -Be 'blocked'
        $json.capabilities[2].outcome | Should -Be 'complete'
    }

    It 'keeps ambiguous structured status unknown' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Get-WinEvent { [pscustomobject]@{ IsEnabled = $null } }
        $json = Invoke-MockedExport 'ambiguous'
        $json.capabilities[1].outcome | Should -Be 'unknown'
        $json.capabilities[1].reason_code | Should -Be 'ambiguous_status_label'
    }

    It 'retains partial evidence and empty finding arrays' {
        Mock Get-Service { throw [System.IO.FileNotFoundException]::new('private') }
        Mock Get-WinEvent { [pscustomobject]@{ IsEnabled = $true } }
        $json = Invoke-MockedExport 'partial'
        $json.capabilities[0].outcome | Should -Be 'unavailable'
        $raw = [IO.File]::ReadAllText((Join-Path $TestDrive 'partial.json'), [Text.Encoding]::UTF8)
        ($raw -match '"findings"\s*:\s*\[\s*\]') | Should -Be $true
        ($raw -match '"components"\s*:\s*\[\s*\]') | Should -Be $true
    }

    It 'preserves mixed outcomes in one export' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Stopped' } }
        Mock Get-WinEvent { if ($ListLog -eq 'Security') { throw [System.UnauthorizedAccessException]::new('private') }; [pscustomobject]@{ IsEnabled = $false } }
        $json = Invoke-MockedExport 'mixed'
        $json.capabilities[0].outcome | Should -Be 'complete'
        $json.capabilities[1].outcome | Should -Be 'access_denied'
        $json.capabilities[2].outcome | Should -Be 'disabled'
    }

    It 'refuses to overwrite an existing destination' {
        $path = Join-Path $TestDrive 'existing.json'
        Set-Content -LiteralPath $path -Value 'preserve-me'
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Get-WinEvent { [pscustomobject]@{ IsEnabled = $true } }
        { Invoke-CaseLanternCollection -Destination $path } | Should -Throw 'collector_output_failed'
        (Get-Content -LiteralPath $path -Raw).Trim() | Should -Be 'preserve-me'
    }
}
