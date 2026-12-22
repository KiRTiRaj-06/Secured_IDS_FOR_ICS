param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('fdi','replay','flood','rate-change','delayed','integrity','dnp3-source','audit','all')]
    [string] $Scenario
)
$ErrorActionPreference = 'Stop'

function Invoke-BridgeWatchCompose {
    param([string[]] $Arguments)
    & docker compose @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "BridgeWatch Compose operation failed (exit $LASTEXITCODE). Check Docker Desktop and the indicated service."
    }
}

function Get-BridgeWatchConsoleOrigin {
    $published = & docker compose -p bridgewatch-attack-console -f compose.attack-console.yaml port attack-console 8080 2>$null
    if ($LASTEXITCODE -ne 0 -or !$published) { return $null }
    $address = ([string]($published | Select-Object -First 1)).Trim()
    if ($address -notmatch '^127\.0\.0\.1:(\d{1,5})$') {
        throw 'The console must have a loopback-only published port.'
    }
    return "http://$address"
}

function Find-BridgeWatchLocalEvent {
    param($Result)
    if (!$Result.event_id -or $Result.event_id -notmatch '^[a-f0-9]{32}$') {
        throw 'No valid collector event ID was returned.'
    }
    $records = @(
        foreach ($file in @('output/alerts.jsonl','output/alerts.jsonl.previous')) {
            if (!(Test-Path -LiteralPath $file)) { continue }
            foreach ($line in (Select-String -LiteralPath $file -SimpleMatch $Result.event_id)) {
                try { $row = $line.Line | ConvertFrom-Json } catch { continue }
                if ($row.event_id -eq $Result.event_id -and $row.rule_id -eq $Result.rule) {
                    $row
                }
            }
        }
    )
    if ($records.Count -ne 1) {
        throw "Expected one exact event in the retained alerts.jsonl stream; found $($records.Count)."
    }
    $record = $records[0]
    if ($Result.id -and ($record.run_id -ne $Result.id -or $record.scenario -ne 'detector-validation')) {
        throw 'The local record does not match the validation run.'
    }
    if ($Result.network) {
        foreach ($field in @('source_ip','source_port','destination_ip','destination_port')) {
            if ($record.$field -ne $Result.network.$field) {
                throw "The local record does not match the observed MQTT $field."
            }
        }
    } elseif ($Result.destination_port) {
        if ($record.scenario -ne 'connection-validation') {
            throw 'The local record is not a connection validation.'
        }
        foreach ($field in @('source_ip','source_port','destination_ip','destination_port')) {
            if ($record.$field -ne $Result.$field) {
                throw "The local record does not match the observed relay $field."
            }
        }
    }
    return $record
}

Push-Location (Join-Path $PSScriptRoot '..')
try {
    if ($Scenario -eq 'audit') {
        & python -B scripts/check_catalogue_rules.py
        if ($LASTEXITCODE -ne 0) { throw 'Rule evidence audit failed.' }
        return
    }
    & docker info --format '{{.ServerVersion}}' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'Docker Desktop Linux engine is unavailable. Start Docker Desktop and retry.'
    }

    Write-Host 'Starting the isolated validation services and alert collector.'
    $mainArgs = @('-p','ics-secure-ids','-f','compose.yaml','-f','compose.mqtt-viewer.yaml',
                  '--profile','live','up','-d','--no-deps','--wait',
                  'alert-store','detector-validation')
    Invoke-BridgeWatchCompose -Arguments $mainArgs

    $origin = Get-BridgeWatchConsoleOrigin
    $ready = $false
    if ($origin) {
        try {
            $health = Invoke-RestMethod -Uri "$origin/health" -TimeoutSec 3
            $ready = [bool]$health.ready
        } catch { }
    }
    if (!$ready) {
        & (Join-Path $PSScriptRoot 'start-attack-console.ps1')
        $origin = Get-BridgeWatchConsoleOrigin
    } else {
        $consoleArgs = @('-p','bridgewatch-attack-console','-f','compose.attack-console.yaml',
                         'up','-d','--wait','experiment-mqtt','mqtt-validation-bridge','experiment-relay')
        Invoke-BridgeWatchCompose -Arguments $consoleArgs
    }
    if (!$origin) { throw 'The local console has no published loopback address.' }

    $passwordFile = '.secrets/attack-console-password.txt'
    if (!(Test-Path -LiteralPath $passwordFile)) { throw 'The local console password file is missing.' }
    $password = (Get-Content -LiteralPath $passwordFile -Raw).Trim()
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $request = @{
        Method='Post'; WebSession=$session; Headers=@{Origin=$origin}
        ContentType='application/json'; TimeoutSec=12
    }
    $authenticated = $false
    try {
        Invoke-RestMethod @request -Uri "$origin/api/login" -Body (@{password=$password} | ConvertTo-Json -Compress) | Out-Null
        $authenticated = $true
        $password = $null

        $cases = @{
            fdi='FDI-04'; replay='REP-01'; flood='MQTT-08'; 'rate-change'='FDI-05';
            delayed='REP-02'; integrity='INT-01'
        }
        $selected = if ($Scenario -eq 'all') {
            @('fdi','replay','flood','rate-change','delayed','integrity','dnp3-source')
        } else { @($Scenario) }
        foreach ($check in $selected) {
            if ($check -eq 'dnp3-source') {
                $result = Invoke-RestMethod @request -Uri "$origin/api/relay-check" -Body '{}'
            } else {
                $result = Invoke-RestMethod @request -Uri "$origin/api/detector-check" -Body (@{case_id=$cases[$check]} | ConvertTo-Json -Compress)
            }
            if ($result.status -ne 'verified') {
                throw "Detector result for '$check' was not confirmed in alerts.jsonl. Status: $($result.status)."
            }
            $event = Find-BridgeWatchLocalEvent -Result $result
            $output = [ordered]@{
                validation=$check
                status='verified'
                scenario=$event.scenario
                evidence_file='output/alerts.jsonl'
                run_id=$event.run_id
                event_id=$event.event_id
                rule_id=$event.rule_id
                sensor=$event.sensor
                source_ip=$event.source_ip
                source_port=$event.source_port
                destination_ip=$event.destination_ip
                destination_port=$event.destination_port
                validation_transport=$event.evidence.validation_transport
            }
            ConvertTo-Json -InputObject $output -Depth 5
        }
    } finally {
        $password = $null
        if ($authenticated) {
            try { Invoke-RestMethod @request -Uri "$origin/api/logout" -Body '{}' | Out-Null } catch {}
        }
    }
} finally {
    Pop-Location
}
