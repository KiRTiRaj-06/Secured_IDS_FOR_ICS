param([Parameter(Mandatory=$true)][ValidateSet('fdi','replay','flood','topic','dnp3-cold','dnp3-warm','dnp3-write','dnp3-select','dnp3-operate','dnp3-flood','api-scrape','api-rate','login')][string]$Scenario)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $module = 'ics_ids.lab_scenarios'
    if ($Scenario -in @('fdi','replay','flood','topic')) { $module = 'ics_ids.live_attack' }
    docker compose run --rm --no-deps detector python -m $module --scenario $Scenario
    if ($LASTEXITCODE -ne 0) { throw 'Attack did not complete; inspect the output above.' }
} finally { Pop-Location }
