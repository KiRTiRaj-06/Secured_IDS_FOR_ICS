param([ValidateSet('process-simulator','dnp3-outstation')][string]$Service='process-simulator')
# A controlled availability fault, not a claim that a protocol request caused it.
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
$paused = $false
try {
    Write-Host "Controlled availability fault: pausing $Service for 18 seconds."
    docker compose --profile live --profile dnp3-live pause $Service
    if ($LASTEXITCODE -ne 0) { throw 'Could not pause the lab service.' }
    $paused = $true
    Start-Sleep -Seconds 18
} finally {
    if ($paused) {
        docker compose --profile live --profile dnp3-live unpause $Service
        if ($LASTEXITCODE -ne 0) { Write-Error "Recovery failed. Run: docker compose --profile live --profile dnp3-live unpause $Service" }
    }
    Pop-Location
}
