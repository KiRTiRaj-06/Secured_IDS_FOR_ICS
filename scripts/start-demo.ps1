param([switch] $Build)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
$previousFieldSetting = $env:EXPECT_FIELD
try {
    $env:EXPECT_FIELD = '1'
    if (!(Test-Path .env)) {
        Copy-Item .env.example .env
        throw 'Created .env. Replace both dashboard passwords, then rerun this script.'
    }
    docker info --format '{{.ServerVersion}}'
    if ($LASTEXITCODE -ne 0) { throw 'Start Docker Desktop with its Linux engine, then rerun.' }
    # Inspect resolved values without printing credentials. Compose may also read
    # overrides from the shell environment, not only the .env file.
    $resolvedConfig = docker compose --profile live config --format json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the resolved Compose configuration.' }
    $gatewayEnv = $resolvedConfig.services.'it-ot-gateway'.environment
    $configurationErrors = @()
    if (([string]$gatewayEnv.DASHBOARD_VIEWER_PASSWORD).Length -lt 12 -or $gatewayEnv.DASHBOARD_VIEWER_PASSWORD -clike 'replace-this*') { $configurationErrors += 'DASHBOARD_VIEWER_PASSWORD must have at least 12 characters and not be the example value.' }
    if (([string]$gatewayEnv.DASHBOARD_ADMIN_PASSWORD).Length -lt 12 -or $gatewayEnv.DASHBOARD_ADMIN_PASSWORD -clike 'replace-this*') { $configurationErrors += 'DASHBOARD_ADMIN_PASSWORD must have at least 12 characters and not be the example value.' }
    if ($gatewayEnv.DASHBOARD_VIEWER_PASSWORD -ceq $gatewayEnv.DASHBOARD_ADMIN_PASSWORD) { $configurationErrors += 'Viewer and admin passwords must differ.' }
    if ($gatewayEnv.DASHBOARD_VIEWER_USER -ceq $gatewayEnv.DASHBOARD_ADMIN_USER) { $configurationErrors += 'Viewer and admin usernames must differ.' }
    if ($configurationErrors.Count) { throw ($configurationErrors -join "`n") }
    $demoArgs = @('compose', '--profile', 'live', '--profile', 'dnp3-live', '--profile', 'nids', '--profile', 'evidence', 'up', '-d')
    if ($Build) { $demoArgs += '--build' }
    & docker @demoArgs
    if ($LASTEXITCODE -ne 0) { throw 'Lab startup failed. Inspect docker compose logs.' }
    # Namespace-sharing observers must follow any recreated broker/relay/gateway.
    docker compose --profile live --profile dnp3-live --profile nids --profile evidence up -d --no-deps --force-recreate suricata-live suricata-dnp3-live suricata-dmz-live capture-dnp3 capture-mqtt capture-dmz
    if ($LASTEXITCODE -ne 0) { throw 'Observer attachment failed.' }
    try {
        & (Join-Path $PSScriptRoot 'start-live-packets.ps1') -Project $resolvedConfig.name
    } catch {
        Write-Warning "Live packet map collector: $($_.Exception.Message)"
    }
    $hmiPort = $resolvedConfig.services.'local-web'.ports | Where-Object target -eq 8090 | Select-Object -ExpandProperty published
    $idsPort = $resolvedConfig.services.'local-web'.ports | Where-Object target -eq 8092 | Select-Object -ExpandProperty published
    $ca = docker compose --profile live exec -T enterprise-proxy cat /data/caddy/pki/authorities/local/root.crt
    if ($LASTEXITCODE -ne 0) { throw 'Could not export the local demo CA certificate.' }
    New-Item -ItemType Directory -Path .secrets -Force | Out-Null
    $ca | Set-Content -LiteralPath .secrets/bridgewatch-demo-ca.crt -Encoding ascii
    Write-Host 'Public lab CA: .secrets/bridgewatch-demo-ca.crt'
    Write-Host "Operator HMI: https://localhost:$hmiPort/"
    Write-Host "Training plant: https://localhost:$hmiPort/plant"
    Write-Host "Guided demo: https://localhost:$hmiPort/demo"
    Write-Host "BridgeWatch IDS: https://localhost:$idsPort/"
    Write-Host 'Enterprise viewer: https://localhost:8443/'
} finally {
    $env:EXPECT_FIELD = $previousFieldSetting
    Pop-Location
}
