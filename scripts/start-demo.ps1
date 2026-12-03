param([switch] $Build)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    if (!(Test-Path .env)) {
        Copy-Item .env.example .env
        throw 'Created .env. Replace JWT_SECRET and both passwords, then rerun this script.'
    }
    docker info --format '{{.ServerVersion}}'
    if ($LASTEXITCODE -ne 0) { throw 'Start Docker Desktop with its Linux engine, then rerun.' }
    # Inspect resolved values without printing credentials. Compose may also read
    # overrides from the shell environment, not only the .env file.
    $resolvedConfig = docker compose --profile live config --format json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the resolved Compose configuration.' }
    $gatewayEnv = $resolvedConfig.services.'it-ot-gateway'.environment
    $configurationErrors = @()
    if ([System.Text.Encoding]::UTF8.GetByteCount([string]$gatewayEnv.JWT_SECRET) -lt 32 -or $gatewayEnv.JWT_SECRET -clike 'replace-this*') { $configurationErrors += 'JWT_SECRET must be at least 32 bytes and not the example value.' }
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
    Write-Host 'Start presentation at IDS console: http://127.0.0.1:8092/ (default port)'
    Write-Host 'Additional flow console: http://127.0.0.1:8090/demo'
    Write-Host 'Operator HMI: http://127.0.0.1:8090/'
    Write-Host 'Training PLC architecture: http://127.0.0.1:8090/plant'
    Write-Host 'Remote viewer: http://127.0.0.1:8091/ (default port)'
    Write-Host 'IDS dashboard: http://127.0.0.1:8092/ (default port)'
} finally { Pop-Location }
