$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $rtu = docker compose --profile dnp3-live ps -q dnp3-outstation
    if (!$rtu) { throw 'Start the DNP3 outstation first.' }
    $ip = docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $rtu
    if ($LASTEXITCODE -ne 0 -or !$ip) { throw 'Could not find the outstation address.' }
    docker compose --profile live exec -T enterprise-proxy cat /data/caddy/pki/authorities/local/root.crt |
        docker compose --profile live exec -T it-client python -c "import sys,pathlib; pathlib.Path('/tmp/ics-lab-root.pem').write_bytes(sys.stdin.buffer.read())"
    if ($LASTEXITCODE -ne 0) { throw 'Could not provision the public lab CA.' }
    docker compose --profile dnp3-live exec -T dnp3-tap python -c "import socket,sys; socket.create_connection((sys.argv[1],20000),timeout=3).close()" $ip
    if ($LASTEXITCODE -ne 0) { throw 'RTU listener unavailable from the allowed plant network.' }
    # Supply the lab viewer identity only to the check; never print credentials.
    $response = docker compose --profile live exec -T it-ot-gateway python -c "import json,os; print(json.dumps(dict(username=os.environ['DASHBOARD_VIEWER_USER'],password=os.environ['DASHBOARD_VIEWER_PASSWORD'])))" |
        docker compose --profile live exec -T it-client python /checks/check_enterprise_view.py $ip /tmp/ics-lab-root.pem
    if ($LASTEXITCODE -ne 0) { throw 'Enterprise access check failed.' }
    $result = $response | ConvertFrom-Json
    $event = Get-Content -LiteralPath output/alerts.jsonl -Tail 100 | ConvertFrom-Json |
        Where-Object { $_.sensor -eq 'enterprise-proxy' -and $_.rule_id -eq 'OT-DMZ-ROUTE-DENIED-001' -and $_.request_id -eq $result.request_id -and $_.status -eq 403 }
    if (@($event).Count -ne 1) { throw 'Expected exactly one matching proxy denial in alerts.jsonl.' }
    $response
} finally {
    Pop-Location
}
