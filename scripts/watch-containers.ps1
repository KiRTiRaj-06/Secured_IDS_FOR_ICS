param([switch]$Once)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$folder = Join-Path $PWD 'output/health'
[void][IO.Directory]::CreateDirectory($folder)
$target = Join-Path $folder 'containers.json'
$temp = Join-Path $folder ("containers-$PID.tmp")
$format = '{{index .Config.Labels "com.docker.compose.service"}}|{{.Name}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}'
do {
    $ids = @(docker ps -aq --filter 'label=com.docker.compose.project=ics-secure-ids')
    if ($LASTEXITCODE -eq 0 -and $ids.Count) {
        $rows = @(docker inspect --format $format @ids)
        if ($LASTEXITCODE -eq 0) {
            $services = @(foreach ($row in $rows) {
                $service,$name,$state,$health,$ips = $row -split '\|',5
                [ordered]@{service=$service; container=$name.TrimStart('/'); state=$state; health=$health; addresses=@($ips.Trim() -split ' ' | Where-Object {$_})}
            })
            $snapshot = @{observed=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); services=$services}
            [IO.File]::WriteAllText($temp, ($snapshot | ConvertTo-Json -Depth 5 -Compress))
            if ([IO.File]::Exists($target)) { [IO.File]::Move($temp,$target,$true) } else { [IO.File]::Move($temp,$target) }
        }
    }
    if (!$Once) { Start-Sleep -Seconds 5 }
} while (!$Once)
