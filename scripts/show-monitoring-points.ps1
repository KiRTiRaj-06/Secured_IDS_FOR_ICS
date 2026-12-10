# Report passive sensor evidence from this project's Docker bind mounts.
$root = Split-Path $PSScriptRoot -Parent
$points = @(
    @{ Point='DNP3 relay'; Engine='suricata-dnp3-live'; Follower='dnp3'; Protocol='dnp3' }
    @{ Point='MQTT broker'; Engine='suricata-live'; Follower='mqtt'; Protocol='mqtt' }
    @{ Point='Dashboard gateway'; Engine='suricata-dmz-live'; Follower='dmz'; Protocol='http' }
)
foreach ($p in $points) {
    $eve = Join-Path $root "output/$($p.Engine)/eve.json"
    $heartbeat = Join-Path $root "output/health/$($p.Follower)-follower.json"
    $sample = $null
    if (Test-Path -LiteralPath $eve) {
        foreach ($line in (Get-Content -LiteralPath $eve -Tail 100)) {
            if ($line -notmatch '"event_type"\s*:\s*"stats"') { continue }
            try { $sample = $line | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        }
    }
    $age = $null
    $packets = $null
    $flows = $null
    if ($sample) {
        $age = [math]::Round(([datetimeoffset]::UtcNow - [datetimeoffset]$sample.timestamp).TotalSeconds)
        $packets = $sample.stats.decoder.pkts
        $flows = $sample.stats.app_layer.flow.($p.Protocol)
    }
    $heartbeatAge = $null
    if (Test-Path -LiteralPath $heartbeat) {
        $heartbeatAge = [math]::Round(([datetime]::UtcNow - (Get-Item -LiteralPath $heartbeat).LastWriteTimeUtc).TotalSeconds)
    }
    [pscustomobject]@{
        Point=$p.Point; StatsAgeSec=$age; DecodedPackets=$packets
        ProtocolFlows=$flows; FollowerAgeSec=$heartbeatAge
        Status=if ($null -eq $age -or $age -gt 60 -or $null -eq $heartbeatAge -or $heartbeatAge -gt 60) {'Check logs'} else {'Reporting'}
    }
}
