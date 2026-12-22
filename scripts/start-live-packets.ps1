param(
    [string] $Project = 'ics-secure-ids',
    [string] $Distribution
)

$ErrorActionPreference = 'Stop'
if (!$Distribution) {
    $Distribution = wsl.exe --list --quiet |
        ForEach-Object { ($_ -replace "`0", '').Trim() } |
        Where-Object { $_ -and $_ -notlike 'docker-desktop*' } |
        Select-Object -First 1
}
if (!$Distribution) { throw 'The live packet map needs a WSL distribution with Docker Desktop integration and Python 3.' }

$unit = "$Project-live-packets"
$state = wsl.exe -d $Distribution -- systemctl --user show --property=ActiveState --value $unit
if ($LASTEXITCODE -eq 0 -and $state.Trim() -eq 'active') { return }

$image = "$Project-capture-dnp3"
wsl.exe -d $Distribution --exec docker image inspect --format '{{.Id}}' $image | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Enable Docker Desktop integration in this WSL distribution and build the demo capture image.' }

$scriptPath = Join-Path $PSScriptRoot 'live_packet_capture.py'
$linuxPath = wsl.exe -d $Distribution --exec wslpath -u $scriptPath.Replace('\', '/')
if ($LASTEXITCODE -ne 0 -or !$linuxPath) { throw 'WSL could not resolve the packet collector path.' }
wsl.exe -d $Distribution --exec systemd-run --user --collect "--unit=$unit" `
    --property=ExitType=cgroup --property=TimeoutStopSec=20s `
    python3 $linuxPath.Trim() --project $Project --image $image
if ($LASTEXITCODE -ne 0) { throw 'Could not start the WSL packet collector.' }
