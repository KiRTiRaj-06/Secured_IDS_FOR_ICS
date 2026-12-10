$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $secret = '.secrets/mqtt-viewer.psk'
    if (!(Test-Path -LiteralPath $secret)) {
        [void][IO.Directory]::CreateDirectory((Join-Path $PWD '.secrets'))
        $bytes = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $hex = [BitConverter]::ToString($bytes).Replace('-', '')
        $stream = [IO.File]::Open((Join-Path $PWD $secret), 'CreateNew', 'Write', 'None')
        try {
            $line = [Text.Encoding]::ASCII.GetBytes("enterprise-viewer:${hex}`n")
            $stream.Write($line, 0, $line.Length)
        } finally { $stream.Dispose() }
    }
    $compose = @('compose','-f','compose.yaml','-f','compose.mqtt-viewer.yaml')
    docker @compose up -d --no-deps mqtt-viewer-broker
    if ($LASTEXITCODE) { throw 'Could not start viewer broker.' }
    $id = 'viewer-check-' + [guid]::NewGuid().ToString('N').Substring(0,10)
    docker @compose run --rm --no-deps mqtt-viewer-check $id
    if ($LASTEXITCODE) { throw 'Viewer read or publish-denial check failed.' }
    $log = docker @compose logs --no-color --since 2m mqtt-viewer-broker
    $event = $log | Select-String -SimpleMatch "Denied PUBLISH from $id "
    if (!$event) { throw 'Broker denial missing for this run.' }
    $event.Line
} finally { Pop-Location }
