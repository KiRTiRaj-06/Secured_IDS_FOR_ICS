param()
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $folder = New-Item -ItemType Directory -Path '.secrets' -Force
    $passwordPath = Join-Path $folder.FullName 'attack-console-password.txt'
    if (!(Test-Path -LiteralPath $passwordPath)) {
        $bytes = New-Object byte[] 24
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $file = [System.IO.File]::Open($passwordPath, 'CreateNew', 'Write', 'None')
        try {
            $text = [Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String($bytes))
            $file.Write($text, 0, $text.Length)
        } finally { $file.Dispose() }
    }
    docker compose -p bridgewatch-attack-console -f compose.attack-console.yaml up --build -d --wait
    if ($LASTEXITCODE -ne 0) { throw 'Attack Console startup failed.' }
    $address = docker compose -p bridgewatch-attack-console -f compose.attack-console.yaml port attack-console 8080
    Write-Host "Attack Console  http://$address/"
    Write-Host "Local password file  $passwordPath"
} finally { Pop-Location }
