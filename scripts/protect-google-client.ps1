param([Parameter(Mandatory = $true)][string]$Source)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

$bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Source).Path)
$file = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
$client = $file.installed
if (-not $client) { $client = $file.web }
if (-not $client.client_id -or -not $client.client_secret) {
    throw 'That file does not hold a Google client ID and secret.'
}

$folder = Join-Path $env:USERPROFILE '.eagleblocker'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
$target = Join-Path $folder 'google-client'
$sealed = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
[IO.File]::WriteAllText($target, [Convert]::ToBase64String($sealed))
Write-Output "Saved, encrypted for this Windows account: $target"
