param(
  [string]$OutDir = "$PSScriptRoot\..\.secrets",
  [string]$Host = "localhost"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
  Write-Error "OpenSSL not found. Install OpenSSL and re-run."
}

if (-not (Test-Path $OutDir)) {
  New-Item -ItemType Directory -Path $OutDir | Out-Null
}

$certPath = Join-Path $OutDir "dev-cert.pem"
$keyPath = Join-Path $OutDir "dev-key.pem"

$subject = "/CN=$Host"
& openssl req -x509 -nodes -newkey rsa:2048 -days 365 -keyout $keyPath -out $certPath -subj $subject | Out-Null

Write-Output "Generated: $certPath"
Write-Output "Generated: $keyPath"
