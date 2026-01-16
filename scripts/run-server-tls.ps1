param(
  [string]$Bind = "127.0.0.1:8443",
  [string]$Cert = "$PSScriptRoot\..\.secrets\dev-cert.pem",
  [string]$Key = "$PSScriptRoot\..\.secrets\dev-key.pem"
)

$ErrorActionPreference = "Stop"

$env:SCVS_BIND_ADDR = $Bind

if (-not (Test-Path $Cert) -or -not (Test-Path $Key)) {
  & "$PSScriptRoot\gen-dev-cert.ps1" -OutDir "$PSScriptRoot\..\.secrets" -Host "localhost" | Out-Null
}

$env:SCVS_TLS_CERT = (Resolve-Path $Cert)
$env:SCVS_TLS_KEY = (Resolve-Path $Key)

if (-not $env:SCVS_REQUIRE_AUTH) { $env:SCVS_REQUIRE_AUTH = "true" }
if (-not $env:SCVS_API_KEYS) { $env:SCVS_API_KEYS = "token-read:read,token-write:write,token-approve:approve" }
if (-not $env:SCVS_MULTI_TENANT) { $env:SCVS_MULTI_TENANT = "true" }
if (-not $env:SCVS_TENANTS) { $env:SCVS_TENANTS = "team-a,team-b" }
if (-not $env:SCVS_REQUIRE_TENANT) { $env:SCVS_REQUIRE_TENANT = "true" }
if (-not $env:SCVS_SCHEMA_PATH) { $env:SCVS_SCHEMA_PATH = (Resolve-Path "$PSScriptRoot\..\..\configs\schema.json") }
if (-not $env:SCVS_POLICY_PATH) { $env:SCVS_POLICY_PATH = (Resolve-Path "$PSScriptRoot\..\..\configs\policy.json") }
if (-not $env:SCVS_PROTECTED_REFS) { $env:SCVS_PROTECTED_REFS = "prod" }
if (-not $env:SCVS_MYSQL_URL) { $env:SCVS_MYSQL_URL = "mysql://scvs:scvs@127.0.0.1:3306/scvs_meta" }

Set-Location (Resolve-Path "$PSScriptRoot\..")

cargo run --bin scvs-server
