param(
  [string]$Bind = "127.0.0.1:8080",
  [int]$WaitSeconds = 30
)

$ErrorActionPreference = "Stop"

$serverScript = "$PSScriptRoot\run-server-mysql.ps1"

Start-Process -FilePath "powershell" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$serverScript`" -Bind $Bind" -WindowStyle Hidden | Out-Null

$deadline = (Get-Date).AddSeconds($WaitSeconds)
$healthUrl = "http://$Bind/health"

while ((Get-Date) -lt $deadline) {
  try {
    $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2
    if ($resp.status) {
      Write-Output "Health OK: $($resp.status)"
      exit 0
    }
  } catch {
    Start-Sleep -Seconds 1
  }
}

Write-Error "Health check failed after ${WaitSeconds}s"
exit 1
