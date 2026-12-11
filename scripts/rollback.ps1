param(
  [Parameter(Mandatory = $true)][string]$PreviousSha
)
$ErrorActionPreference = 'Stop'
docker image inspect "secure-api:$PreviousSha" | Out-Null
docker tag "secure-api:$PreviousSha" secure-api:current
docker compose up -d --no-build --wait
Set-Content -Path .deploy/current-sha -Value $PreviousSha -NoNewline
Write-Host "Rolled back to $PreviousSha"
