$ErrorActionPreference = 'Stop'
$sha = (git rev-parse --short HEAD).Trim()
New-Item -ItemType Directory -Force -Path .deploy | Out-Null
if (Test-Path .deploy/current-sha) {
  Copy-Item .deploy/current-sha .deploy/previous-sha -Force
}
docker build -t "secure-api:$sha" -t secure-api:current .
Set-Content -Path .deploy/current-sha -Value $sha -NoNewline
docker compose up -d --no-build --wait
Write-Host "Deployed $sha"
