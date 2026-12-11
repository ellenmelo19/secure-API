#!/bin/sh
set -eu
sha=$(git rev-parse --short HEAD)
mkdir -p .deploy
if [ -f .deploy/current-sha ]; then
  cp .deploy/current-sha .deploy/previous-sha
fi
docker build -t "secure-api:$sha" -t secure-api:current .
printf '%s' "$sha" > .deploy/current-sha
docker compose up -d --no-build --wait
echo "Deployed $sha"
