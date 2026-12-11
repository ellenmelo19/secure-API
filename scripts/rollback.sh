#!/bin/sh
set -eu
if [ -z "${1:-}" ]; then
  echo "usage: scripts/rollback.sh <previous-sha>" >&2
  exit 1
fi
docker image inspect "secure-api:$1" >/dev/null
docker tag "secure-api:$1" secure-api:current
docker compose up -d --no-build --wait
mkdir -p .deploy
printf '%s' "$1" > .deploy/current-sha
echo "Rolled back to $1"
