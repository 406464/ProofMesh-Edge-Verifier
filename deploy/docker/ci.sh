#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
export PMEV_MEMORY=6g PMEV_VERSION=ci
printf '%s\n' 'offline-ci-placeholder' >token
chmod 600 token
echo 'services: {worker: {command: ["benchmark"]}}' >ci.yaml
export COMPOSE_FILE=compose.yaml:ci.yaml
docker version
docker compose version
docker compose config -q
trap 'docker compose logs --no-color; sudo journalctl -k --grep=apparmor -n 30; docker compose down -v' EXIT
docker compose build worker
docker compose up -d --no-build --pull never
id=$(docker compose ps -aq worker)
test -n "$id"
status=$(docker wait "$id")
docker logs "$id"
test "$status" = 0
docker logs "$id" 2>&1 | grep -F 'leanprover/lean4:v4.36.0'
