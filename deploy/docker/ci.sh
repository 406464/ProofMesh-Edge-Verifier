#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ ${GITHUB_ACTIONS:-} == true && ! -e .env && ! -L .env && ! -e ci.yaml && ! -L ci.yaml ]] || exit 2
export COMPOSE_PROJECT_NAME="pmev-ci-$GITHUB_RUN_ID" PMEV_VERSION=ci
unset PMEV_TOKEN PMEV_MEMORY
printf 'PMEV_TOKEN=offline-ci-placeholder\nPMEV_MEMORY=8g\n' >.env
chmod 600 .env
echo 'services: {worker: {command: ["benchmark"], network_mode: none}}' >ci.yaml
export COMPOSE_FILE=compose.yaml:ci.yaml
docker version
docker compose version
docker compose config -q
trap 'docker compose logs --no-color; sudo journalctl -k --grep=apparmor -n 30; docker compose down -v; rm -f .env ci.yaml' EXIT
docker compose up -d
id=$(docker compose ps -aq worker)
test -n "$id"
status=$(docker wait "$id")
docker logs "$id"
test "$status" = 0
docker logs "$id" 2>&1 | grep -F 'leanprover/lean4:v4.36.0'

# A first transient offline heartbeat is silent. Verify that the real
# worker stays up and handles SIGTERM cleanly after native initialization.
echo 'services: {worker: {network_mode: none}}' >ci.yaml
docker compose up -d --pull never --no-build
id=$(docker compose ps -aq worker)
docker exec "$id" sh -ec 'test "$(cat /run/secrets/token)" = offline-ci-placeholder'
env_config=$(docker inspect -f '{{json .Config.Env}}' "$id")
[[ "$env_config" != *"offline-ci-placeholder"* ]]
sleep 5
test "$(docker inspect -f '{{.State.Running}}' "$id")" = true
docker compose stop -t 30 worker
test "$(docker wait "$id")" = 0
logs=$(docker logs "$id" 2>&1)
[[ "$logs" != *"offline-ci-placeholder"* ]]

# Use the existing ignored tests under the same non-root delegation, without
# starting systemd or adding test binaries to the published worker image.
docker build -f "$PWD/Dockerfile" --target suite --output "type=local,dest=$RUNNER_TEMP" ../..
cat > "$RUNNER_TEMP/suite.sh" <<'SH'
#!/bin/sh
export PMEV_TEST_WORKER_ENV=pmt_test_only_not_a_real_token
exec /linux_sandbox --ignored --exact --test-threads=1 \
    host_files_and_the_token_are_out_of_reach network_is_unreachable \
    read_only_inputs_cannot_be_changed_or_replaced memory_bomb_is_killed_quickly \
    timeout_and_cancel_end_the_whole_group
SH
chmod +x "$RUNNER_TEMP/suite.sh"
docker compose run -T --no-deps --rm \
    -v "$RUNNER_TEMP/linux_sandbox:/linux_sandbox:ro" \
    -v "$RUNNER_TEMP/suite.sh:/usr/local/bin/pmev-worker:ro" \
    worker benchmark | tee "$RUNNER_TEMP/report"
grep -F '5 passed' "$RUNNER_TEMP/report"
