#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ ${GITHUB_ACTIONS:-} == true && ! -e token && ! -L token && ! -e ci.yaml && ! -L ci.yaml ]] || exit 2
export COMPOSE_PROJECT_NAME="pmev-ci-$GITHUB_RUN_ID" PMEV_MEMORY=6g PMEV_VERSION=ci
printf '%s\n' 'offline-ci-placeholder' >token
chmod 600 token
echo 'services: {worker: {command: ["benchmark"], network_mode: none}}' >ci.yaml
export COMPOSE_FILE=compose.yaml:ci.yaml
docker version
docker compose version
docker compose config -q
trap 'docker compose logs --no-color; sudo journalctl -k --grep=apparmor -n 30; docker compose down -v; rm -f token ci.yaml' EXIT
docker compose up -d
id=$(docker compose ps -aq worker)
test -n "$id"
status=$(docker wait "$id")
docker logs "$id"
test "$status" = 0
docker logs "$id" 2>&1 | grep -F 'leanprover/lean4:v4.36.0'

# Run the real startup path without contacting a centre. A failed heartbeat
# proves the worker got past token loading, configuration and the live probe.
echo 'services: {worker: {network_mode: none}}' >ci.yaml
docker compose up -d --pull never --no-build
for attempt in {1..30}; do
    logs=$(docker compose logs --no-color worker)
    if [[ "$logs" == *"heartbeat failed"* ]]; then break; fi
    sleep 1
done
[[ "$logs" == *"heartbeat failed"* && "$logs" != *"offline-ci-placeholder"* ]]
docker compose stop worker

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
