#!/usr/bin/env bash
# Verify the packaged Linux binaries in both rolling-upgrade orders. All
# requests use temporary state, loopback listeners and the test identities.
set -euo pipefail

cd "$(dirname "$0")/../.."
if (( $# < 4 )); then
  echo "usage: $0 old-server old-worker new-server new-worker [additional-old-worker ...]" >&2
  exit 2
fi
: "${PMEV_TEST_LEAN:?point to the Lean 4.36.0 root}"
: "${PMEV_KPROOF_EXPORT:?point to kproof-export}"
: "${PMEV_REPLAY:?point to kproof-replay}"
unset PMEV_WORKER_TOKEN PMEV_R2_UPLOAD_ENDPOINT
for file in "$@"; do
  [[ $file = /* && -f $file && -x $file ]] || {
    echo "supply absolute executable paths" >&2
    exit 2
  }
done
old_server=$1 old_worker=$2 new_server=$3 new_worker=$4
shift 4
export PMEV_PREVIOUS_SERVER="$old_server"
sha256sum "$old_server" "$old_worker" "$new_server" "$new_worker" "$@"
if cmp -s "$old_worker" "$new_worker"; then
  echo "old and new workers must be distinct" >&2
  exit 2
fi
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
check() {
  local server=$1 worker=$2 suite=$3 case_name=$4
  printf 'server %s, worker %s, test %s\n' "$server" "$worker" "$case_name"
  PMEV_TEST_SERVER="$server" PMEV_TEST_WORKER="$worker" \
    cargo test --locked -p pmev-server --test "$suite" -- \
      --ignored --exact "$case_name" --test-threads=1 | tee "$log"
  # Cargo succeeds on an empty filter, which would hide a renamed test.
  grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
}

regular=real_worker_real_lean_real_server_official_only
check "$new_server" "$new_worker" full_chain upgrade_and_rollback_preserve_votes_receipts_and_queued_work
check "$old_server" "$old_worker" full_chain "$regular"
check "$old_server" "$new_worker" full_chain "$regular"
for worker in "$old_worker" "$@" "$new_worker"; do
  check "$new_server" "$worker" full_chain "$regular"
done
check "$new_server" "$new_worker" r2_worker_chain private_pack_to_signed_certificate_to_host_receipt
