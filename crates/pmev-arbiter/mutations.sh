#!/bin/bash
# Removes one safeguard at a time from a copy of the workspace. The tests have to notice each.
# Usage: crates/pmev-arbiter/mutations.sh <empty scratch directory>
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
copy=${1:?scratch directory}
mkdir -p "$copy"
tar -C "$repo" --exclude=./target --exclude=./.git -cf - . | tar -C "$copy" -xf -
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$copy/target}
failed=0

mutate() { # name, file, extended sed expression over the whole file
    local file=$copy/crates/pmev-arbiter/src/$2 original=$repo/crates/pmev-arbiter/src/$2 log
    cp "$original" "$file"
    sed -E -z -i "$3" "$file"
    if cmp -s "$original" "$file"; then
        echo "$1: does not apply"
        failed=1
        return
    fi
    log=$(cd "$copy" && cargo test -p pmev-arbiter --lib -- \
        final_review kernel_pool official_replay 2>&1 || true)
    cp "$original" "$file"
    if grep -q '^test result: FAILED' <<<"$log"; then
        echo "$1: caught, $(grep -c '^test .*FAILED$' <<<"$log") tests"
    else
        echo "$1: NOT caught"
        tail -n 20 <<<"$log"
        failed=1
    fi
}

mutate "no official replay" final_review.rs \
    's/let official = self\.kernels\.replay\([^;]*;/let official: Result<ReplayAccepted, ReplayFailure> = Ok(ReplayAccepted::for_test(staged.sha256(), \&locked.roots));/g'
mutate "no sieve" final_review.rs \
    's/let sieve = self\.kernels\.check\([^;]*;/let sieve: Option<Result<KernelAccepted, KernelFailure>> = Some(Ok(KernelAccepted::for_test(staged.sha256(), \&locked.roots)));/'
mutate "disagreement blames the worker" final_review.rs \
    's/Basis::Evidence \| Basis::Statement => true,/Basis::Evidence | Basis::Statement | Basis::Disagreement => true,/; s/Basis::Guard \| Basis::Disagreement \| Basis::Infrastructure => false/Basis::Guard | Basis::Infrastructure => false/'
mutate "rejection without confirmation" final_review.rs \
    's/if self\.needs_confirmation\(\) \{/if false {/'
mutate "no samples before service" official_replay.rs \
    's/self\.prove\(process, watch\)/self.prove(process, watch).or(Ok(()))/'
mutate "processes never retire" official_replay.rs \
    's/process\.proofs >= engine\.config\.proofs_per_process\.get\(\)/false/'
mutate "unfinished proof keeps its process" official_replay.rs \
    's/matches!\(reply, Reply::Error\(_\)\)/false/'
exit $failed
