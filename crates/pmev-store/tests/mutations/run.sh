#!/usr/bin/env bash
# Undo one fix at a time in a copy of the repository and expect the tests to fail.
# Usage: bash crates/pmev-store/tests/mutations/run.sh [name ...]
# Needs git, tar and cargo. The copy goes to a temporary directory and is removed.
# CARGO_TARGET_DIR is honored; without it the build output goes to the copy as well.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
# Files deleted in the working tree are still listed by git.
cd "$repo"
git ls-files -coz --exclude-standard | while IFS= read -r -d "" file; do
    if [ -e "$file" ]; then printf "%s\0" "$file"; fi
done | tar --null -T - -cf - | tar -xf - -C "$copy"
cd "$copy"
git init -q .
# Cargo goes by the time of the file, and may find the output of an earlier run.
check() {
    find crates/pmev-store/src -name "*.rs" -exec touch {} +
    cargo test -p pmev-store --test store > "$copy/log.txt" 2>&1
}
if ! check; then tail -n 40 "$copy/log.txt"; echo "the tests fail without any change"; exit 1; fi
missed=0
if [ $# -eq 0 ]; then set -- $(cd "$here" && ls *.patch | sed "s/\.patch$//"); fi
for name in "$@"; do
    if ! git apply --directory=crates/pmev-store "$here/$name.patch"; then
        echo "STALE   $name"; missed=1; continue
    fi
    if check; then
        echo "MISSED  $name"; missed=1
    elif grep -q "^test result: FAILED" "$copy/log.txt"; then
        echo "caught  $name: $(grep -c "\.\.\. FAILED$" "$copy/log.txt") failing"
    else
        echo "BROKEN  $name does not compile"; missed=1
    fi
    git apply -R --directory=crates/pmev-store "$here/$name.patch"
done
exit $missed
