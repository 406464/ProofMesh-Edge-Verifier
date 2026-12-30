#!/bin/sh
set -eu

if [ "$(cat /proc/self/attr/current)" != "pmev-worker (enforce)" ]; then
    echo "Load the enforcing pmev-worker AppArmor profile before starting Compose." >&2
    exit 1
fi

case "${1:-}" in
    self-check) exec setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs pmev-worker self-check ;;
    start|benchmark) ;;
    *) echo "expected start, benchmark or self-check" >&2; exit 2 ;;
esac

# Only delegate a child of this container's private cgroup. No host mounts.
cg=/sys/fs/cgroup
if [ "$(cat /proc/self/cgroup)" != "0::/" ] || [ ! -w "$cg/cgroup.subtree_control" ]; then
    echo "PMEV needs a writable private cgroup v2 namespace. Use the native worker on unsupported hosts." >&2
    exit 1
fi
limit=$(cat "$cg/memory.max")
if [ "$(cat "$cg/memory.swap.max")" != 0 ] || [ "$limit" = max ]; then
    echo "PMEV requires a finite memory limit and swap disabled." >&2
    exit 1
fi
mkdir "$cg/worker"
echo "$$" > "$cg/worker/cgroup.procs"
echo '+memory +pids' > "$cg/cgroup.subtree_control"
cd "$cg/worker"
chown 1000:1000 . cgroup.procs cgroup.threads cgroup.subtree_control
cd "$HOME"

# Drop privileges before reading configuration, credentials or toolchains.
exec setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs \
    /bin/sh -ec '
        umask 077
        pmev-worker benchmark
        if [ "$1" = start ]; then
            exec pmev-worker start
        fi
    ' worker "$1"
