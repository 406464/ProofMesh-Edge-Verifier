set -u; cd "$(dirname "$0")"
export CARGO_TARGET_DIR=$HOME/target/review-foundation CARGO_BUILD_JOBS=4
cargo build --release 2>&1 | tail -20; B=$CARGO_TARGET_DIR/release/sbx; [ -x $B ] || exit 1
S="systemd-run --user --scope -q -p Delegate=yes"
echo "== two"; $S $B two
echo "== hold, kill -9"; $S --unit=sbxhold bash -c "$B hold & echo \$! > /tmp/sbx.pid; sleep 30" & sleep 3
P=$(cat /tmp/sbx.pid); CG=$(find /sys/fs/cgroup/user.slice -type d -name "pmev-job-$P-*"); echo "job cgroup: $CG"; pgrep -af "sleep 777"
kill -9 $P; for t in 0.1 1 3; do sleep $t; echo "after $t:"; pgrep -af "sleep 777" || echo none; done; ls -d $CG; ls -d /tmp/sbx-$P-* ; grep -c sbx- /proc/mounts
echo "== restart in same scope (from supervisor leaf)"; D=$(dirname "$CG"); cat $D/pmev-supervisor/cgroup.procs | head; 
echo $$ > $D/pmev-supervisor/cgroup.procs 2>/dev/null && { $B init; ls -d $D/pmev-job-* 2>/dev/null || echo "stale gone"; }
systemctl --user stop sbxhold.scope; rm -rf /tmp/sbx-*; rm -f /tmp/sbx.pid
