#!/usr/bin/env python3
"""测量 olean 地址锁（preload/aegis_mmap_lock.c）对 Lean 启动的影响。只用于 Linux。

用法：mmap_lock_bench.py LEAN_ROOT COOKED_LIB HOOK_SO

LEAN_ROOT   Lean 4.36.0 安装目录
COOKED_LIB  cook_base_pack.py 输出目录下的 lib/lean
HOOK_SO     cc -O2 -shared -fPIC -o hook.so preload/aegis_mmap_lock.c 的产物
"""

import os
import random
import statistics
import subprocess
import sys
import time

ROUNDS = 40
SOURCE = '''theorem t (a b : Nat) : a + b = b + a := Nat.add_comm a b
#eval do IO.println (((← IO.FS.readFile "/proc/self/status").splitOn "\\n").filter (fun (l : String) => l.startsWith "Rss"))
'''.encode()


def run(lean, env):
    start = time.perf_counter()
    child = subprocess.Popen(
        [lean, '-j', '4', '--stdin'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={'LANG': 'C.UTF-8', **env},
    )
    child.stdin.write(SOURCE)
    child.stdin.close()
    out, err = child.stdout.read().decode(), child.stderr.read().decode()
    _, status, usage = os.wait4(child.pid, 0)
    child.returncode = status
    if status != 0:
        sys.exit(f'lean failed ({status}):\n{out}{err}')
    wall = time.perf_counter() - start
    return wall * 1000, (usage.ru_utime + usage.ru_stime) * 1000, usage.ru_maxrss / 1024, out.strip(), err.strip()


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    root, cooked, hook = sys.argv[1:]
    lean = os.path.join(root, 'bin', 'lean')
    cases = {
        'stock': {},
        'relocated': {'LEAN_PATH': cooked},
        'relocated+hook': {'LEAN_PATH': cooked, 'LD_PRELOAD': hook},
        'stock+hook': {'LD_PRELOAD': hook},
    }
    for env in cases.values():  # 预热页缓存
        run(lean, env)
    results = {name: [] for name in cases}
    for _ in range(ROUNDS):
        for name in random.sample(list(cases), len(cases)):
            results[name].append(run(lean, cases[name]))
    for name, runs in results.items():
        wall = [r[0] for r in runs]
        q1, _, q3 = statistics.quantiles(wall, n=4)
        cpu = statistics.median(r[1] for r in runs)
        rss = statistics.median(r[2] for r in runs)
        print(f'{name:15} wall {statistics.median(wall):.1f} ms ({q1:.1f} to {q3:.1f})  cpu {cpu:.1f} ms  maxrss {rss:.1f} MiB  {runs[0][3]}')
    for name in ('relocated+hook', 'stock+hook'):
        print(name, run(lean, {**cases[name], 'AEGIS_MMAP_LOCK_STATS': '1'})[4])


if __name__ == '__main__':
    main()
