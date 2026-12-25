# pmev-worker 测试与现状

边缘节点的源码在 `crates/pmev-worker`。`loop_runner.rs` 负责领单、续租和提交，`lean_engine.rs` 负责取包、拼工作区和运行 Lean，`verdict.rs` 把 Lean 的输出归类为结果。自升级见 `deploy/release/README.md`。

## 常规测试

```
cargo clippy -p pmev-worker --all-targets -- -D warnings
cargo test -p pmev-worker
```

不需要 Lean，也不联网：中心由测试内的假服务扮演。

## 真机测试

这组测试用真实的沙箱、Lean 和导出程序跑完整流程，默认忽略。需要两个环境变量：

| 变量 | 内容 | 来源 |
|---|---|---|
| `PMEV_TEST_LEAN` | Lean 4.36.0 的安装目录，下面有 `bin` 和 `lib` | <https://github.com/leanprover/lean4/releases/tag/v4.36.0> |
| `PMEV_TEST_EXPORT` | `kproof-export` 程序，所在目录里不能有别的文件 | 见 `tools/kproof-export/README.md` |

Windows：

```
$env:PMEV_TEST_LEAN = '<目录>'; $env:PMEV_TEST_EXPORT = '<程序>'
cargo test -p pmev-worker real_ -- --ignored --nocapture --test-threads=1
```

Windows 沙箱会给 Lean 目录永久加一条只读权限，请用专用副本。副本可以删去 `src`、`include`、`share` 以及 `.a`、`.ilean`、`.c`、`.h`、`.lib` 文件，剩约 2.5 GB。

Linux 上要以普通用户运行，并处在可委派的 cgroup 里：

```
systemd-run --user --scope -p Delegate=yes -- \
  cargo test -p pmev-worker real_ -- --ignored --nocapture --test-threads=1
```

## 在高负载下查偶发失败

先 `cargo test -p pmev-worker --no-run` 得到测试程序，进入 `crates/pmev-worker`，再执行：

```
for i in $(seq 48); do (while :; do :; done) & done
for i in $(seq 6); do <测试程序> || echo "run $i failed"; done
kill $(jobs -p)
```

2026-12-25 在 24 线程的机器上（WSL2）连跑 6 轮，`loop_runner` 的用例没有失败。`self_updater::tests::accepts_signed_release_for_this_target` 失败一次，报 `HttpStatus(404)`，原因未查明。

此前大凭证上传的用例会超时，原因是开发配置下 SHA-256 未优化，每秒只有约 25 MB。根 `Cargo.toml` 因此单独优化了 `sha2`，请保留。

## olean 地址锁

`preload/aegis_mmap_lock.c` 编译后嵌入 worker，由 `preload.rs` 按需加载到 Linux 沙箱内。每次运行前逐字节核对磁盘上的库，缺失或不符就不加载，并记一次日志。配置项 `mmap_lock` 可取 `auto`、`on`、`off`，缺省的 `auto` 只在地址空间不超过 39 位时启用。

x86_64 上测不出收益。以下是 2026-12-25 在 WSL2 中用 Lean 4.36.0 只加载 `Init` 的结果，每种 40 次：

| 情形 | 耗时中位数 | 四分位区间 | 最大常驻内存 |
|---|---|---|---|
| 原版 olean | 185.1 ms | 166.7 至 200.2 | 463.9 MiB |
| 重定位后的 olean | 174.0 ms | 156.8 至 184.4 | 463.9 MiB |
| 重定位加地址锁 | 182.5 ms | 166.5 至 192.9 | 464.7 MiB |
| 原版加地址锁 | 180.0 ms | 171.4 至 193.4 | 464.6 MiB |

原因是 47 位地址空间足够大，没有地址锁时文件也能映射到指定位置。没有在 39 位的 ARM64 设备上测过，也没有测过加载 Mathlib 的情形。复测用 [mmap_lock_bench.py](mmap_lock_bench.py)，参数见文件开头。

按 musl 目标构建 worker 时嵌入 glibc 动态库的做法没有实测。交叉编译 aarch64 需要 `aarch64-linux-gnu-gcc`。构建时不要把通用变量 `CC` 设成 `musl-gcc`，否则地址锁会用错编译器。

## 没有接入的部分

- P2P：`pmev-cas` 的 `p2p` 功能已写好并定稿，worker 没有调用。要求见 D37 和 `docs/CAS_P2P.md`。
- 取包策略 B（按画像决定下载还是本地编译）：worker 能编译中心下发的源码依赖，但只核对公开 olean 的 BLAKE3。D38 要求三件套全部核对，这一点没做。中心目前也不下发源码依赖。
- 心跳里的 `prewarm_packs` 被忽略。实时内存和 zram 用量报 0，因为沙箱不提供实时读数。

## 已知限制

- Windows 沙箱内的进程用普通优先级运行，靠限制可用核心让位给机主（D26）。worker 作为服务运行在会话 0 时看不到键鼠活动，只按电量让出。
- 任务开工后机主回来，任务会跑完，不会中止；电量不足时才中止。
- 从领单到收到任务，空闲内存减少超过 15% 时，任务仍会因内存不足被谢绝。
- 大于 16 MiB 的凭证分块上传，只对假中心测过。真实中心的闭环只跑过小凭证。
- 关机时上报未完成的上传，只有几秒时间；机器极忙时可能来不及，租约会自然过期。
