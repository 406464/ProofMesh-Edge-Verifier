# pmev-server：接线、测试与实测

环境变量见 [../deploy/pmev-server.env.example](../deploy/pmev-server.env.example)，内核与外部工具见 [KERNEL_POOL.md](KERNEL_POOL.md)。

启用私有桶前，请按 [R2 试点步骤](PRIVATE_R2.md) 核对包地址、凭据隔离、中心复核和回滚。用 [离线或本机快照](EDGE_HEALTH.md) 查看金丝雀库存、接单与回传计数。

## 启动顺序

`src/main.rs` 只装配，流程在 `src/app.rs`：

1. 读配置（`src/config.rs`）、打开数据库，先开放 Host 端口。
2. 恢复登记并补签已定的失败与故障。完成前不开边缘端口，也不回收过期租约（D32）。
3. 开放边缘端口，启动回收、清理与隔离回调等后台任务。
4. 后台核对并启动中心终审（`src/central_setup.rs`）。全部组件就绪后才接上，此前已交付的证书停在待审。核对失败只记错误，没有跳过某个组件的选项。

数据库损坏时进程不退出，但停止受理：Host 端口返回 503，`/healthz` 返回 503，指标 `pmev_database_damaged` 为 1。需要从备份恢复。

## 测试

```text
cargo test -p pmev-server                                              # 不需要外部工具
cargo test -p pmev-server --test full_chain -- --ignored --nocapture   # 真实全链路
cargo test --release -p pmev-server --test load -- --ignored --nocapture   # 长轮询压测，须单独运行
```

真实全链路要先 `cargo build -p pmev-worker`，并设置以下变量。缺任何一个，测试都会失败而不是略过。

| 变量 | 内容 |
|---|---|
| `PMEV_TEST_LEAN` | Lean 4.36.0 目录。Windows 沙箱会改它的 ACL，须用专用副本 |
| `PMEV_KPROOF_EXPORT`、`PMEV_REPLAY` | 在 `tools/kproof-export` 用同一工具链 `lake build` 的产物 |
| `PMEV_SIEVE` | 固定版 `fast-lean-kernel` |
| `PMEV_TEST_WORKER` | 可选，默认取与 `pmev-server` 同目录的 `pmev-worker` |

Linux 上须以非 root 用户运行，`systemd-run --user --scope -p Delegate=yes` 须可用。中心的文件会复制到测试程序旁的临时目录，约 600 MB。

WSL 使用镜像网络时，连接 127.0.0.1 上的某个端口可能被转给 Windows 上监听同一端口的程序，表现为偶发的错误应答。网络测试应在独立命名空间里运行：

```sh
unshare -Urn sh -c 'ip link set lo up && ulimit -n 65536 && exec cargo test …'
```

真实全链路不能这样运行，因为它要连接用户的 systemd。

## 真实全链路覆盖了什么

`tests/full_chain.rs` 的 `real_worker_real_lean_real_server` 使用真实的 server 与 worker 进程、SQLite、签名基座包、沙箱、Lean 编译与导出、中心可信编译、sieve 和官方重放，结果由逐字复制的上游裁判代码判定。成员身份由模拟的 Host 提供，题目只用 Init 与一个小模块。

- 正确、错误、含 `sorry` 的三个草稿依次得到 passed、failed、failed。
- 正确的正式证明得到签名的 passed，上游裁判接受。
- 另一成员拿这份有效凭证冒充错误命题的证明，中心审查后记为无效，任务始终没有 passed。

2026-12-25 在 Windows（86 秒）与 WSL2（36 秒）上均通过。

## 长轮询实测

条件：WSL2，release，独立网络命名空间，HTTP/1.1，未配置中心终审；压测客户端与 server 同机。2,000 个不同令牌的节点各持一个 25 秒的领单请求，同时每秒 500 次状态查询与 20 次入队。

| 轮次 | 状态 p50 | p99 | 最大 | 峰值内存 |
|---|---|---|---|---|
| 机器较空闲，较早的代码 | 1.42 ms | 5.60 ms | 20.0 ms | 153.7 MB |
| 机器较空闲 | 1.29 ms | 4.87 ms | 9.34 ms | 160.5 MB |
| 同机有其他重负载 | 8.77 ms | 120.3 ms | 196 ms | 197.7 MB |
| 同机有其他重负载 | 2.39 ms | 94.5 ms | 247 ms | 179.9 MB |
| 同机有其他重负载 | 10.1 ms | 183.7 ms | 523 ms | 220.7 MB |

- 内存低于 250 MB 的门禁在这五轮中都达到。
- P99 低于 5 ms 的门禁**没有稳定达到**：空闲时两轮为一过一不过，有负载时远超。需要在专用机器上重测。
- 另有一轮因 server 过载时对节点返回 503 而中止，没有计入。
- 没有测 HTTP/2，也没有测终审同时运行的情形。

## 已知缺口

- 中心没有接入金丝雀的可信检查器（`EdgeHooks.checkers`），线上不会派发金丝雀，启动时有警告。
- `environments.json` 与 `central.json` 需要人工编写，没有生成工具。测试用的写法见 `tests/central_files/mod.rs`。
- `deploy/systemd/pmev-server.service` 的沙箱选项只用可信编译的测试程序验证过，整个 server 没有在该单元里运行过；`MemoryMax=38G` 是按默认资源相加得出的，没有实测。
- `deploy/caddy/Caddyfile.example` 没有用真实的 Caddy 运行过。
