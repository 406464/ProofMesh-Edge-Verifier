# Host 联调

`tools/host-e2e` 用上游真实的 `pm-service` 客户端和 `pm-router` 路由对本仓的 `pmev-server` 发请求，两边都在本机回环端口上运行。2026-12-27 分别验证了 4.2.1（`42f7ba38`）和预发站当时使用的 [4.3.1 提交](https://github.com/ProofMesh-org/ProofMesh/commit/c89f5674131ca15cafc5ac4e54092f97b6077ed6)，两轮各 10 项通过。当前固定 4.3.1。它的隔离回调要求直连回环对端，测试用真实套接字提供连接信息，并核对路由交给账户服务的成员 ID。见 [D56](DECISIONS.md)。

## 运行

`tools/host-e2e` 是独立工程，不属于根 workspace，`cargo test --workspace` 不会运行它；改动 `/v1/*`、回执或隔离回调之后要手动运行。首次构建需要联网：Cargo 会按 `Cargo.toml` 中固定的提交号从 [ProofMesh 公开仓](https://github.com/ProofMesh-org/ProofMesh) 下载 Host 源码。不需要数据库、Lean 或任何凭据。

```sh
cd tools/host-e2e
cargo test --locked --no-fail-fast
```

同机计划文件只支持 Unix，`tests/plans.rs` 在 Windows 上为空，要在 Linux 或 WSL2 中运行同样的命令。构建目录约 5 GB，可用 `CARGO_TARGET_DIR` 指到别处。

要对照新的上游版本时，把 `Cargo.toml` 中四处 `rev` 一起改为新提交，运行 `cargo update --workspace` 后重新测试。

`no-sqlite` 是空的 `sqlx-sqlite`。Host 只用 PostgreSQL，但 Cargo 不允许它的可选依赖与 `rusqlite` 同时链接 `sqlite3`。

依赖版本由本工程的 `Cargo.lock` 决定，与上游发布版的锁文件不完全相同。

## 客户端的实际反应

| 情况 | 客户端得到的结果 | 测试 |
|---|---|---|
| 新任务；同内容重发 | `enqueued`；`replayed` | `client.rs` |
| 正式任务完成 | 验签通过；`verified` 只对 L1 类能力的通过为真，专用 lane 通过时为假 | `client.rs` |
| 草稿完成 | `DraftCompleted`，无签名 | `client.rs` |
| 400、413、422 | `BadRequest`，任务未入库 | `client.rs` |
| 409 | `Conflict` | `client.rs`、`plans.rs` |
| 查询时 404 | `NotFound` | `client.rs` |
| 401、429 | `ServiceUnavailable` | `client.rs` |
| 503，任务未入库 | 查一次状态，然后 `ServiceUnavailable` | `client.rs` |
| 503，任务已在库 | 查一次状态，得到 `enqueued` | `client.rs` |
| 入队的应答丢失 | 查一次状态，得到 `enqueued`，任务没有重复 | `client.rs` |
| server 停机 | `ServiceUnavailable` | `client.rs` |
| `/v1/stats` | 集群与成员视图能解析；令牌错误时显示为空，不报错 | `client.rs` |
| 隔离回调先被拒收 | server 重试，Host 接受后不再发送 | `callback.rs` |
| `/v1/enqueue` 计划文件 | 接受、重放、拒绝均正确，得到结果或被拒后文件都已删除 | `plans.rs`（仅 Unix） |

Host 的 `PM_VERIFY_WORKER_ID` 必须为 `*`。L1 回执写的是实际 worker，若 Host 固定为某个名称，会以 `external verifier receipt binding mismatch` 拒收所有结果，测试 `a_host_that_pins_one_worker_refuses_l1_receipts` 固定了这一行为。

## 503 与 429

server 过载时返回 503，旧服务返回 429。两者在 Host 中是同一个错误，重试与降级相同；Host 没有针对 429 或 `Retry-After` 的处理。503 只多一次 `/v1/status` 请求，好处是能确认已入队的任务，所以保留 503。

以下内容和下一节来自源码阅读，没有实测。上游路径相对于 `rust/crates`。

- `pm-service/src/verifier/client.rs:696-740`：状态码大于等于 500 或传输出错时才查状态。
- `pm-service/src/verifier/reconciler/delivery.rs:277-303`：`BadRequest` 和 `Conflict` 永久跳过，其他错误下一轮再试。
- `pm-service/src/verifier/reconciler/merge.rs:124-148`：其他错误退避 1 至 60 秒。
- 经 MCP 提交时撤销预留、退还次数，并向调用者返回 503，由调用者重试（`pm-data/src/repo/external_verifier.rs:493-520`、`pm-router/src/error.rs:98-122`）。

## D29 与 Host 的等待

**叶子任务不冲突，但有时限。** 节点租约默认 1800 秒（`pm-host/src/config.rs:37`，可用 `PROOFMESH_RUST_MCP_LEASE_TTL_SECS` 设为 60 至 86400），提交时续到当前时间加 1800 秒（`pm-data/src/repo/external_verifier.rs:411-429`），轮询不续租。租约到期后节点重新开放，迟到的通过结果记为 `LEASE_CONFLICT` 并作废（`pm-data/src/repo/nodes/verification.rs:248-257`）。这不会把证明判错，但要重新提交。运行预算最长 1500 秒，所以排队超过约 300 秒的慢任务可能白跑。没有节点租约的 v4 交付不受影响。

D33 的 24 小时重试期限和 D36 的大凭证上传（256 MiB 约多 34 分钟）也可能超过节点租约。MCP 提交的叶子任务若拖到租约到期，除非调用者自己续租，即使最后通过也会作废。

**胶水的 18 秒预算比 Host 更严。** Host 在 `submit_skeleton` 和 `submit_refinement` 中只同步等 20 秒，之后返回 pending，后台继续轮询并能提交结果（`pm-service/src/verifier/reconciler/decomposition.rs:108-112`）。只有 `replan` 会在超时后放弃。server 对所有胶水都从首次开始计 18 秒（`crates/pmev-scheduler/src/escalation.rs` 的 `GLUE_BUDGET_MS`），超时即签发 `infra_fault`。调用者若带着相同的 `submission_id` 重试，得到的仍是这个失败结果（同一文件 172-211 行），必须更换 `submission_id`。

## 未覆盖

- 需要 PostgreSQL 的部分：reconciler 的重试与结算、隔离回调写入数据库的降级。回调测试用桩代替了账户服务。
- 真实的证明验证。测试直接向 store 报告结果，再用 server 的 lane 签名器签发，不经过 worker、`/edge/v2` 和中心内核。
- 反向代理、TLS 和跨机网络。
