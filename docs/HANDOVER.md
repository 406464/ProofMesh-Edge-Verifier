# 交接报告

## 1. 结论

计划书的主要模块大多已写出并各自测过，但 M0 到 M7 没有一个整体验收通过。不能用于生产，不能切流。各里程碑的差距和未达标的指标见 [STATUS.md](STATUS.md)。

签发 passed 的规则比计划书严格：sieve 与官方 Lean 内核都接受、题面锁通过、守卫通过，且四者针对同一份字节（D16、D18）。任何一步得不出结论都不签 passed。

## 2. 最终验证结果

2026-12-25 晚由 lead 在合并后的代码上运行。

| 检查 | 结果 |
|---|---|
| Windows：`cargo fmt --check`、`check-layers`、全仓 clippy `-D warnings` | 通过 |
| Windows：`cargo test --workspace` | 863 过，0 失败，33 忽略 |
| Windows：真实全链路 `full_chain`（server、worker、Lean、可信编译、双内核，Init 小题） | 通过，29.9 秒 |
| WSL2：`cargo test --workspace` | 851 过，2 失败，50 忽略；失败都在 `pmev-server` 的网络测试 |
| WSL2：`pmev-server` 放进独立网络命名空间 | 连跑 5 轮全过 |

- 整仓测试之后只改过 `crates/pmev-server/tests/edge_api.rs` 的一处过期断言（413 改为 400），随后两个平台都重跑了 `pmev-server`。
- **`dev` 迭代补充验证（2026-12-26 凌晨，WSL2 `StrataUbuntu` 24.04 + 非 root `Ubuntu` 22.04 `systemd-run --user`）**：合入 D44（O1 信任根自动轮转、O3/O4.4 进程级内存预算与父 cgroup、真实 `CenterCanaryChecker` 接入、Finding P 复核公平性、`xtask gen-config`、Windows 安装脚本、DAG-L2 D39 门禁、D38 存储层模块索引）并经独立安全复审修复 2 High / 5 Medium / 2 Low 后：
  - **基础全仓门禁**：`cargo fmt --check`、`xtask check-layers`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 及 `pmev-cas --features publisher` clippy 全部通过（0 警告）；`cargo test --locked --workspace`（`StrataUbuntu` 独立 `unshare -Urn` 网络命名空间）**897 过，0 失败**，再于非 root `Ubuntu` 补跑全部 3 项先前跳过的权限/沙箱测试（`objects_are_read_only_and_named_by_hash`、`delegated_suite`、`hosts_without_user_namespaces_are_refused`）全过，合计 **900/900** 非忽略用例通过；`pmev-cas --features publisher` **94 过，0 失败**；`pmev-server --test edge_api` 38 项在独立网络命名空间连跑 **20/20** 全过（760/760）。
  - **第 2 层上游真实客户端联调（`tools/host-e2e`）**：在独立回环网络命名空间对真实 `ProofMesh`（`pm-service` + `pm-router` v4.2.1，rev `42f7ba38`）联调 **10/10 全过**（`client.rs` 8/8、`callback.rs` 1/1、`plans.rs` 1/1）。
  - **第 3 层真实 Lean 4.36.0 + 双内核 + 非 root Linux 沙箱 + 全链路 + 发布端到端**（官方 Lean 4.36.0 SHA-256 `2b7ab1ed...` + 固定 `sieve` `07954486` + 自编 `kproof-export`/`kproof-replay`）：
    - `tools/kproof-export`：`lake test`（36 样本 + 单进程 1,296 对两两顺序跨请求零污染）与 `Issue446.lean` 通过；
    - `pmev-arbiter`：`real_kernels` **5/5** 可运行项全过（仅缺未入库的 `PMEV_REPLAY_VULNERABLE` 1 项）、`statement_lock` **1/1**、`dag_closure` **2/2**（10 模块链与伪造闭包拦截）、`mutations.sh` **7/7** 安全变异全捕获；
    - `pmev-sandbox`（非 root + `Delegate=yes` + Landlock ABI 3 + 真实 Lean 4.36.0）：`delegated_suite` **16/16**（含 `lean_toolchain_works_inside`）+ `hosts_without_user_namespaces_are_refused` **1/1** 全过；
    - `pmev-worker`（非 root + `Delegate=yes`）：`kproof_exporter`、`lean_engine`（17 项真实 Lean 任务含超时与 cgroup 1024 MiB 真实 OOM 击杀）、`preload` **3/3** 全过；`deploy/release/e2e.sh`（配真实 `kproof-export`）端到端通过（多签发布、内嵌根 release 构建、`release_tool_output_is_accepted`、Linux 安装脚本）；
    - `pmev-server`（非 root + `Delegate=yes`）：`statement_compiler`（非 Mathlib）**2/2** 全过；真实全链路 `full_chain`（`real_worker_real_lean_real_server`）**1/1** 通过（16.15 秒），日志实测确认 `pmev-worker: trust root ledger ready at v1` 与 `canary checker attached environment="env-v1"` 正常生效；
    - Windows PowerShell 5.1：`deploy/scripts/install_home_worker.ps1` 语法解析 0 错误，隔离 `$env:LOCALAPPDATA` 端到端安装/升级配置合并/门限校验/卸载清理全部通过。
  - **此轮仍未复跑**：Mathlib 12 GiB 基座用例、Windows 原生 `rustc`/`cargo` 与 AppContainer 沙箱用例。
- 在 WSL2 的共用网络里，`pmev-server` 的测试会失败，`a_vanished_poll_does_not_hold_a_job` 尤其频繁（6 轮中 5 轮）。独立网络里没有出现，推测是 WSL 的回环转发没有及时传递断开，根因没有证实。请按 [SERVER.md](SERVER.md) 的命令在独立网络里跑，并在原生 Linux 上复核这一项。
- 默认忽略的测试大多需要真实 Lean、内核或 Mathlib。除上面的全链路外，最终代码上没有逐项重跑，较早的结果见各专题文档。
- 两道 Mathlib 题签出 passed、Linux 上的全链路和各项性能数据来自模块负责人的报告，lead 没有复跑。

## 3. 代码在哪里

| 位置 | 内容 |
|---|---|
| `crates/pmev-contract` | 对上游与对边缘的协议、档位、`.kproof` 有界解析 |
| `crates/pmev-store` | SQLite 状态机：入队、租约、计次、结案 |
| `crates/pmev-scheduler` | 派单、升档、持有挑战、金丝雀、DAG 计划 |
| `crates/pmev-arbiter` | 守卫、内核池、官方内核重放、题面锁、终审编排、签名 |
| `crates/pmev-cas` | 基座包格式与签名、分块校验、下载、`.olean` 重定位、P2P |
| `crates/pmev-sandbox` | Linux 与 Windows 沙箱 |
| `crates/pmev-server` | 中心服务、中心可信编译、影子双跑 |
| `crates/pmev-worker` | 边缘节点、`.kproof` 导出、自升级 |
| `tools/kproof-export` | Lean 写的导出与重放工具 |
| `tools/host-e2e` | 用上游真实客户端做的联调 |
| `deploy` | 配置样例、systemd、安装脚本、发布签名流程 |
| `xtask` | 分层检查、发布签名工具 |

## 4. 专题文档

- 各模块负责人的交接笔记在 [handoff-notes/](handoff-notes/)，其中的 `E:\cache` 路径已删除，内容可能早于最终代码。
- 决定与依据：[DECISIONS.md](DECISIONS.md)。后面的条目会修订前面的，以编号大的为准。
- `.kproof`、题面锁与导出工具：[KPROOF.md](KPROOF.md)、[../tools/kproof-export/README.md](../tools/kproof-export/README.md)
- 上游联调：[HOST_E2E.md](HOST_E2E.md)；调度：[SCHEDULING.md](SCHEDULING.md)；内核池：[KERNEL_POOL.md](KERNEL_POOL.md)；中心服务的配置与测试：[SERVER.md](SERVER.md)；中心可信编译与守卫：[m2-guard/README.md](m2-guard/README.md)
- 沙箱：[SANDBOX_WINDOWS.md](SANDBOX_WINDOWS.md)、[LINUX_DEV.md](LINUX_DEV.md)
- 分发：[CAS_P2P.md](CAS_P2P.md)、[../deploy/release/BASE_PACKS.md](../deploy/release/BASE_PACKS.md)、[../deploy/release/README.md](../deploy/release/README.md)
- 超大证明：[DAG_L2.md](DAG_L2.md)、[QUORUM_THREAT_MODEL.md](QUORUM_THREAT_MODEL.md)

## 5. 改动前必须知道

1. `Replay.lean` 与 `KProof.lean` 已冻结。改动后要重新做跨请求顺序测试：旧版曾因跨请求缓存污染接受 `1 = 2`（D27、D34）。
2. sieve 固定在 `07954486`，它会接受一个官方内核拒绝的样本（D25），不能单独作为签发依据。
3. 不要为省空间剥离 `.olean.server` 或 `.olean.private`。实测缺侧车时 `leanchecker` 会放过伪证明（D7）。
4. 节点自报的结果、摘要和故障都不可信，不能直接决定终态（D33、D35、D40）。
5. DAG 通道必须保持关闭，直到完成 [DAG_L2.md](DAG_L2.md) 列出的启用步骤。
6. Quorum 投票不签 passed（D28）。

## 6. 已知缺陷

两份独立审查见 [REVIEW_FOUNDATION.md](REVIEW_FOUNDATION.md) 与 [REVIEW_CONTROL_PLANE.md](REVIEW_CONTROL_PLANE.md)。

**上线前必须解决**

- ~~信任根轮转没有接线~~（已在 `dev` 闭环，见 D44：共享 `TrustRootLedger`、心跳通告最低版本与轮转 URL、worker 有界逐级验签与防扣留 fail-closed）。
- sieve 没有合适的版本（D15、D18）。
- 官方内核 C++ 部分的跨请求全局缓存没有审计（D34）。

**残余风险**

- 没有中心可信节点时，两名串通成员可以让正确的证明被判失败。server 重启后到中心节点再次领单之前也有这个空档，中心节点正在跑长任务时空档更长（D41）。部署时应至少配一个中心节点。
- 任务改由中心节点确认后，如果中心节点长期离线，任务会等到期限，以 infra_fault/environment 结束。
- 首份被两个内核拒绝的记录只存在内存里。server 在两份拒绝之间重启时，要多用一名成员才能定案；若任务已限定中心节点，该中心成员会被排除，没有第二个中心成员就要等到 24 小时期限。后一种情形没有用例。
- 证明超出解析上限（例如 20 万个常量）时，成员会被排除在该任务之外，任务最终以 infra_fault 结束。不会因此签 `proof_rejected`。
- 上行长期低于 128 KiB/s 的节点可能传不完大证书。
- ~~慢证书可以占住复核线程~~（已在 `dev` 修复 Finding P：按成员轮询与多线程单成员并发上限，见 D44）。
- 回环测试在 WSL2 共用网络偶发失败；在独立网络命名空间中 `edge_api` 已 20/20 全过（760/760），原生 Linux 与 `pmev-dev` 仍需复核；`pmev-dev` 上测试端口可能与 Windows 程序相撞，只有自升级器的测试加了自检。
- 只有一个中心成员时，它自己的证书一旦被拒就会被排除，任务要等到 24 小时期限才结束。
- 建表语句直接改过而版本号仍是 v1，旧的开发库须删除重建。
- ~~`environments.json` 与 `central.json` 只能手写~~（`dev` 已补齐 `xtask gen-config`）。
- 中心编译 Mathlib 题面实测峰值 3,068 MiB，默认上限 4 GiB 只剩约 1 GiB；上限还受空闲内存 60% 约束，空闲低于约 5 GiB 时会编译失败。
- 中心要常驻两个加载了 Mathlib 的内核，两者同时常驻的内存没有测过。单独测时各自在 10 GiB 上限内。
- 题面锁的内存随文件增长，靠上传大小上限控制（D42）。
- ~~Linux 沙箱库不限制并发任务的合计内存~~（`dev` 已在 `pmev-sandbox` 补齐进程级 `MemoryBudget` 与 `pmev-jobs` 父 cgroup，见 D44；16 GB 机器 50 GB 毒单仍待原生硬件实测）。
- 没有设置 `PM_VERIFY_EDGE_PACK_TRUST_ROOT` 时，中心不核实节点声明的缓存，派单会受虚报影响。
- 恶意程序可能在 Windows 沙箱留下非管理员删不掉的目录（推断，未测）。

**缺的功能**

- 金丝雀检查器 `CenterCanaryChecker` 已在 `dev` 接入 `app.rs` 与 `central_setup.rs`（`pmev_canary_checker_attached=1`），但尚未使用真实 Lean 进程做端到端复验，且草稿任务仍不做金丝雀。
- 带 `required_modules` 的任务一律答 `dependency_unavailable`，因为中心没有社区模块的数据来源；`module-build` 不派给边缘。
- ~~Windows 没有安装脚本~~（`dev` 已补齐 `deploy/scripts/install_home_worker.ps1`）。
- P2P 已写完但没有接入 worker；策略 B 已在 `pmev-store` 补齐带签名清单校验的模块索引（D38），但尚未接入 server 的 `fetch_policy` 派发与离线采样工具。
- DAG 通道的中心编译、产物下发、闭包终审接入和自动驱动没有做（`dev` 已补齐存储层 `conclude_dag_module`、`complete_dag_passed`、对 Host 隐藏 `lean4:dag-module` 及空 `assumed` 门禁，见 D39、D44）。

## 7. 建议的接手顺序

1. 重建环境（第 8 节），跑 `cargo test --workspace`，再按专题文档跑默认忽略的真实 Lean 与内核测试。
2. 处理第 6 节的已知缺陷，并接入金丝雀检查器。
3. 用完整 Mathlib 基座和真实的 server、worker 进程跑通从提交到签发的链路。真实进程的整条链路目前只用 Init 基座的小题跑通过（[SERVER.md](SERVER.md)），两道 Mathlib 题只在终审编排这一层跑通过（[KERNEL_POOL.md](KERNEL_POOL.md)）。
4. 解决 sieve 的版本问题：需要一个既能加载完整 Mathlib v4.36.0，又含全部健全性修复的版本（D15、D18）。
5. 准备正式签名密钥、R2 和真实 Linux 主机，再做影子双跑。
6. 影子双跑达标后才按计划书第 7 章分阶段切流；切流前必做事项见 STATUS.md。

超大证明通道和 P2P 不影响普通任务，可以放在最后。

## 8. 重建环境

本机的构建缓存、测试发行版和参考源码在交接后都会删除，按下表重新获取。

| 内容 | 来源与版本 |
|---|---|
| ProofMesh | `https://github.com/ProofMesh-org/ProofMesh`，提交 `42f7ba38ac8bab770290655664d4553bd2bb08de` |
| 旧 verifier | `https://github.com/ProofMesh-org/ProofMesh-Verifier`，参考提交 `8326f0fa2203b42ac2ff0449cdf1d2b36f32a991`；Host 当时锁定 `ea2fc018aa3a49880d9c68542e27e755e89423bd` |
| sieve | `https://github.com/goldbach-proofs-resources/sieve`，固定提交 `07954486ef74b383fd9a522983a9822d0af9f8cd` |
| leck | `https://github.com/Goldbach-Proofs/leck`，v0.5.7 |
| Lean | 官方 v4.36.0，Windows 与 Linux 版 |
| Linux 测试环境 | Ubuntu 24.04，做法见 [LINUX_DEV.md](LINUX_DEV.md) |

`tools/kproof-export` 编译出的程序在 Windows 与 Linux 上哈希不同，部署时要分平台配置。

## 9. 需要项目所有者决定或提供

- **决定**：超出中心复核能力的证明，是否允许只凭节点投票签发 passed。当前不允许，建议保持。
- **决定**：是否启用 P2P。启用后志愿者之间会看到彼此的公网 IP，当前默认关闭（D37）。
- **提供**：R2 账号、128 GB 以上内存的节点、ARM64 设备、原生 Ubuntu 物理机、离线生成的正式签名密钥、旧 verifier 的线上流量与切流权限。
