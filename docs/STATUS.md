# 当前状态

更新于 2026-12-26 03:50（北京时间，`dev` Wave 4 验收闭环）。**M0 到 M7 尚未完成外部生产设施与真实线上影子双跑整体验收，暂不可直接生产切流；但 D46 官方单内核模式已无代码层健全性阻塞，可进入正式密钥/主机准备与 M7 影子双跑。**

标记：“lead 复测”指 lead 自己跑过；其余结果来自各模块负责人的报告。合并后的整仓测试结果见 [HANDOVER.md](HANDOVER.md) 第 2 节。

## 里程碑

| 里程碑 | 已有结果 | 验收门禁还差什么 |
|---|---|---|
| M0 契约 | 用上游验签函数作裁判的 13 项兼容测试通过；分层检查通过；心跳向后兼容扩展 O1 信任根版本与轮转 URL 字段（`dev`）；`dev` 合入后已重跑 `tools/host-e2e`（Linux 10/10 全过，见 [HANDOVER.md](HANDOVER.md)） | 不含 PostgreSQL、反向代理与 TLS；Windows 侧 `host-e2e` 未在此轮重跑 |
| M1 存储与双端口 | 存储最高 9,119 次/秒；500 QPS 状态查询 P99 约 2.6 至 2.9 毫秒；`job_status` 与 `lane_stats` 已向 Host 隐藏内部 `lean4:dag-module`（D30） | 2,000 个长轮询加 500 QPS 已测：内存峰值 154 至 221 MB，达标；P99 低于 5 毫秒没有稳定达标（空闲时 4.87 与 5.60 毫秒，有其他负载时 94 至 184 毫秒，另有一轮过载返回 503） |
| M2 中心终审 | 官方内核重放工具放行（Linux 实机复测）；题面锁与 `dag_closure`、`mutations.sh`（7/7）实机全过；中心复核已加入按成员轮询与多线程公平上限（Finding P，`dev`）；在 **Linux 实机完整 Mathlib `fc4f59e5`（9,117 `.olean`）** 上，`pmev-arbiter::mathlib` 双内核签出两道真实题 `Passed`、`statement_compiler::tests::mathlib` 非 root 真实沙箱通过；**D46 官方单内核模式 + D47 C++ 内核审计闭环（[KERNEL_CPP_AUDIT.md](KERNEL_CPP_AUDIT.md)，SOUNDNESS CLEAR，0 健全性问题，修复 Finding A 与 H1 截断防伪造）**；无 `PMEV_SIEVE` 下非 root `Ubuntu` 实机全过：**完整 Mathlib 跨进程 `pmev-server + pmev-worker` 全链路**（373.64 秒，`p11.lean` 中心终审 7.8 秒、篡改负例拦截 3.4 秒、双进程同时峰值内存 6,687.0 MiB）与 **20 类 / 34 项攻击真实红队端到端**（43.64 秒，含无 `sorry` D27/D34 跨请求污染探针，经 `pm_host_judge` 核验零误放行） | 若后续恢复异构双内核纵深防御，则需修复版 `sieve` 或支持 `.kproof` 的 `leck` 适配器 |
| M3 沙箱与客户端 | Linux 逃逸与资源测试在 WSL2 上通过；草稿档在 Windows 与 Linux 上用真实沙箱和 Lean 跑通；自升级器与签名工具完成，worker 与导出程序在同一份签名清单里一起升级和回滚；`dev` 补齐进程级并发内存预算（O3）、Linux `pmev-jobs` 父 cgroup（O4.4）与 Windows PowerShell 5.1 安装脚本 `deploy/scripts/install_home_worker.ps1`（PS 5.1 端到端通过） | 16 GB 机器投喂 50 GB 毒单；真实 zram；原生 Ubuntu 24.04（AppArmor） |
| M4 分发 | 全量 Mathlib 11,710 个模块重定位往返一致，x86_64 Linux 上官方 Lean 加载无冲突；基座包离线多人签名完成（见 `deploy/release/BASE_PACKS.md`）；`dev` 已完成 O1 信任根自动轮转与防扣留双端接线（共享 `TrustRootLedger`、`HttpFetcher::rotate_ledger`、worker fail-closed）、`xtask gen-config`、D38 策略 B 离线索引器 `xtask index-modules` + 存储与 server 依赖规划接线（默认安全门控 `allow_source_compile = false`，仅下发预编译扩展包）及 D37 可选 P2P 双端接线（默认关闭，仅领单按确定性桶下发对端、防 IP 抓取与客户端公网单播 SSRF 过滤，见 D45） | 39-bit ARM64；GRH、BSD 等扩展包；R2 上传；worker 侧 D20 编译前重定位与 D38 §2/§3 三件套完备性及单模块回落打包后再放开策略 B 源码编译；P2P“100 台各拉 1 GB 且中心零出网”规模实测 |
| M5 调度与金丝雀 | 调度算法、金丝雀、持有挑战写完，调度已接入 server（见 `docs/SCHEDULING.md`）；`dev` 已动态挂载真实 `CenterCanaryChecker`（`pmev_canary_checker_attached=1`，防误杀策略见 D44），并在非 root `Ubuntu` 实机通过**真实 Lean `relation_flip` 坏证明触发 `/internal/verifiers/quarantine` 回调与 `403 worker_quarantined` 拦截的端到端测试**（`redteam_e2e`）；`edge_api` 在独立网络命名空间连跑 20/20 全过 | 空闲物理机重测派单耗时；真实多机的亲和命中率；用真实下发消息做黑盒区分测试 |
| M6 超大证明 | 升档逻辑写完，模拟测试通过；`/v1/enqueue-dag` 的提交、校验、推进与恢复写完，通道默认关闭；`dev` 已补齐 D39 存储与调度安全门禁（`conclude_dag_module`、`complete_dag_passed`、空 `assumed` 校验与根闭包直结），并完成中心封口编译器 `SandboxDagCompiler`、D39 全闭包复核器 `ArbiterDagClosureReviewer` 与崩溃安全自动驱动 `DagDriver`（含 D33/D40/D41 防单节点伪造/DoS 确认与游标分页，12 项端到端集成测试通过，见 D45） | `app.rs` 通道可选启停接线与 `assign.rs` 读取下发 `DispatchBundle`；真实 Lean 多模块 DAG 端到端复验；分块上传与中心复核；79.2 GiB 证明实测；20 台 16 GB 节点实测 |
| M7 切流 | 影子双跑工具写完，对假上游测试通过 | 接真实旧 verifier 与线上流量；三个切流阶段 |

## 明确没有达到的指标

- **单题终审低于 80 毫秒**：Linux 完整 Mathlib 实测内核预热后，题面锁加两个内核的中位数 `p1` 为 ~366 毫秒（`sieve` 76.2 ms + `replay` 285.1 ms + 锁 5.1 ms，另需 1.7–2.7 秒在中心沙箱编译题面），`p11` 为 ~41 毫秒（`sieve` 14.2 ms + `replay` 25.2 ms + 锁 1.6 ms，另需 1.3–1.6 秒编译题面；此前 Windows 侧两道题双内核分别约 844 毫秒和 328 毫秒、编译 7 至 18 秒）。双内核与中心编译都是安全要求（D16、D18），这个目标应当改写。
- **派单低于 0.5 毫秒**：没有完全达标。负责人重测的中位数为 22 至 375 微秒；P99 在高优先级下为 58 至 662 微秒，普通优先级且 CPU 占满时为 125 至 6,615 微秒，依赖模块越多越慢。测量时机器不空闲。
- **存储 15,000 次/秒**：早期一次测得最高 9,119；最终代码在 64 线程下领单与开始约 8,700、续租 8,480、入队约 310（测量时机器不空闲）。写负载下状态查询 P99 也不稳定，最后两轮为 1.9 与 7.5 毫秒。
- **地址池容纳 20 万模块**：估算约 13 万（D31）。

## 阻止上线的问题

- **代码层健全性阻塞已清零（D46 官方单内核模式）**：官方 Lean 4.36.0 C++ 内核跨请求全局缓存审计（D34）已于 [KERNEL_CPP_AUDIT.md](KERNEL_CPP_AUDIT.md) 与 D47 正式结案（SOUNDNESS CLEAR，0 `CONCERN_SOUNDNESS`），配套 `official_replay.rs` Finding A / H1 修复与 `proofs_per_process` 周期轮换均已实机验证。
- **生产切流前的工程与运维门禁**：仍须完成外部基础设施（离线正式签名密钥、R2、原生 Linux 物理机与反代/TLS）部署并走完 M7 真实线上流量影子双跑三阶段验收。
- （可选纵深防御项，非单内核影子试跑或切流阻塞）若需恢复异构双内核，需补齐可加载完整 Mathlib v4.36.0 且含全部健全性修复的 `sieve`，或支持 `.kproof` 的 `leck` 适配器（D15、D18、D46）。

## 本机无法完成，需要用户提供

- R2 账号、128 GB 以上内存的节点、ARM64 设备、装有原生 Ubuntu 的物理机。
- 旧 verifier 的线上流量与切流权限。
- 正式的发布签名密钥和基座包签名密钥，须离线生成（见 `deploy/release/README.md`）。生成之前，worker 会拒绝自动升级。
- 决定：超出中心复核能力的证明，是否允许只凭节点投票签发。当前默认不允许（D28）。

## 切流前必做

- 影子双跑期间，新服务必须设 `PM_VERIFY_HOLD_QUARANTINE_NOTICES=1`，否则它的隔离通知会真的让 Host 给成员降权。
- 同机计划文件在 Host 拿到旧结果后就会删除，新侧可能来不及读。这类任务记为“未比较”，不能算作一致。
- 切流前排空旧队列：新服务不认识旧 `request_id`，会返回 404，使相关作业永久故障（D12）。
- 反向代理放行 `/edge/v2/*`，并按 D9、D10 配置令牌、密钥、环境 ID 与各档位的独立地址。
