# m0-contract 交接

## 已完成并实测（2026-12-25）
- pmev-contract：58 项单测、13 项 compat_pm_host_e2e 通过，clippy 与 fmt 通过（20:25 至 20:30）。
- receipt_signer.rs：8 项测试与 fmt 通过。没有单独跑 pmev-arbiter 全 crate 的 clippy。
- xtask：check-layers 通过，22 项测试与 clippy 通过（20:29；其中 release.rs 由别人负责）。
- tools/host-e2e：Windows 9 项、Linux 10 项通过，clippy 与 fmt 通过（20:35 至 20:45，git 依赖版本）。
- docs/HOST_E2E.md：运行方法、客户端反应、503/429、D29/D33/D36 与 Host 等待的关系。

## 没测
- Host 的 reconciler 与数据库降级（需要 PostgreSQL），只读过源码。
- 真实证明验证、worker 与 /edge/v2、反向代理、TLS、跨机网络，不在本联调范围。

## 没做
- D37 第 2 条的 P2P 协议改动：已按要求取消，从未开始，代码中没有残留。

## 已知问题
- 胶水从首次开始计 18 秒即签 infra_fault，比 Host 的后台等待更严；带相同 submission_id 重试会得到同一失败。位置：pmev-scheduler/src/escalation.rs 的 GLUE_BUDGET_MS。
- MCP 叶子任务的节点租约默认 1800 秒。排队、D33 重试或 D36 大文件上传超过它时，通过的结果会作废。
- Host 必须设 PM_VERIFY_WORKER_ID=*，否则拒收所有 L1 回执。

## 接手的下一步
1. 决定是否放宽胶水预算。
2. 有 PostgreSQL 后，补 reconciler 与隔离降级的联调。

## 仓库外文件
没有需要保留的。m0-check、m0-linux、m0-mut、m0-temp 和 target 下的 host-e2e、m0-contract（共约 10 GB）都可删。
