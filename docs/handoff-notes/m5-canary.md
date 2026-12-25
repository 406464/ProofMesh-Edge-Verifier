# m5-canary 交接（2026-12-25）

## 已完成并实测
- 金丝雀：crates/pmev-scheduler/src/stealth_canary.rs，tests/canary_stealth_test.rs（18 项通过；真实 Lean 测试默认忽略，本次手动跑过，约 9.5 分钟）。
- Quorum-DAS：crates/pmev-scheduler/src/quorum_das.rs，tests/quorum_das_test.rs（26 项通过），docs/QUORUM_THREAT_MODEL.md。
- 升档模拟：tests/monster_100g_escalation.rs（3 项通过）。只模拟资源报告，没有跑 79.2 GiB 证明。
- DAG 纯逻辑：crates/pmev-scheduler/src/dag_l2.rs，crates/pmev-scheduler/tests/dag_l2.rs（20 项通过）。
- DAG 接口：crates/pmev-server/src/dag_api.rs，crates/pmev-server/tests/dag_api.rs（7 项通过）。app 不启动它，配置拒绝该通道。
- 封口样本：crates/pmev-scheduler/tests/dag_seal_lean.rs 与 tests/fixtures/dag_seal（默认忽略，已用 Lean 4.36.0 跑通，约 14 秒）。

## 写了、有测试、但没有调用者
- Progress 的 start_clock、begin_compile、begin_closure、expire、detail，以及 module_task_id。供将来的驱动使用。

## 没做
- DAG 驱动 dag_driver.rs：没有写任何代码，仓内没有半成品。
- 中心按模块名编译（m2-guard 有未测草稿，见其交接说明）、产物下发、store 的 retire_module、闭包终审接入、passed。
- D39 要求的长链耗时没有实测。

## 已知缺陷
- store.complete 目前会接受 lean4:dag-module 的签名回执，settle.rs 也不会跳过它。通道关闭时没有入口；接线前必须补拦截。
- dag_l2.rs 仍按 D30：Certificate.assumed 可非空，根封口后还要另交 ClosureCertificate。D39 要求收紧，见 docs/DAG_L2.md。
- 金丝雀查不出一律报失败的节点；剩余的可区分性写在 stealth_canary.rs 的模块说明里。

## 下一步
按 docs/DAG_L2.md 末节“启用前还缺什么”的 1 至 8 进行，放开配置放在最后。

## 仓库外文件
- 没有需要保留的。m5-dag-seal 的源码已收进仓库；m5-canary-harness 可由仓内源码重建。
- 在 scratch 之外没有创建过文件、服务、计划任务、注册表项或 AppContainer 配置。
