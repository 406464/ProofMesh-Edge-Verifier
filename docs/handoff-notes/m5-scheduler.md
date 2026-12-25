# m5-scheduler 交接（2026-12-25）

主要说明已放进仓库：docs/SCHEDULING.md（代码位置、规则、测量、已知限制）。

## 已完成并实测
- ResourceDecision.preferred_tier 已接入，工作树可编译；D35 第 1、2 条；审查发现 L、K 的回归测试在 crates/pmev-server/src/scheduling/tests.rs。
- pmev-scheduler 全部测试通过，1 项忽略（不属于本代理）；pmev-server：lib scheduling 9 项、tests/scheduling.rs 8 项（另 1 项测量忽略）、monster 3 项通过；pmev-contract cache_digest 8 项通过。
- clippy -D warnings（contract、scheduler 全部目标；server 的 lib 与上述两个测试目标）、rustfmt --check（自己的文件）、check-layers 通过。
- release 派单基准在正式 crate 内重跑：中位数低于 0.5 ms，P99 只在 16 与 128 模块两档达到。

- D41：scheduling.rs 新增 center_can_run（lib scheduling 测试现为 10 项，通过）；由 m1-server-edge 在 edge_api 调用。重启后到中心节点再次领单之前返回 false。

## 写了但没测
- keep_references 从真实 HTTPS 源取文件；升过档任务的路由耗时。

## 没做
- 空闲机器上的派单基准；多机真实节点的亲和命中率（只有模拟）。
- 没有跑整个 workspace 的测试，也没有跑 pmev-server 的其余测试目标。

## 已知缺陷
- 见 docs/SCHEDULING.md 的“已知限制”。

## 下一步
- 若 store 允许 T4 节点上报时把 min_tier 抬到 T4（job_repo.rs 的 may_become），在 escalation.rs 的 observe 末档分支同步抬高即可。
- 空闲机器上重测 P99；若仍超出，先减少抽样点（SAMPLE = 128）或每锚点候选数。

## 仓库外文件
- 都不需要保留：E:\cache\proofmesh-scratch\m5-tmp（原始基准输出各约 8 KB、xorf 源码解压）；E:\cache\proofmesh-scratch\target\m5-scheduler（构建目录）。
