# 中心内核终审：实现、证据与复现

2026-12-27 的 [Linux 同凭证配对与中心双检实测](HOME_BENCHMARKS.md#sieve-与官方的配对对照) 使用独立核对过摘要的西邮二进制。下面保留既有的固定版本和 Windows 测量记录。两套构建与样本有差异，分开比较。

代码在 `crates/pmev-arbiter/src/`：`kernel_pool.rs`（可选第二独立内核如固定版 sieve 的常驻进程池与单次模式）、`official_replay.rs`（必选的官方 Lean 4.36.0 内核重放池）、`final_review.rs`（终审编排与签发）。规则见 `docs/DECISIONS.md` 的 D15 至 D18、D22、D25、D27、D29、D33、D34、D40、D46。

## 签发条件

`passed` 只能由 `FinalReviewer::review` 产生，强制要求守卫、中心题面编译与题面锁、官方 Lean 4.36.0 重放三者确认同一份字节；当配置了独立第二内核（如 `sieve`）时，还要求其与官方重放同时接受同一份字节（D46）。接受凭据的类型字段私有，构造函数只对测试开放，没有跳过守卫、题面锁或官方重放的配置项。

| 情形 | 依据 `Basis` | 类别 | 成立的判断函数 |
|---|---|---|---|
| 源码违反守卫 | Guard | 守卫给出 | 无 |
| 证书格式损坏 | Evidence | environment | `certificate_is_invalid` |
| 题面锁拒绝 | Statement | environment | `certificate_is_invalid` |
| 两内核都拒绝且理由同类 | Kernels | proof_rejected | `certificate_is_invalid` |
| 两内核都拒绝但理由不同类；内核看过证书但超时、超内存、崩溃、缺常量或没有可用结论 | Inconclusive | timeout、resource_limit 或 environment | `is_inconclusive`（D40） |
| 一方接受、一方拒绝 | Disagreement | environment | `kernels_disagree` |
| 没有可用进程、基座或程序核对失败、中心编译失败、文件与登记哈希不符 | Infrastructure | environment | 无 |

由证书得出的 `proof_rejected` 须由另一 worker 的证书再次得出（`Review::confirm`），否则 `sign` 返回 `NeedsConfirmation`。

## 外部工具

测试和运行都不自带这些程序，位置由环境变量给出。

| 变量 | 内容 | 获取方式 |
|---|---|---|
| `PMEV_TOOLCHAIN` | Lean 4.36.0 目录，githash `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9` | leanprover/lean4 的 v4.36.0 发布包 |
| `PMEV_SIEVE` | 固定版 `fast-lean-kernel` | 检出 github.com/goldbach-proofs-resources/sieve 的 `07954486ef74b383fd9a522983a9822d0af9f8cd`，`cargo build --release` |
| `PMEV_REPLAY`、`PMEV_KPROOF_EXPORT` | 重放与导出工具（`dag_closure` 的测试把导出工具写作 `PMEV_EXPORT`） | 在 `tools/kproof-export` 用上述工具链 `lake build` |
| `PMEV_REPLAY_VULNERABLE` | 有 D27 缺口的旧版重放工具，可不设 | 源码未入库，不设时略过对应测试 |
| `PMEV_MATHLIB_PATH` | Mathlib 及其依赖的 `.lake/build/lib/lean` 目录，按 PATH 的分隔符连接 | Mathlib `fc4f59e577feb1a4956671bc04ac18aaaf8cd842`，`lake exe cache get` |

实测所用程序的 SHA-256：sieve `ba787174b55fd42002eb17a59c56086f101adde4a47b06e2236c22c7a2578591`，重放 `25e7cbfa90fa0c4811af66aa4b5d0a666effd48518f5757e4c9bee9a508ae654`（均为 Windows 构建）。配置里必须写自己构建出的哈希。

```text
cargo test -p pmev-arbiter                                             # 用假内核，不需要外部工具
cargo test -p pmev-arbiter --lib real_kernels -- --ignored --test-threads=1 --nocapture
cargo test -p pmev-arbiter --lib statement_lock -- --ignored
cargo test --release -p pmev-arbiter --lib mathlib -- --ignored --nocapture   # 需约 12 GiB 空闲内存
crates/pmev-arbiter/mutations.sh <空目录>                               # 逐条去掉防护，测试必须失败
```

## 固定版 07954486 之后的修复

方法：把上游 HEAD（`a531944`）的集成测试移到固定版上编译运行，再对照引入问题的提交。上游为 Apache-2.0。

| 修复提交 | 内容 | 固定版是否有此问题 |
|---|---|---|
| `726f487` | `NESTED_INDEX_OCC`：嵌套归纳的索引引用外层类型 | **有**。上游单测 `issue446_nested_inductive_index_mentioning_outer_rejected` 在固定版返回 Accepted。官方内核拒绝（`unknown constant 'Gap.T'`）。反例见 `official_replay/samples/NestedIndexGap.lean` |
| `65fef71`、`2a71dea` | 默认核对基座原语 | **默认模式有**：接受伪造基座中的假 `Nat.add`、`Nat.mod` 等并证出 False。加 `--verify-builtins` 后拒绝，进程池始终加此参数，基座又按签名清单核对，`.kproof` 重定义 `Nat.add` 会被两边拒绝 |
| `be176ad` | 保留 Quot 名 | **有**：接受占用保留名的 axiom。基座已含 Quot，重名会冲突，且 axiom 不在白名单 |
| `9b1c4a2` | stdlib 加速漏洞 | 没有。所修代码由之后的 `8943cac` 引入 |
| `5f40fe3`、`bdba004` | `uf_parent` 合并 | 没有。由之后的 `c33a304` 引入 |
| `1ceaf15` | `verify_cache_rate` | 没有此功能 |
| `bcb3984`、`bab204a` | lean4export 3.2.0 格式 | 固定版不支持该格式，上游测试无法在其上判定；`.kproof` 不走这条路径 |
| `086b233` | Linux 悬空侧车软链 | 有，未移植测试。进程池启动前按清单核对并拒绝软链 |

移植结果：12 个测试文件全部通过；`redteam_soundness_m4` 51 过 7 败，其中 4 项是上表的基座原语，1 项是 Quot 名，另 2 项是固定版以别的错误码拒绝（`NAT_POW_LIMIT`、`PROJ_INDEXED`），比上游更严；`unit_lean438_v320` 12 项因格式不支持而全败。

另外实测到固定版比官方工具宽的两处：目标是 `def` 时仍接受；单段名 `«Forge.goal»` 可冒充 `Forge.goal`。两者都由题面锁和官方重放拒绝。

## 实测

机器为多人共用的 24 逻辑核、约 32 GiB 内存的 Windows 桌面，数字含其他负载。内核 8 线程，release 构建。

Init 基座（`real_kernels`，7 项全过，83.16 秒）：

| 项目 | 结果 |
|---|---|
| sieve 单次检查对照样本，n=50 | p50 29.8 ms、p95 43.9 ms、最大 57.5 ms |
| 真实编译的小题，守卫到签发，n=5 | p50 58.5 ms、p95 86.9 ms、最大 88.3 ms |
| 对照样本，守卫到签发，n=20，重放进程不重启 | p50 73.6 ms、p95 143.5 ms、最大 180.3 ms |
| sieve 预热；进程被杀后恢复服务 | 4.3 s；4.7 s |

完整 Mathlib 基座（`mathlib`，两题都签出 passed，810.87 秒）。题目是真实证明，源码在 `final_review/tests/mathlib_cases/`，为满足守卫只改写了 `variable`、`private` 和顶层 `open`：

| 阶段 | `dickson_char_sum_exact`（59 条声明，208,658 字节） | `companionMat_apply_ite`（6 条声明，12,958 字节） |
|---|---|---|
| 守卫 | 42.7 ms | 0.44 ms |
| 边缘编译加导出 | 34.3 s | 23.9 s |
| 中心编译冻结题面，无缓存，不在沙箱内 | 32.4 s | 19.5 s |
| 题面锁 | 11.5 ms | 0.44 ms |
| sieve 预热 | 67.5 s | 98.8 s |
| sieve 首次应答 | 880 ms | 1.66 s |
| sieve 之后应答，n=10，p50 / p95 / 最大 | 200.7 / 287.7 / 488.7 ms | 119.9 / 155.6 / 522.9 ms |
| 重放预热，含七个样本自检 | 42.3 s | 53.5 s |
| 重放首次应答 | 2.37 s | 391 ms |
| 重放之后应答，n=10，p50 / p95 / 最大 | 632.3 / 725.2 / 1023.1 ms | 207.4 / 220.7 / 232.2 ms |

基座文件核对用了 3.4 至 12.8 秒，取决于文件缓存。两个内核轮流启动，各自在 10 GiB 硬上限内完成；没有测过两者同时常驻。

中心可信编译（`CenterCompiler`，Windows 沙箱，默认 4 GiB、120 秒，同两题的冻结题面；测试为 `pmev-server` 的 `statement_compiler::tests::mathlib`）：

| 项目 | `dickson_char_sum_exact` | `companionMat_apply_ite` |
|---|---|---|
| Lean 编译，n=3 | 8.9 至 14.5 s | 7.1 至 17.8 s |
| Lean 内存峰值 | 3,068 MiB | 2,650 MiB |
| 导出 | 72 至 354 ms，峰值 23 MiB | 69 至 164 ms，峰值 13 MiB |
| 同一题面再次请求（缓存） | 不到 10 µs | 不到 10 µs |

安装核对用了 7.9 至 18.6 秒，授予沙箱读权限用了 11.1 至 23.6 秒，都只在启动时发生。

- 120 秒足够。4 GiB 的余量约 1 GiB，导入更多或题面更重时可能不够。
- 实际上限取配置值与空闲内存 60% 中的较小者，测试中有一次因此降到 3,892 MiB。空闲内存低于约 5 GiB 时，这两题的题面会因上限不足而编译失败。
- 旧默认的“内存增速超过 2 GB/s 即杀”已关闭（D43）。启用它时，第一题在缓存已热的 5 次里 5 次都在约 0.5 秒处被误杀，第二题 5 次里 0 次；更早一轮中第一题通过、第二题被杀，可见结果取决于文件缓存冷热。
- Linux 上没有测过 Mathlib 题面的编译。

计划书的“单题终审低于 80 ms”在真实 Mathlib 题上没有达到：题面锁加两个内核的热态中位数合计，两题分别约为 844 ms 和 328 ms，还不含中心编译题面。

## 已知缺陷与余项

- 每个重放进程启动时先过七个样本，处理 `proofs_per_process` 份证明后重启。Mathlib 基座重启约需一分钟，期间没有备用进程就只能排队。
- 题面锁把超出解析上限的证书也报为 `Refused`，因此会计为证书无效。上限远大于正常证书，若要区分需在 `statement_lock.rs` 单列。
- Windows 上查询一次进程内存要约 100 ms，所以内存上限在运行中轮询、应答后异步复查，短暂的超限可能看不到。Linux 应另用 cgroup 兜底。
- 官方 C++ 内核自身的全局缓存没有审计，只有黑盒的跨请求顺序测试。
