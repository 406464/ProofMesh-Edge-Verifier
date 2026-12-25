# 多模块证明：`POST /v1/enqueue-dag`

对应计划书第 6 章与 M6，健全性条件见 [DECISIONS.md](DECISIONS.md) 的 D30 与修订它的 D39。
纯逻辑在 `crates/pmev-scheduler/src/dag_l2.rs`，HTTP 在 `crates/pmev-server/src/dag_api.rs`，持久化在 `crates/pmev-store/src/dag_repo.rs`。

## 现状

| 部分 | 状态 |
| --- | --- |
| 清单校验、拓扑序、就绪推进、失败传播、D39 空 `assumed` 证书核对与根闭包结案、重启恢复 | 已实现并测试（`pmev-scheduler/src/dag_l2.rs`） |
| 存储层 D39 门禁（`Store::complete` 拦截 `lean4:dag-module` 及普通路径 `lean4:dag-l2` passed、`conclude_dag_module`、`complete_dag_passed`、`open_dags_after`、`job_status`/`lane_stats` 隐藏内部模块） | 已实现并测试（`pmev-store`） |
| 提交与查询接口、原子入库、重放与冲突 | 已实现并测试（`pmev-server/src/dag_api.rs`），`app.rs` 尚未启停接入 |
| 中心编译定义模块、生成封口模块、核验完整类型摘要 | 已实现并测试（`pmev-server/src/dag_driver.rs` 的 `SandboxDagCompiler`） |
| 合成闭包、题面锁与内核复核（支持 D46 官方单内核及可选 `sieve` 双内核） | 已实现并测试（`ArbiterDagClosureReviewer` 接入 `dag_closure`、`Frozen::from_kproofs`、`ReplayPool` 与可选 `KernelPool`） |
| 崩溃安全自动驱动与 `lean4:dag-l2` 结案签发（含 D29 期限、D33/D40/D41 拒证处理、签出 `passed`/`failed`/`infra_fault`） | 已实现并测试（`DagDriver`）；`edge_api/settle.rs` 的 `Settler` 已显式跳过 `lean4:dag-module` |
| 向边缘下发中心产物（`DispatchBundle`）、边缘执行 `lean4:dag-module`、`app.rs` 启用开关与 Mathlib 规模实测 | 尚未完成，通道仍保持关闭 |

因此这条通道目前不能启用。配置里写 `lean4:dag-l2` 会被拒绝，中心无法启动；否则任务会被收下却永远没有结论。
上游 Host 不调用这个接口，原有三个接口的行为不变。

## 请求

DAG 通道有自己的监听端口和提交令牌，提供 `/v1/enqueue-dag`、`/v1/status` 和 `/healthz`。令牌在读取 body 之前核对。

```json
{
  "request": { "capability": "lean4:dag-l2", "content_sha256": "<manifest 字节的 SHA-256>", "...": "其余字段同 pm_v1" },
  "manifest": "<下述清单的 JSON 文本>",
  "sources": { "<源码的 SHA-256>": "<源码>" },
  "submitter_member_id": "可省略"
}
```

`manifest` 是字符串而不是对象，这样 `content_sha256` 有唯一确定的字节可算。清单含每份源码的摘要，所以请求与回执里的 `content_sha256` 覆盖全部内容。

清单：

```json
{
  "schema_version": 1,
  "root": "Big.Root",
  "modules": [
    { "module_name": "Big.Defs", "role": "definitions", "source_sha256": "...", "imports": ["Mathlib"] },
    { "module_name": "Big.A", "role": "proof", "source_sha256": "...", "deps": ["Big.Defs"],
      "signatures": ["theorem Big.A.main : Big.two = 2"] },
    { "module_name": "Big.Root", "role": "proof", "source_sha256": "...", "deps": ["Big.A"],
      "signatures": ["theorem Big.main : Big.two + 0 = 2"] }
  ]
}
```

- `definitions`：含定义，没有签名，只能依赖其他定义模块，只由中心编译。
- `proof`：对外只提供 `signatures` 里的定理。其余声明、属性和记号对下游不可见。
- `deps` 是清单内的直接依赖，`imports` 是执行环境里已部署的模块。编译时的头部只由这两项生成。

### 校验规则

| 规则 | 原因 |
| --- | --- |
| 无环、无缺失依赖、无重复依赖，每个模块都被根用到 | 图必须能完整推进 |
| 模块名不区分大小写地唯一，段名不能是 Windows 设备名 | 否则两个模块会落到同一个文件 |
| 首段不得是已部署库的名字，也不得与任何 `imports` 的首段相同 | 防止冒充 Mathlib 等库 |
| 定理用全限定 ASCII 名，整份清单内唯一，不得与三个内核公理重名 | 封口按名字核对，名字不能有歧义 |
| 定义模块不得依赖证明模块 | 题面的环境只由源码决定，与证明结果无关 |
| `deps` 与 `imports` 至少有一项，只用核心库时写 `Init` | 头部为空时，源码开头的 `prelude` 或 `module` 会生效 |
| 源码里不得出现整词 `import`，注释里也不行 | 否则能绕过清单；与守卫同一规则 |
| 源码与摘要一一对应，不多不少 | 回执所指的内容必须确定 |

### 上限

| 项目 | 上限 |
| --- | --- |
| 请求体 | 48 MiB，同时最多缓冲 2 个 |
| 清单 | 2 MiB |
| 模块、依赖边、定理 | 1,024、8,192、4,096 |
| 每个模块的头部加源码 | 2 MiB |
| 源码合计 | 32 MiB |
| 每个模块的签名、单条签名、头部条目 | 与 `/v1/enqueue-lean` 相同 |

定理数的上限使进度记录不超过存储层的 2 MiB，测试按最长名字验证过。

### 幂等与错误

请求、清单和源码集合都相同，返回 `replayed`，不改动已有进度，重启后也一样。同一 `request_id` 内容不同，返回 409。

| 状态码 | 情形 |
| --- | --- |
| 400 `invalid_request` | JSON 语法错误、字段值非法，`content_sha256` 与清单不符 |
| 422 `invalid_request` | JSON 缺字段、有多余字段或类型不对 |
| 401、405、413 | 令牌、方法、大小 |
| 409 `request_conflict` | 重放内容不一致 |
| 422 `scope_mismatch` | 能力或环境不属于本通道 |
| 422 `manifest_rejected` | 清单或源码违反上述规则，`detail` 说明是哪一条 |
| 503 `queue_busy` | 请求体名额或写入名额已满 |

## 信任论证

### 为什么不能直接导入上游的 `.olean`

Lean 导入 `.olean` 时不重新检查其中的证明。节点只要改动一个文件，就能让下游在错误的环境里通过。所以：

1. 边缘产出的 `.olean` 只作为该模块终审的输入，不交给下游。
2. 定义模块由中心从冻结源码编译，产物原样供下游导入。
3. 证明模块通过中心终审后，中心另行生成封口模块，其中每个签名只是一条 `axiom`。下游只在编译时导入它，终审时会换回真实证明，见下文。

模块只有在全部上游（含间接）都已封口后才会派发。

### 模块终审复核完整闭包（D39）

冻结的重放工具 `tools/kproof-export/Replay.lean` 拒绝文件里的任何 `axiom` 声明，因此含封口公理的模块文件无法终审。不为此放宽内核工具，改为：

1. 合成器把封口公理换成上游已复核的真实证明，得到“该模块加全部上游”的闭包。
2. 对这个闭包执行题面锁和双内核。允许的公理仍只有 `propext`、`Classical.choice`、`Quot.sound`，封口集合恒为空。
3. 封口的完整类型仍须与上游终审过的类型一致，不一致就拒绝合成。
4. 根模块的终审就是整棵树的闭包复核，不另做一次。通过之后才可能签 passed。

合成器不在可信范围内，它出错只能导致被拒。为此，题面锁要直接读中心编译定义模块得到的原始文件，不能从合成结果里取题面。

类型必须比对，只看名字不够。用 Lean 4.36.0 实测：把上游封口的类型从真命题换成 `Big.two = 3`，名字不变，下游证出了 `False`，`#print axioms` 的输出仍只有 `[Big.A.main]`，退出码为 0。这里和下面的实测都可用 `crates/pmev-scheduler/tests/dag_seal_lean.rs` 复现。

对实现合成与终审的人：

- 封口模块不能与原模块一起导入，要用原证明替换对应的公理。这样只会增加可判等，下游的类型检查仍然成立。
- 各模块未公开的辅助常量可能重名，合成时要改名。实测两个模块各有一个 `Big.aux` 时，同时导入会报 `environment already contains 'Big.aux'`；改名后合成的文件不依赖任何公理。合成器的输入只能是由各模块原始导出拼成的文件，已合成或已加锁的文件会因保留名被拒，所以要保存原始导出。用法见 [KPROOF.md](KPROOF.md)。
- 闭包超过中心复核上限（D28，256 MiB）时，结论为 `infra_fault/resource_limit` 并写明原因，不得签 passed。
- 上游各层都已通过，本模块的证明却只在闭包里被内核拒绝，可能是中心自相矛盾，应告警。合成失败记为 `infra_fault/environment`，不算提交者的错。
- 代价：上游会被重复检查，长链总耗时可能按平方增长。十个小模块的链实测如下（Windows，Init 基座，只跑一轮，机器上有其他任务）：闭包从 7,212 字节增到 29,540 字节，合计 183,610 字节，是单模块合计 74,241 字节的 2.5 倍；合成与加锁合计 53 ms，官方内核合计 617 ms，sieve 合计 675 ms，两个内核全部接受。复现用 `pmev-arbiter` 的忽略测试 `a_chain_of_ten_modules`，环境变量见 `tools/kproof-export/README.md`。这些证明很小，**不能推算 Mathlib 规模，那部分没有测**。

按 D39，现行 `crates/pmev-scheduler/src/dag_l2.rs` 已收紧以下两条不变量：

- `Certificate.assumed` 恒须为空，非空一律以 `UnexpectedAxiom` 拒绝。
- `Progress::seal` 在封口根模块时直接由根模块的完整闭包证书关闭整体（`ClosureCertificate::from_root`），不再要求另跑第二轮内核。

### 题面锁

根命题的含义取决于别的模块里的定义、实例和记号。`Plan::seal` 给出逐层承诺：定义模块含源码，证明模块含签名，两者都含 `imports` 和上游的承诺。根的承诺因此覆盖全部传递定义；只改某个证明的写法不会改变它。编译题面时应使用同一批中心编译的定义模块。

这只保证题面在提交后不变。提交者写的定义是否表达了原意，系统无法判断，回执也不作此声明。

## 任务与回执

- `lean4:dag-l2` 是整体任务，由中心持有，边缘领不到。它是唯一对外签发的回执，字段与其他任务相同，`content_sha256` 指向清单。
- `lean4:dag-module` 是单个模块的内部任务，编号由父请求、模块名和上游产物决定，上游产物变了就是另一个任务。它的结论只在上游封口成立时有效，所以 `/v1/status` 对它返回 404，不能当作独立证明使用。
- D30 条件一：原有接口和通道配置都不接受这两个能力。`/v1/enqueue-lean` 返回 400，`/v1/enqueue` 返回 422，配置加载失败。

| 情形 | 整体结论 |
| --- | --- |
| 某个模块的证明被拒 | `failed/proof_rejected` |
| 没有模块被拒，但有模块超时、超限或环境故障 | `infra_fault`，类别取自该模块 |
| 全部封口，闭包复核出故障 | `infra_fault` |
| 全部封口，闭包通过 | 由 `DagDriver` 经 `Store::complete_dag_passed` 签发 `passed`（通道待 `app.rs` 接线启用） |
| 整体期限已到，没有更早的结论 | `infra_fault`；已有模块故障时取其类别，否则为 `timeout` |

出现失败后不再派发新模块，等在途模块结束才下结论；有模块被拒时优先报告被拒。这样结论不取决于各份报告到达的先后。到期后不再等待在途模块。

期限从第一个模块实际开始执行时算起，排队时间不计（D29）。时长由将来的驱动决定，目前没有设定。

## 重启恢复

任务、源码和进度在同一事务里入库。进度以版本号做比较后写入，两个写者不会互相覆盖。读回时重新核对清单摘要、模块数、定理名，以及“已封口的模块其上游都已封口”；任何一项不符都按损坏处理，不会当作已封口。

启动后用 `open_dags` 找回未完成的整体，`Progress::running` 给出要按同一份订单重派的在途模块。整体的结算租约不过期，重复领取时 `epoch` 递增，`attempt` 不变。

## 启用前还缺什么

已完成的基础设施（`dev` 分支）：D39 存储与调度门禁（`Store::complete` 拒绝 `lean4:dag-module` 与普通路径 `lean4:dag-l2` passed、`conclude_dag_module`、`complete_dag_passed`、空 `assumed` 核对）、`SandboxDagCompiler`（中心编译定义与封口模块并校验类型摘要）、`ArbiterDagClosureReviewer`（全闭包合成、题面锁、支持 D46 官方单内核及可选 `sieve`）、崩溃安全 `DagDriver`（按 `artifacts -> seal -> save_dag -> conclude_dag_module` 落盘并签发 `lean4:dag-l2` 回执），以及 `edge_api/settle.rs` 的 `Settler` 跳过 `lean4:dag-module`。

启用前仍缺以下 4 项：

1. `edge_api/assign.rs` 接入 `DagDriver` 持久化的 `DispatchBundle`，在派发 `lean4:dag-module` 时把中心定义/封口模块产物随 `ClaimAssignment` 下发给执行方。
2. `pmev-worker` 支持声明与执行 `lean4:dag-module` 能力，按派单核对上游封口模块摘要后装载/编译并上报 `.kproof`（跨平台 `.olean` 逐字节一致性仍需确认，不一致时由节点自编封口模块）。
3. `crates/pmev-server/src/app.rs` 与配置加载放开 `lean4:dag-l2` 的显式 opt-in 开关，接入 `dag_api` 路由并拉起 `DagDriver` 后台循环（必须在前两项完成后再做）。
4. 真实 Mathlib 规模的多模块 DAG 长链实测，评估 D39 闭包重复复核耗时与内存占用，并把实测数据补入本文档。
