# 决策记录

## D1 共享协议类型的来源

`crates/pmev-contract/src/pm_v1.rs` 与 `lane.rs` 移植自 ProofMesh-Verifier 提交 `8326f0fa2203b42ac2ff0449cdf1d2b36f32a991` 的 `src/protocol.rs` 与 `src/lean.rs`。验签裁判取自 ProofMesh 提交 `42f7ba38ac8bab770290655664d4553bd2bb08de` 的 `rust/crates/pm-service/src/verifier/client.rs`。

## D2 compat_pm_host_e2e 的位置

计划书第 3 章把测试放在根目录 `tests/`，第 9 章又要求 `cargo test -p pmev-contract --test compat_pm_host_e2e` 可运行，而签名器在 `pmev-arbiter`。因此文件放在 `tests/`，由 `pmev-contract` 用 `[[test]] path` 注册，并以 dev-dependency 引用 `pmev-arbiter`。`check-layers` 检查普通依赖和构建依赖，不检查 dev-dependency。

## D3 exhausted 与最后一次 infra_fault

计划书 2.1 节写重试耗尽即 `exhausted`。旧 verifier（`src/queue.rs:992-1034`、`:614`，提交 `8326f0f`）的实际行为是：最后一次尝试回报 `infra_fault` 时，状态为 `completed` 并带签名的 `infra_fault` 回执；最后一次尝试的租约过期时才是 `exhausted`。以源码行为为准。

## D4 not_run 不得结案

旧 main 的 `/v1/complete` 接受 `not_run` 并签名，dev 提交 `0c91f3e` 已修复。本仓的正式任务不因 worker 回报 `not_run` 而完成或签发回执。多行公理报告的严格解析以 dev 提交 `42d4ff0` 为参考。

## D5 入队与仲裁的时序

Host 单次请求超时 15 秒，遇到 5xx 或断连会用 `/v1/status` 确认是否已收下。因此入队先持久化再应答，终审和仲裁全部异步，`/v1/status` 只读状态。同一 `request_id` 的比较范围包括整个 payload，不同即 409。MAC 对 `payload` 原始字符串计算，回读时不重新序列化。

## D6 same-host plans

旧系统中 Host 写计划文件，worker 读取（`pm-worker/src/service/plan.rs:807-823`），server 只收信封；专用档走 `/v1/enqueue` 时返回 422。本仓按计划书由 server 读取计划文件，对 Host 可见的行为保持不变。计划里的 `lean`、`lake`、`directory` 等路径不下发给边缘节点。

## D7 不剥离 .olean.server 与 .olean.private

计划书 5.1 (1) 让边缘只取 `.olean` 与 `.ir`。m4-relocator 用官方 Lean 4.36.0 实测，对 module 化的库不可行：

- 缺任一侧车时，普通 `import` 报 `failed to open file`；`leanexport` 同样失败。只有带 `module` 头的源文件配合 `lean --setup`、且 `importArts` 只列 `.olean` 时能导入。
- 健全性：含伪证明 `1 = 2` 的模块在侧车齐全时被 `leanchecker` 拒绝（返回 1，`declaration type mismatch`），删掉两个侧车后返回 0。公开 `.olean` 中的 theorem 只剩 axiom，而 `leanchecker` 对缺失侧车不报错。
- `checklemma --export-kproof` 按源码同样需要侧车，尚未实跑。

决定：

1. 基座包、CAS 清单和工作区默认带齐模块实际拥有的 `.olean`、`.olean.server`、`.olean.private`。
2. 清单逐模块记录应有的文件及各自哈希。非 module 化的模块本来就没有侧车，由清单明确标注，不能从“文件不存在”推断。
3. 缺少清单所列文件时停止并归为环境故障，不得继续复核，也不得判为通过。
4. 中心复核不能只看 `leanchecker` 的退出码，还要确认目标在复核环境中是带证明的 theorem，而不是 axiom。

## D8 边缘节点的 worker_id 沿用 draft-<12hex>

计划书写 `edge-<12hex>`。Host 的隔离降权按 `'draft-' || left(token_hash, 12)` 匹配（`pm-data/src/repo/account/members.rs:482-498`），换前缀会返回 `ok: true, demoted: 0`，降权静默失效。PAT 节点沿用 `draft-<12hex>`，推导方式与旧 verifier 一致。隔离回调返回 `demoted: 0` 时要记录告警，不能当作降权成功。

## D9 Host 侧的完整耦合面

除计划书列出的三个入口外，还要兼容：

- `GET /v1/stats`：用提交令牌鉴权，Host 超时 500 ms，响应上限 262144 字节（`pm-service/src/live/verifiers.rs`）。
- `POST /internal/verifiers/quarantine`：由本服务回调 Host，使用独立的隔离令牌（`pm-router/src/routes/account.rs:811-862`）。

内部状态 `verifying_central`、`awaiting_quorum` 对外一律映射为 `leased`；对外只出现 `queued`、`leased`、`completed`、`exhausted`。

“Host 零改动”指不改 Host 代码。切流时仍要配置 `PM_VERIFY_URL`、令牌、回执密钥、环境 ID 和 `PM_VERIFY_WORKER_ID=*`，并修改反向代理：上游 Caddy 示例没有放行 `/edge/v2/*`，旧 worker 路径的请求体上限为 32 KiB。

## D10 非 L1 档位相互独立

Host 要求每个专用档使用互不相同的 URL、固定 worker_id 和密钥，且不允许 same-host plans（`pm-host/src/config/verifier.rs:330-411`）。计划书的“单个 :8791 承接全部档位、统一 canonical worker”不成立。server 支持配置多个 lane 监听，各有独立的地址、capability、环境、canonical worker、提交令牌和回执密钥，请求只能进入所属 lane。

## D11 时限

- 胶水验证：Host 同步等待约 20 秒。重规划胶水每次生成新的 request_id，超时后重试不会接上旧结果，因此胶水任务优先派发，且不进入 Quorum 或多级升档。
- 叶子证明：Host 节点租约默认 1800 秒，轮询不续租。升档链要有总时限预算，超出时及早给出 `infra_fault`，不能假定晚到的通过仍会被接受。计划书第 6 章的超长任务在现有 MCP 流程中受此限制，需要在 STATUS 中说明。
- Host 串行轮询，`/v1/status` 必须快速返回，不等待任何验证工作。

## D12 切流、保留期与资源失败

- 新服务对旧 request_id 返回 404 时，Host 会把 MCP 作业判为永久故障。切流前先停止新派发并排空旧队列，或由新服务对未知 ID 只读查询旧服务。回滚同理。旧回执密钥保留在 `PM_VERIFY_RECEIPT_FALLBACK_KEYS`。
- 已完成任务和回执要长期可查，保留期可配置，默认不自动删除。
- 内存增长过快或写盘超限报 `infra_fault/resource_limit`，不判 `proof_rejected`。后者在叶子上不可重试，合并时会把任务置为 `MERGE_FAILED`。
- Host 不检查 `detail` 长度和自验证，由本服务保证。合并、重规划和 v4 交付不带提交者，此时无法判断是否自验证，须记录这一事实。
- 计划文件可能已被 Host 删除，读取时要容忍；`/v1/enqueue-lean` 的请求体上限不得低于 LeanPayload 的 2,621,440 字节。
- 上游 `certificate_ready` 写死为 `FALSE`（`pm-data/src/repo/goldbach.rs:78`），`.kproof` 提交快车道目前在 Host 侧不可用。

## D13 依赖包的签名与核对

- 签名格式只有一套：pmev-cas 的 `.ltoc` 签名清单。它含 toolchain、逐模块布局和逐文件哈希，支持门限与信任根轮转。边缘协议的 `PackRef`、`PrecompiledModule` 只引用包，不另带签名。
- `.ltoc` 不写 Host 的 `environment_id`，因为同一个基座包可被多个环境 ID 共用。环境 ID 到允许的包集合的映射由中心配置维护，任务通过 `pack_id` 与 `bao_root` 指定确切的包。
- worker 的核对顺序：下载清单并限制大小；验证签名；核对清单的 `pack_id`、`bao_root`、大小与任务一致，toolchain 与 `execution_spec.toolchain` 一致，所需模块在清单内；然后才下载并逐组校验包内容。任一项不符归为环境故障。已签名但不是任务指定的包同样拒绝。
- 签名密钥按用途分开。基座包用离线密钥；中心在线产生的项目模块用在线密钥，且该密钥不能签发基座库命名空间（如 `Init`、`Std`、`Lean`、`Mathlib`）的模块。

## D14 start 与尝试次数

首个沙箱运行前必须 `start` 成功，成功后才计入 `attempts`，对同一租约重发结果不变。开始前的拒领和租约丢失不计次。开始后不能再拒领，只能提交结果或 `infra_fault`。

## D15 下游内核的版本与已知问题

依据 read-kernel 的调研（除注明外为其实测）。内核 sieve 即计划书的 fast-lean-kernel，源码 `https://github.com/goldbach-proofs-resources/sieve`，leck 源码 `https://github.com/Goldbach-Proofs/leck`，均为 Apache-2.0。

- sieve HEAD `a5319442` 拒绝完整 Mathlib v4.36.0 基座（`INVALID_DECL_ALL`，由 `be176ad` 引入）。开发阶段固定其父提交 `07954486ef74b383fd9a522983a9822d0af9f8cd`。该版本缺少之后的内核加固，不能据此宣称可用于生产；升级门禁是能预热完整 Mathlib 且通过全部反例。
- 含 `_unsafe_rec` 的 `.kproof` 被判 `UNSAFE_DEF`。这不说明证明有错，不得归为 `proof_rejected`。
- 常驻 `check` 一次只收一个 `.kproof`，没有依赖字段；依赖须预先进入基座，或改用可重复 `--kproof` 的单次模式。
- 发布版 `panic=abort`，调用方必须能重启进程（源码结论）。响应含计划书未列的 `tainted`、`taint_reasons`；使用 `.olean` 基座时必然为 tainted。
- 缺 `.olean.private` 且未传公理白名单时，sieve 会以 0 退出并给出 `tainted_verified`。因此必须先按清单确认文件齐全，并始终传 `--allowed-axioms`。

## D16 题面锁

sieve 的 `accepted` 只说明声明通过内核检查，不说明证明的是哪道题；leck 不读 `.kproof`。签发 passed 前，中心必须独立确认以下全部内容：

1. `.kproof` 中目标常量存在，且是 theorem（tag 0）而不是 axiom（tag 3）。
2. 目标类型与冻结题面一致。期望类型由中心从冻结内容在 helpers 之前的环境求得，不采用边缘上报的类型。
3. 题面传递引用到的非基座常量，在 `.kproof` 中的定义与中心求得的一致。否则恶意节点可以保留类型的外形，只替换其中某个定义。
4. 目标传递依赖的公理只在允许的三个之内。
5. 上述检查与内核检查针对的是同一份字节。

优先评估 `CheckLemma --check-kproof`（目前只读过源码，未实跑），并核实它是否覆盖第 3 条；不足部分由本仓补上。

## D17 边缘回执与自验

计划书写回执约 1 KB。实测 Mathlib 基座下为 6,488,764 字节，因为逐个列出输入文件。边缘只上报回执的 SHA-256 和有界摘要，完整文件按需取；它没有签名，不作为裁决依据。边缘用 `--lazy-proofs` 自验还需要完整 `.olean` 基座（实测 127 秒、约 1.94 GB），对可直接上传的 `.kproof` 不要求自验，由中心复核。

## D18 固定版 sieve 不得单独支撑 formal passed

依据：m2-kernel-pool 把上游 `726f487` 的单测 `issue446_nested_inductive_index_mentioning_outer_rejected` 移到固定提交 `07954486` 上运行，固定版返回 Accepted，而上游要求以 `NESTED_INDEX_OCC` 拒绝。lead 核对了上游历史：`726f487` 的提交说明把它列为 Soundness 修复，且该提交在 `be176ad` 之后，因此目前没有哪个原版提交既含此修复又能预热 Mathlib v4.36.0。之后还有其他涉及误放行的提交，如 `9b1c4a2`（`#342 stdlib exploits`）和 `5f40fe3`，它们修的问题在固定版中是否存在尚未查明。目前没有由此推出 False 的证据。

`.kproof` 由边缘生成，恶意节点可以自带任意声明，所以：

1. 签发 formal passed 需要同时满足：sieve 接受、官方 Lean 4.36.0 内核对同一份字节独立重放接受、D16 题面锁全部通过、守卫通过。任何一项缺失或无法确认都不签。
2. 官方内核重放必须真正逐条检查声明，不能只读取或比对。能否由 CheckLemma 承担，要以实跑和反例为准。
3. read-kernel 实测：官方 Lean 4.36.0 内核（`611c117b`）用 `Kernel.Environment.addDeclCore` 直接检查该反例，结果为拒绝，三个正常的嵌套归纳对照组均接受；尚未经 `.kproof` 重放路径验证。因此：在重放工具能从 `.kproof` 读入该反例并拒绝、同时接受对照组之前，只允许与中心编译冻结内容所得完全一致的归纳声明；此后可以放行自带的归纳声明，由双内核把关。重放时必须把归纳声明整体交给官方内核检查，由它生成构造子与递归子，再与 `.kproof` 中的逐项比对，不得直接信任 `.kproof` 给出的递归子。结果中始终记录 `foreign_inductives`。
   条件已满足：lead 用 `tools/kproof-export` 的源码独立构建，重新生成样本后复跑（基座 `Init`），反例与全部伪造、截断、尾随字节样本均被拒绝，三个正常样本接受。因此放行自带归纳声明，前提始终是官方内核重放接受。Mathlib 基座尚未测试。
4. 因第 3 条或内核资质不足而不能签的，归 `infra_fault/environment`，不得归为 `proof_rejected`。
5. 发布构建不提供绕过第 1 条的配置开关。测试需要时只能通过测试代码注入。
6. 重放组件就绪前，正式任务停在待审，或在次数用尽后报 `infra_fault/environment`，绝不签 passed。

换用新内核的门禁：能预热完整 Mathlib v4.36.0，通过上游与本仓全部反例，并重新评估固定版到新版之间的修复。即使换用新版，也保留双内核。

## D19 金丝雀不可区分

依据：m5-canary 的实现与报告，以及对 `edge_v2.rs` 的核对。

- 边缘协议中的 `request_id` 一律是不透明句柄，对真实任务和金丝雀相同。由 server 用独立密钥对档位、真实 `request_id` 和 `epoch` 做 HMAC 得到；收到请求时按 `lease_id` 查出租约，重算后以常量时间比较。真实 `request_id` 不下发，否则节点可向 Host 查询：伪造的得 404，他人的真实作业得 403。
- `HeartbeatResponse` 去掉 `trust_state`。信誉变化会事后暴露哪一单是金丝雀。节点只会看到 `drain`，或领单被拒。
- 金丝雀沿用 `jobs` 表的 `canary_kind` 内部标记，不出现在 `/v1/status`、`/v1/stats` 和回执中，也绝不签名。它与真实任务共用租约号、限额、依赖计划和响应形状。
- 只下发经中心确认必败的变体；处罚只能依据 `CanaryViolation`。样本实测（20 个手写小命题）中，证明有余量的 43 个变体有 39 个仍能通过，说明先确认再下发不可省略。
- 残余风险：串通者若见过原任务，仍可比对出差别；首单必测可以预测。M5 黑盒门禁须比对真实的 `ClaimAssignment` 响应，目前只比对过 `EdgeTask`。

## D20 发布包与信任根

- 顺序固定为先重定位、再打包、再签名。同一清单内各文件的基址区间不得重叠。
- 取包策略所需的压缩后大小由中心从已验签的清单读取并缓存，不在 `module_artifacts` 加列，避免两处数据不一致。
- 字典只再省约 0.9%（实测样本为 `Init` 加 `LeanChecker`），保留为可选，默认不用。
- 信任根建议用 3 把离线密钥、门限 2；在线扩展密钥单独存放。正式密钥由用户在部署时离线生成和保管，仓库、CI 和 agent 不生成也不接触；开发只用测试密钥，且发布构建不得内置测试公钥。

## D21 Quorum 路径与 D18 的关系

超大证明无法由中心双内核复核，计划书为此规定了异构 Quorum、密码学承诺和随机抽查。其保证弱于中心复核：节点串通或共用同一内核缺陷时可能放过错误证明，抽查只能按概率发现问题。所以：

1. 只有客观上超出中心能力的任务才可走 Quorum，节点不能自行选择或诱导进入。
2. 每个投票节点须分别用 sieve 与官方 Lean 内核检查；中心仍独立执行题面锁和守卫。
3. 功能完整实现并测试，但默认不签 passed，直到 lead 审阅威胁分析并由用户确认接受该风险。

## D22 官方内核重放的结果归类

重放工具目前把内核抛出的任何异常都报为 `rejected`，其中可能包括递归过深、资源耗尽、缺依赖。所以：

- 重放结果只有 `accepted` 有签发意义；`rejected` 本身不等于 `proof_rejected`。
- 工具应区分：声明确实不成立、缺常量或依赖、资源或内部限制、格式错误。未知类别按 `infra_fault/environment` 处理。
- sieve 与官方内核结论不一致时一律不签，保存样本并告警，归 `infra_fault/environment`。
- 调用方先把 `.kproof` 存为中心私有、不可改写的文件并记录哈希，再让两个内核与题面锁读取同一文件，避免检查之间被替换。

## D23 沙箱部署条件

依据 m3-sandbox-linux 在 `pmev-dev` 的实测。

- Linux worker 以非 root 用户运行在 `Delegate=yes` 的 systemd 单元或 scope 中；内核不低于 5.14，需要 Landlock 和 PSI。能力缺失时拒绝执行。
- `swap_bytes` 在两个平台都表示上限。Windows 不单独提供交换额度，按 0 处理，JobObject 的提交内存硬顶不变；非零值不报错。
- PSI 默认门槛（20%、60 s）在实测中很难触发，主要防线是内存硬顶和超时。不要把 PSI 当作主要保护来宣传。
- 尚未验证：真实 zram、受 AppArmor 限制的原生 Ubuntu、计划书的 16 GB 机器加 50 GB 炸弹门禁。

## D24 调度器接入 server

依据 m5-scheduler 的交付报告。

- 边缘派单必须经过 `chbl_router`；持有证明与升档的状态机由 server 驱动，worker 只应答。
- 过滤器编码与 `custody_digest` 是 server 与 worker 的共享契约，移到 pmev-contract；pmev-scheduler 改为引用，不留两份实现。
- 过滤器实测约 1.15 字节/键（50 万键 573,468 字节）。M1 的 2,000 worker、250 MB 门禁不放宽：server 为摘要设全局字节预算和单节点键数上限，超出时节点优先上报最近使用的模块。已签名基座包所含模块若能由包哈希推出，就不逐个计入摘要。最终以实测内存为准。
- 升档时被排除的成员与 `trusted_only` 要持久化，重启后仍有效。报告配额只在内存中，重启后重新计数，属于已知限制。
- 持有证明 `Failed` 时取消亲和并扣信誉；`Disclaimed` 只标记缺失，不处罚。
- 派单耗时的正式数字须在正式 crate 内用 release 构建重测，并同时报告中位数、P99 与最大值。

## D25 双内核分歧已实际复现

m2-kernel-pool 用 847 字节的 `.kproof`（含完整递归子的 issue446 反例，`Gap.T`）实测：固定版 sieve 返回 accepted，官方 Lean 4.36.0 重放返回 rejected，对照组两边都接受。目标定理本身是 `1=1`，没有由此推出 False。

- 该样本作为 D18 的回归测试：任何只凭 sieve 接受就签发的改动都必须让测试失败。
- `Forge.lean` 的 `nested_index` 样本缺递归子，sieve 会因 `REC_COUNT` 拒绝，测不到这个缺口，不能代替上述样本。
