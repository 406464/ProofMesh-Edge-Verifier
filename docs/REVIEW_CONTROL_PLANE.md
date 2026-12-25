# 控制面反方审查报告

审查者：review-control-plane，未参与实现。时间：2026-12-25 17:20 至 21:35（北京时间）。
方法：通读源码，在仓库副本里写攻击用例并运行。下文“已复现”指用例实际跑出了该后果；“仅推断”指只由代码得出。

## 结论

- 没有找到能让错误证明被签为 passed 的路径。这一条由通读终审链得出，不是证明；依据和未覆盖部分见“签发 passed 的路径”和“未审范围”。
- 共确认 15 个缺陷，没有一个会误签 passed。除 J、S、T 外，后果都是正确的结果丢失、任务得不到验证，或真命题被签为 failed。
- 15 个都已有修复。T（低）的修复未复验；C、M、R 由仓库自带用例覆盖，原攻击用例没有重跑。
- 没有中心节点，或中心节点暂不可用时，两名成员串通仍能使一个真命题被签为 failed（D41），见“残余风险”第 1 条。部署时应至少配置一个中心节点。
- 修 T 之前版本的测试结果：pmev-server 单元用例 80 项、`edge_api` 36 项、`review_attacks` 7 项通过。但 `edge_api` 整套连跑 20 次失败 3 次，见 T。修 T 之后没有再跑。

## 发现一览

| 编号 | 严重度 | 一句话 | 状态 |
|---|---|---|---|
| H | 高 | 第二次及以后的尝试全部被判为过期租约 | 已修，复验通过 |
| A | 高 | 中心复核慢时，最后一次尝试的正确证明作废 | 已修，复验通过 |
| B | 高 | 两人确认过的 failed 在中心停机后作废 | 已修，复验通过 |
| D | 高 | 中心一次瞬时 IO 错误就让任务以 infra_fault 终结 | 已修，复验通过 |
| C | 中 | 单个成员用故障或失联耗尽任务次数 | 已修，由仓库自带用例覆盖 |
| E | 中 | 换 worker_id 可无限次交坏证书 | 已修，复验通过 |
| L | 中 | 一份虚报的内存不足让任务只能等更大的机器 | 已修，复验通过 |
| N | 中 | 领取后主动退回，可独占任务 | 已修，store 层复验通过 |
| O | 中 | 一份中心判断不了的证书使任务终结 | 已修，复验通过 |
| K | 低到中 | 领取后不开始，可独占任务 | 已修，复验通过 |
| M | 低到中 | 同一成员占满上传名额与预算 | 已修，由仓库用例覆盖 |
| J | 低 | 三个 Mathlib token 让守卫把代码看成注释 | 已修，复验通过 |
| R | 中 | 两名成员各交一份坏证书，真命题被签为 failed | 有中心节点时已修；没有时为残余风险 |
| S | 低 | 分块超长时错误码不固定，用例间歇失败 | 已修，复验通过 |
| T | 低 | 租约恰好到期时答错错误码，用例间歇失败 | 已改，未复验 |
| P | 低 | 复核线程可被慢证书占住 | 仅推断，未修 |

I、Q 是疑点，见“已排除”；编号 F、G 没有使用。行号除另注外，都是发现时那一版的行号。

## 各项细节

### H 第二次尝试无法进行（高，已修）
- 位置：`crates/pmev-server/src/edge_api.rs:862-886` 的 `resolve()`，`edge_api/assign.rs:81-83`，`crates/pmev-store/src/job_repo.rs:588-595`。
- 触发：任务第一次尝试以 infra_fault 结束后，由另一成员领取。
- 机制：下发给节点的 attempt 固定为 1，还原租约时只换回真实 epoch，没有换回 attempt；store 比较整个租约，于是判为过期。
- 后果：start、renew、submit、decline 全部返回 409 stale_lease，任务无法重试。未开始的租约 120 秒后会不计次重排，可能一直循环（这一点仅推断）。
- 复现：HTTP 端到端，四个接口都返回 409。
- 修法：校验 `(epoch, attempt)` 为固定值，再把两者都换成 store 中的真实值。修后同一用例 start、renew、submit 均为 200。

### A 慢复核使最后一次尝试的证明作废（高，已修）
- 位置：`job_repo.rs` 的过期回收；待审状态当时有结算期限。
- 触发：第 3 次尝试交了 `.kproof`，中心在期限内没有给出结论（复核慢、重启或停机）。
- 后果：任务变为 Exhausted，之后到达的 passed 回执被拒：`job is not awaiting a verdict`。
- 修法：待审任务不过期，次数单独记。修后重启并过 3 天，passed 仍可落库。
- 用例：`a_slow_center_does_not_lose_the_last_proof`。

### B 已确认的失败被作废（高，已修）
- 触发：两名成员都报 failed，已等待签名，此时中心停机超过期限。
- 后果：任务回到 Queued，第二名成员的报告被改写成 InfraFault。
- 修法：同 A。用例：`a_confirmed_failure_survives_an_outage`。

### D 瞬时存储错误终结任务（高，已修）
- 位置：`edge_api.rs:1064-1147` 的 `prepare()` 与 `refuse()`。
- 触发：派单时读 payload 遇到一次 IO 或 SQLite 错误。
- 后果：第一次尝试就被签为 infra_fault。复现于 store 层；server 层的错误归类由代码确认。
- 修法：瞬时错误只延后重派，只有内容损坏才算故障；连续失败次数按任务落盘，超限隔离并告警（D33 第 8 条）。

### C 单个成员耗尽次数（中，已修）
- 触发：同一节点对同一任务连报 3 次 infra_fault，或连续失联 3 次。
- 后果：约 60 秒（报故障）或约 270 秒（失联）后任务终结。
- 修法：同一成员对同一任务最多计一次（D33 第 1 条）。原攻击用例没有重跑，依据是仓库自带的 `one_member_cannot_use_up_the_attempts` 与 `a_member_is_charged_once_per_job`。

### E 换 worker_id 反复交坏证书（中，已修）
- 后果：同一成员用 50 个 worker_id 交了 50 份坏证书，次数始终为 0，既占住任务又消耗中心算力。
- 修法：按成员永久排除。修后 50 个 worker_id 只成功 1 次。用例：`a_member_hands_in_a_worthless_proof_only_once`。

### L 一份虚报的内存不足（中，已修）
- 位置：`crates/pmev-scheduler/src/escalation.rs:319-323`。
- 触发：普通成员报一次内存不足，而线上没有更高档的机器，也没有中心节点。
- 后果：5 台合格机器在线，23 小时派单 0 次，到期签 infra_fault。按配额推算，一名成员每天约可影响 144 个任务（推算，未实测）。
- 修法：单份报告只排除该成员，硬性升档须两名成员或中心节点（D35）。修后 23 小时派单 1380 次。

### K 领取后不开始（低到中，已修）
- 触发：同一成员的两个 worker_id 轮流领取，让租约过期。
- 后果：攻击者缓存命中而诚实节点未命中时，25 小时占住 750 轮，诚实节点一次未得。任务曾开始过的，24 小时后以 environment 结束。
- 修法：第 2 次起按成员退避并计故障率（D35 第 3 条）。修后诚实节点最迟第 3 轮（240 秒）得到任务。用例：`a_member_cannot_hoard_a_job_by_never_starting`。

### N 领取后主动退回（中，已修）
- 位置：`job_repo.rs:1940-1978` 的 `decline()`。这是 K 修复后的绕过。
- 后果：25 小时占 4500 轮，诚实节点一次未得。
- 修法：节点退回按 K 的规则计，中心自己收回的派单走单独的 `give_back`，不计。修后诚实节点 3 轮内得到任务。只在 store 层复验。用例：`a_member_cannot_hoard_a_job_by_declining`。

### O 中心判断不了的证书终结任务（中，已修）
- 位置：`crates/pmev-server/src/central_review.rs:443-451`（8F03439968DC4AEA），`job_repo.rs` 的 `begin_verification`，`db.rs:67`。
- 触发：单个成员交一份引用不存在常量的 `.kproof`，或一份使内核超时、超限的 `.kproof`。
- 后果：中心反复重试同一文件，5 次后放弃并签 infra_fault/environment。该成员不计故障，绕过 D33。
- 复现：store 层已复现；“引用不存在的常量会归为无法判断”由代码确认，没有用真实内核跑过。
- 修法：D40。用例：`an_undecidable_proof_of_one_member_does_not_end_the_job`。
- 复验：次数用尽后只换成员，第二名成员的证书也得不出结论才终结。同时把复核中的 panic 改为计次（final_review.rs，原先不计次会无限重试；没有找到能触发 panic 的输入）。

### M 同一成员占满上传名额与预算（低到中，已修）
- 位置：`crates/pmev-server/src/edge_api/chunks.rs` 的 `begin()`，`edge_api.rs` 的 `receive_part()`、`MAX_UPLOADS`、`CHUNKED_UPLOAD_BYTES`。
- 触发一：同一成员 16 个 worker 各声明 256 MiB，第 17 个上传者得到 503 server_busy。
- 触发二：同一成员 16 个 worker 慢速发送，占满 16 个接收名额。
- 后果：诚实节点连续得到 503，停滞时限到后租约被收回，本人还被记 1 次故障。端到端复现（测试中停滞时限设为 8 秒）。
- 修法：名额与预算加每成员上限；服务端报忙的时间不算停滞。
- 用例：`edge_api.rs` 的 `one_member_cannot_take_all_upload_slots`，`chunks.rs` 的 `a_member_with_many_nodes_leaves_room_for_others`，均通过。

### J 守卫把代码看成注释（低，已修）
- 位置：`crates/pmev-arbiter/src/guard_v2.rs:450-485`（D38B73A0A58D1A31）。
- 触发：`open scoped Dioph` 后写 `D--[...]`。Lean 读成 token `D-` 加 `-`，守卫读成行注释，同一行其后的声明不受文本规则检查。`D/`、`</` 同理；`</` 只由枚举得出，未单独实测。
- 后果：真实 Lean 4.36.0 编译通过，隐藏的定理和 namespace 未被守卫看到。题面在提交内容之前冻结，另有题面锁与双内核，因此推断不会误签；隐藏的 `axiom` 仍被原文扫描拒绝。
- 修法：补入三个 token，并加从 Mathlib 枚举 token 的用例，升级 Mathlib 时会报出新的。复验：真实 Lean 与 Mathlib 下 `guard_v2` 26 项全过。

### R 两份坏证书使真命题被签为 failed（中，有中心节点时已修）
- 位置：`crates/pmev-server/src/central_review.rs` 的 `record()`。
- 触发：两名不同成员各交一份 `.kproof`，两个内核都以同类理由拒绝。
- 后果：签 failed/proof_rejected。坏证书只说明所交文件有错，不说明原题的证明有错。
- 依据：代码，以及仓库用例 `a_rejection_needs_proofs_of_two_members`。内核是替身，没有用真实内核跑过。
- 修法：D41 第 4 条。中心节点能承接时排除这两名成员，任务只交给中心节点。用例：`proofs_refused_for_two_members_leave_the_job_to_the_center`，好、坏两种结果都通过。

### S 分块超长时错误码不固定（低，已修）
- 位置：`crates/pmev-server/src/edge_api/upload.rs:408` 与 `:129`，用例 `crates/pmev-server/tests/edge_api.rs:1399`。
- 触发：分块比声明的长。写盘一侧返回 400，流量预算一侧返回 413，先到者为准（原因由代码推断）。
- 复现：`bad_chunks_are_refused_and_wrong_ones_start_over` 单跑 30 次失败 6 次，`edge_api` 整套跑 6 次失败 2 次（Windows，debug）。偶尔一次全过不说明已修好。
- 后果：两种都是拒绝，不影响裁决。worker 对 400 重传，对 413 直接放弃并报 resource_limit（`loop_runner.rs:1030-1043`），所以途中损坏变长的分块可能白白损失一次尝试（仅推断）。
- 修法：声明被接受之后固定返回 400，413 只用于声明的大小超限。修后该用例单跑 60 次全过。

### T 租约到期瞬间的错误码（低，已改，未复验）
- 位置：`crates/pmev-server/src/edge_api.rs` 的 `check_chunk()`，用例 `an_upload_without_new_chunks_loses_its_lease`。
- 触发：租约恰好在 `leased_payload` 与 `may_upload` 两次取时间之间到期（原因由代码推断）。
- 后果：应答 409 stale_lease，实际答 409 not_started。请求仍被拒，不影响裁决。
- 复现：修 S 之后 `edge_api` 整套连跑 20 次失败 3 次。保留了输出的 1 次是这一项；另外 2 次的输出没有保留，原因不能确定。
- 修法：`may_upload` 为假时再核对一次租约。改动已在仓库中，读过，没有重跑。接手人应把 `edge_api` 整套连跑 20 次以上，并保留失败输出。

### P 慢证书占住复核线程（低，仅推断，未修）
- 每个内核对一份证书最多运行 `check_secs`（默认 900 秒），复核线程默认 1 个。可信成员交慢证书时，其他证书只能排队。待审任务不过期，所以只拖延，不丢结果。
- 建议：按成员限制同时待审的数量，或派审时在成员之间轮转。

## 签发 passed 的路径

审查对象：`final_review.rs`、`kernel_pool.rs`、`kernel_pool/sieve.rs`、`official_replay.rs`、`statement_lock.rs`、`statement_compiler.rs`、`central_review.rs`、`central_setup.rs`、`settle.rs`、`receipt_signer.rs`、`job_repo.rs` 的 `complete()`。均已读，未发现绕过。

1. passed 只有一个产生处，须同时具备守卫结果、题面锁、sieve 接受和官方内核接受，四者的文件哈希与目标必须一致。
2. 任务内容取自 store，不取自节点。证书按 store 中的 SHA-256 定位，并重新核对。
3. 回执里的租约、epoch、attempt 取自 store，落库时再核对一次。
4. 环境故障、超时和 panic 都归为基础设施原因，走不到 passed；草稿和金丝雀不进入终审。
5. 复核次数在送审前落盘，任一步崩溃后只会重审或补签。
6. `settle.rs` 只签 failed 与 infra_fault。有过投票的租约在落库时拒绝 passed 与 failed。
7. DAG 模块不复核也不签：`central_review` 跳过，`settle.rs` 拒签，`store.complete` 拒绝 `lean4:dag-module` 的一切回执。
8. 题面编译器与两个内核由同一份配置和签名清单构造，不会各用不同的 Mathlib。
9. 冻结题面是装配文本的精确前缀，提交者写的内容都在其后。
10. 关于跨任务影响（D27）：待审表按 request_id 去重，结果与发起的任务对应；`rejections` 只影响 failed 的确认。没有发现前一个任务能改变后一个任务的 passed 裁决。内核进程自身的状态由 review-foundation 审查。

## 残余风险

1. **没有中心节点可用时，两名成员串通可使真命题被签为 failed/proof_rejected（D41 第 2、5 条）。**
   - 触发：两人各报一次 failed，或各交一份双内核都拒绝的证书；同时没有配置中心节点、中心节点离线，或 server 重启后中心节点还没有再次来领任务。
   - 后果：上游对叶子的 proof_rejected 不重试，比 infra_fault 重。正确的证明会被记为失败。
   - 依据：store 层用例 `a_confirmed_failure_survives_an_outage` 走通两人确认即可签 failed。
   - 建议：至少配置一个中心节点；`PM_VERIFY_EDGE_CENTRAL_MEMBERS` 须列出它的成员。
2. 两名成员串通可使一个任务得不到验证，D33、D35、D40 已写明。
3. `rejections` 只在内存里，重启或超过 1024 条会丢，代价是多要一名成员（仅推断）。
4. 提交者可以选择导入哪些 Mathlib 模块，理论上可能改变题面记号或实例的解释。没有找到实例（仅推断）。

## 已排除

- 疑点 I：单个成员拖满运行预算（合并任务只有 18 秒）即可终结任务。当前版本不成立，用例 `one_member_cannot_run_out_the_budget`。
- 伪造开头的 `ProofMesh.Shared` 块：上游在 helpers 之前总会先写冻结契约，并拒绝相关 namespace（核对上游代码得出）。
- `bad_chunks` 用例曾稳定失败：当时文件正在编辑，后续版本连跑两遍全过。Linux 上未测。
- 鉴权先于解析：限流和鉴权都在读请求体之前；start 与 submit 重新向 Host 核验身份。
- 分块上传：合并后重算整份摘要；目录以已核验的租约命名；重复声明和重传不会延长时限。

- 疑点 Q：把证书做到贴近大小上限，使加入见证定理后超限而无限重试。不成立，`kproof_meta/dag.rs:546` 先返回错误并归为提交者的问题。

## 未审范围

- 请求走私只读了代码，没有对真实反向代理测试；HTTP/2 未测。
- 没有注入真实的磁盘满、断电；崩溃后果由代码顺序和“重新打开数据库”用例得出。
- 没有做从提交到签发、使用真实 Mathlib 证明的整链运行。
- 默认忽略的用例中，下列各项我没有运行：`pmev-server` 的 `statement_compiler` 3 项、`full_chain` 1 项、`load` 1 项、`scheduling` 1 项；`pmev-arbiter` 的 `dag_closure` 2 项、`final_review` 7 项、`statement_lock` 1 项。它们需要真实 Lean、内核或 Mathlib，或者是测量。
- 题面锁重构后由 review-foundation 复审；我读过所列版本，没有另写攻击用例。
- `.kproof` 大小上限（D42）只读了代码与用例，没有测内存。
- P2P（D37）与模块索引（D38）：审查时 server 尚未接线，`p2p_peers` 恒为空，只读了决定文本，没有异议。
- DAG 闭包复核（D39）：`dag_closure.rs` 与 `Frozen::from_kproofs` 在 server 中没有调用者，`dag_api` 也不启动，未做攻击测试。接线前须另审。
- 金丝雀：`app.rs` 尚未接入调度端，只看了它不会走正式签名。
- 超大证明投票：server 不接受投票回执，未审。
- `callback.rs`、`plans.rs`、`http_util.rs`、`internal_api.rs` 读过，没有写攻击用例。

## 用例与运行方法

- `cargo test -p pmev-store --test review_attacks`：A、B、E、I、K、N、O。
- J：`cargo test -p pmev-arbiter --lib guard_v2 -- --include-ignored`。需要 `PMEV_LEAN_BIN`（官方 Lean 4.36.0 发布包中的 `lean`）与 `PMEV_MATHLIB_PATH`（已构建的 Mathlib v4.36.0 及其依赖各自的 `.lake/build/lib/lean`，用系统路径分隔符连接；可在 Mathlib 该标签下运行 `lake exe cache get` 得到）。约 2 分钟。
- C、D、H、L、M、R 没有另放用例。H、D、M 的回归由 `crates/pmev-server/tests/edge_api.rs` 和 `crates/pmev-store/tests/store/` 负责，R 由 `crates/pmev-server/src/central_review/tests.rs` 负责，L 由 `crates/pmev-scheduler` 与 `crates/pmev-server/src/scheduling/tests.rs` 负责。

## 审查所依据的文件版本

SHA-256 前 16 位。边缘文件在审查期间多次改动，结论以此表为准，之后的改动没有审过。

| 文件（`crates/` 下） | 哈希 |
|---|---|
| `pmev-server/src/edge_api.rs` | CC8C06602228F2A0 |
| `pmev-server/src/edge_api/assign.rs` | E7AD13249695826A |
| `pmev-server/src/edge_api/auth.rs` | CDCDAE7FB2B1E786 |
| `pmev-server/src/edge_api/canary.rs` | 3134C4BD04871679 |
| `pmev-server/src/edge_api/chunks.rs` | CBDD3A10CADD787C |
| `pmev-server/src/edge_api/dispatch.rs` | 860863D1AF23FCB0 |
| `pmev-server/src/edge_api/handle.rs` | A931A095DD8EA16B |
| `pmev-server/src/edge_api/limits.rs` | C077C44A3AE313AD |
| `pmev-server/src/edge_api/packs.rs` | 2DE555136038FE07 |
| `pmev-server/src/edge_api/settle.rs` | 7F986A67295A2F17 |
| `pmev-server/src/edge_api/upload.rs` | 3D9C7215C91FC6D5 |
| `pmev-server/src/edge_api/vault.rs` | 75447579BAB807CD |
| `pmev-server/src/app.rs` | 2DC676D0D94306A8 |
| `pmev-server/src/callback.rs` | 18C18CCC0B5EE9A4 |
| `pmev-server/src/central_review.rs` | 6C21F2B9B169C095 |
| `pmev-server/src/central_setup.rs` | C4C4DCEED8C9F527 |
| `pmev-server/src/config.rs` | 7573D688AC626487 |
| `pmev-server/src/http_util.rs` | 4801660BA7B4F0B9 |
| `pmev-server/src/internal_api.rs` | 6674284B7D1CBF71 |
| `pmev-server/src/plans.rs` | 0F067F275AC9BE14 |
| `pmev-server/src/scheduling.rs` | 99F23DBF67A50183 |
| `pmev-server/src/statement_compiler.rs` | 128F075CB48DC70E |
| `pmev-store/src/job_repo.rs` | 802886963C09D205 |
| `pmev-store/src/db.rs` | 9CE86BF932988CB1 |
| `pmev-store/src/schema.sql` | 7E1B0FE1A739E452 |
| `pmev-arbiter/src/final_review.rs` | A1283BCA9960626C |
| `pmev-arbiter/src/guard_v2.rs` | CD77C471EA64417C |
| `pmev-arbiter/src/kernel_pool.rs` | 36579EF61C4FC8A8 |
| `pmev-arbiter/src/kernel_pool/sieve.rs` | 7349828E0106B2D9 |
| `pmev-arbiter/src/official_replay.rs` | B35E2D59FE889012 |
| `pmev-arbiter/src/receipt_signer.rs` | BA1B0DFAA5C52A75 |
| `pmev-arbiter/src/statement_lock.rs` | 2654C1E2D3E99BC6 |

表中是测试所用的版本。21:35 时仓库中与表不同的文件：`pmev-server/src/edge_api.rs`（A2D5322D808DAD85，只多了 T 的改动，读过未测）。
