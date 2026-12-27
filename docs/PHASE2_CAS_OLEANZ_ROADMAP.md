# Phase-2 CAS 与 OleanZ 压缩分发演进计划书（Roadmap & 设计预期）

> - **状态**：规划中（紧随 Stack B 性能大更新推全后的下一阶段演进）
> - **适用范围**：`crates/pmev-cas`、`crates/pmev-server`（`edge_api/strategy_b.rs`、`scheduling.rs`）、`xtask/src/index_modules.rs` 及外部打包工具 `pmev-pack`
> - **预研归档与实机基准真相源**：私有实验室归档仓库 [`ProofMesh-org/proofmesh-perf-lab-20261227`](https://github.com/ProofMesh-org/proofmesh-perf-lab-20261227)（含全部实测数据、10,000 例对抗 Fuzz 源码及预研补丁）

---

## 1. 背景与目标定位

Stack B（Tier-A 全满贯 + `grayhat` 加固 + 可选本地 `PchCache` + 配套 `fast-lean-kernel` 双核优化）推全后，已经基本吃满了**中心内存压降（`-73.8%`）、双核并发吞吐（`8×–12×`）、SQLite 与弱网控制面稳定性、以及全部已知安全漏洞修复**的红利。

下一阶段（**Phase-2 CAS**）不重复改造计算内核与热路径调度，而是**聚焦解决大规模接入外部低带宽志愿机、小内存 `tmpfs` 边缘节点、以及 Mathlib/Goldbach 基座频繁升级时的 3 个结构性瓶颈**：

1. **全量基座分发过重**：`7.56 GiB` 原始 Mathlib + Lean + Goldbach `.olean*` 语料经传统 `zstd -3` 压缩后仍达 `2.07 GiB`，10 Mbps 家用志愿机单次冷拉/大升级需 `~30 分钟`，200 台节点月出口流量高达 `8.14 TiB`。
2. **`6 GiB tmpfs` 内存盘边缘机颠簸**：传统单层 `zstd -3` 无法在 `6 GiB tmpfs` 内同时容纳冷包与热解 `.olean`，每 100 笔作业被迫回源重拉 `3.24 GiB`，解压峰值 RSS 达 `~560 MiB`。
3. **跨版本升级重传浪费**：Mathlib/Goldbach 上游小改动导致 `.olean` 紧凑区指针全局平移，传统整包重下需重传 `2.07 GiB`，而朴素分块去重（如 `FastCDC`）实测反而更差。

---

## 2. 核心架构设计（5 大模块）

### 2.1 `OleanZ` 逐模块列式压缩帧（`PMOZ\x01`，`s4 / s11`）

- 将每个 Lean 模块的三件套（`.olean`、`.olean.server`、`.olean.private`）与 `(.ir.sig, .ir)` 按内部对象结构做列式转置与残差编码，再交由 `zstd -4` 消除残余熵。
- **O(1) 预筛早退门禁**：对 `(MPZ + SARR) > 50%` 或 `raw < 1024 B` 的高熵/极小模块自动早退直出 `zstd`，避免负收益与无效 CPU 消耗（实测 `0/563` 误杀）。
- **多核打包不降速**：`8T–12T` 编码吞吐达 `1,130–1,159 MiB/s`，实测反超 `zstd -3`（`860–1,044 MiB/s`），同时将压缩体积再缩小 `4.07×–5.32×`。

### 2.2 非 Solid `OleanzAppendPack` 容器（`PMPL + PMIX + PMAPTRL1`）

- 拒绝 Solid 跨模块联合压缩（540 模块单查实测造成 `573.7×` 读放大），采用按模块组独立帧 + 尾部索引的非 Solid 追加容器：
  - 单模块随机读取放大严格保持 **`1.000×`**；
  - 200 台边缘节点的基座 inode 总数从 `~2,600,000` 压至 **`200`**（每机 1 文件），清理回收提速 **`165.7×`**；
  - 帧与索引双层 `CRC32` + `BLAKE3` 校验，防截断、别名拼接与尾部注入。

### 2.3 `InflightRawGate` 内存闸门 + 二层冷热缓存（`.cold/`）

- **二层 `LocalStore`**：在边缘节点划分常驻 `.cold/` 冷层（全量 Mathlib + Lean + Goldbach 仅占 **`0.51 GiB`**）与按需水合热层 LRU（`5.55 GiB`）。命中热层零开销，淘汰后从 `.cold/` 本地 `1.44–1.55 GiB/s` 秒级水合，**零 HTTP 回源**。
- **`InflightRawGate` 并发解包闸门**（带写者优先防饥饿）：
  - **默认档（`256 MiB`）**：`8T–12T` 水合 `772 MiB` 语料达 `1.44–1.55 GiB/s`（反超无闸门 `+18.3%`，缓解 L3/堆锁争用），峰值 RSS `~496 MiB`；
  - **紧边缘档（`UnpackerLimits::constrained_edge()`，`128 MiB`）**：硬锁峰值 RSS **`≤ 310 MiB`**（较 `zstd` 省 **`-48%`** 内存），专治 4–6 GiB 小内存容器节点。

### 2.4 `C2-S11` 1-Hop 平移不变增量引擎（`PMD1\x01`）

- 针对 Mathlib/Goldbach 跨版本中段波及编辑，逐流提取 `OleanZ` 语义列并用旧版对应流作为字典执行 `zstd --patch-from`（严限 **1-Hop**，禁止多跳链式依赖防放大与腐化）。
- 实测在独立 `OleanZ`（`14.87×–17.86×`）之上**再削减 `-85.82%`**：一次 100% 全锥波及的 `7.56 GiB` 基座大升级仅需传输 **`73.8 MiB`**。
- 源站缺失旧基座或校验失配时自动无损降级回落完整 `OleanZ` 帧（`DeltaMissFallback`），零阻断。

### 2.5 `OleanZ`-感知无偏 `CustodySlicePool` 与双层 Custody Profile

- 中心 `scheduling.rs` 集成 0 B `tmpfs` 占用的 CSPRNG 一次性切片挑战池，并支持 `ResampleSource.{group, member_idx}` 以兼容 `OleanZ` 打包成员重采样。
- **强约束**：在双层 Custody Profile（区分基座签名树与边缘私有段）正式上线前，**严禁向边缘剥离 `.olean.private`**，否则单层 `bao_root` 会在 30–90 分钟内触发 `ExcessiveDisclaims` 误杀诚实节点。

---

## 3. 量化设计预期（实机语料锚定）

以下指标均锚定于真实 `7.56 GiB` 全量基座（Mathlib 4.36 + Lean 4.36 + Goldbach）与 `772.17 MiB` 真机混合语料（23 Goldbach 模块 + 190 Lean 4.36.0 三件套）实测：

### 3.1 核心收益对比（Phase-2 CAS vs 当前 Stack B `zstd -3`）

| 指标维度 | Stack B 基线（`zstd -3` 单层） | Phase-2 CAS 预期目标 | 相对 Stack B 净增益 |
|---|---:|---:|---|
| 全量基座包体积（`7.56 GiB` Raw） | `2.07 GiB` (`3.65×`) | **`0.51 GiB`** (`14.87×–17.86×`, Goldbach `22.15×`) | **体积 `-75.4%` (`4.07×`)** |
| 100% 全锥基座大升级下载体积 | `2.07 GiB` | **`73.8 MiB`**（1-Hop `C2-S11`） | **体积 `-96.5%` (`28.7×`)** |
| `10 Mbps` 家用志愿机同步耗时（下载+8核水合） | `29.7 分钟` | 冷启 **`7.4 分钟`** / 滚版 **`71 秒`** | **冷启 `4.0×` / 滚版 `25.1×`** |
| `100 Mbps` 公网/跨区 R2 同步耗时 | `3.0 分钟` | 冷启 **`52.2 秒`** / 滚版 **`15.3 秒`** | **冷启 `3.5×` / 滚版 `11.9×`** |
| `1 Gbps` 机房/校园网同步耗时 | `21.5 秒` | 冷启 **`12.9 秒`** / 滚版 **`9.7 秒`** | **提速 `1.7×–2.2×`** |
| `6 GiB tmpfs` 边缘节点回源颠簸（每 100 单） | `3.24 GiB` | **`0.00 GiB`**（冷层 `0.51 GiB` 常驻） | **回源 `-100%`** |
| 紧边缘解压峰值 RSS（`G=128 MiB`） | `~561 MiB` | **`≤ 310 MiB`** | **峰值内存 `-48%`** |
| 200 台 Worker 月度源站出口流量（含周滚版+日更+颠簸） | `8.14 TiB/月` | **`0.26 TiB/月`** | **出口流量 `-96.8%`**（无颠簸大盘机亦省 `-83.2% ~ -89.4%`） |

### 3.2 诚实性能边界（运维配置查表）

- **带宽盈亏平衡点**：`OleanZ S4+z4 (G=256M)` 胜过 `zstd -3` 的实测拐点为 **`1.17 Gbps (1T) → 4.30 Gbps (8T) → 4.97 Gbps (12T)`**。
- **公网 / `≤ 4 Gbps`**：一律优先 `OleanZ`（`≤ 100 Mbps` 用 `S11+z4`，`1 Gbps` 用 `S4+z4`），默认 `T = min(8, 物理核数)`、`G = 256 MiB`。
- **`10 Gbps` 同机房万兆内网（明确非优势区）**：纯拉流速度 `zstd -1 (T=6..8)` 需 `5.5s` 快于 `OleanZ` 的 `9.0s`（CPU 解码追不上万兆网卡）；万兆内网如只追求极限拉流速度应保持 `zstd -1`（且线程封顶 `8T` 防 L3 墙掉速），仅在需要 `4×` 冷缓存容积或向公网分发时启用 `OleanZ`。

---

## 4. 安全红线、对抗测试标准与反模式禁区

### 4.1 代码与架构红线

1. **核心冻结文件触碰数必须为 `0 / 5`**（`Replay.lean`、`KProof.lean`、`statement_lock.rs`、`kproof_meta/dag.rs`、`guard_v2.rs`）；
2. **零新增外部 Cargo 依赖、零 `unsafe`（保持全线 `#![forbid(unsafe_code)]`）、零生产路径 `unwrap()/expect()`**；
3. **100% 保留 Stack B 的 16-Stripe `PayloadStore`**：落地时必须保持中心 `blobs/payloads/` 为双向可回退的 `<sha256>.zst` 布局（应用预研补丁时严守 `--exclude=crates/pmev-store/src/payload.rs --exclude=crates/pmev-store/src/job_repo.rs`），避免误入不可逆单向 `AppendPack` 中心存储。

### 4.2 强制对抗 Fuzz 门禁（合并前必须复验通过）

所有新增二进制解析器（`PMOZ\x01`、`OleanzAppendPack`、`PMD1\x01`）必须通过 **10 类恶意输入 × 每类 ≥ 250 例** 对抗 Fuzz 且达成 **`100.00%` 拦截 / `0` 崩溃 / `0` OOM / `0` 误杀真实 Lean 4.36.0 种子**：

1. 随机截断（`UnexpectedEof` / `InvalidTrailerMagic`）
2. 头部单/多位翻转（含空流 `ol == 0` 的 `patched_mask` 非规范位拒收）
3. `u32 / u64` 长度与偏移溢出
4. 真实 `32,467×` 全零压缩炸弹（`DecompressionBomb` / 绝对字节上限）
5. `zstd` `windowLog = 25..31`（32 MiB–2 GiB）解压窗口炸弹（强制 `window_log_max(24)`）
6. 伪造 `orig_len` 绕过 `InflightRawGate` 攻击
7. 尾部拼接 / 重复文件类型 / Footer 别名伪造
8. 非法标志位与多跳（`hop > 1`）增量注入
9. 伪造 zstd 字典魔数 `0xEC30A437` 碰撞攻击
10. 合法 zstd 帧内 1-bit 载荷篡改（`CRC32` / `BLAKE3` 密码学层 100% 捕获）

> 预研原型已于 `proofmesh-perf-lab-20261227` 在真实 `libzstd` 上跑通 `10,000 / 10,000`（含 `.flksnap COLX`）全拦截，恶意帧拒绝延迟 `p50 = 0.60 µs`，全压测期间 RSS 攻击增峰仅 `+0.05 MiB`。

### 4.3 已证伪的 5 条反模式（后续迭代严禁重踩）

| 反模式 | 实测负收益 | 正确做法 |
|---|---|---|
| 用 `FastCDC (16K/64K)` 对 `.olean` 做增量去重 | 比独立 `OleanZ` 反大 **`+81.7% ~ +350.7%`** | 采用 `C2-S11` 逐流 `zstd --patch-from` |
| 用裸 Solid Pack 打包数百模块 | 单模块查询触发 **`573.7×`** 读放大 | 采用非 Solid `OleanzAppendPack`（`1.000×`） |
| 对 `.olean*` 使用 `zstd --train` 跨文件字典 | 压缩体积反差 **`-0.39%`** | 采用 `OleanZ` 列式结构转置 |
| 用 `OleanZ + lz4` 或对 `.snap` 强跑 `oleanz` | 压比腰斩；`.snap` 含裸指针不安全 | `OleanZ` 绑定 `zstd -4`；`.snap` 仅本地 `zstd -3` |
| 盲目追求 `KPZ3`（`DFS-Top+MRU16`） | 真 524k Lean DAG 仅省 `8.2%` 却慢 `+12.9%` CPU | 坚守 `KPZ2-Stream + zstd -1` |

---

## 5. 分阶段落地计划与上线顺序铁律

### 5.1 实施里程碑

- **M4-P2.1（代码合入 & Linux CI 全绿）**：
  - 在 Stack B 已合入的 `dev` 基线上引入 Phase-2 CAS 代码（可参考归档仓已验签预研包 `patches/bundles/bundle_03_addon_cas_oleanz_phase2_complete.patch`，SHA-256 `70015d111da844eb93427f2e879819b4d5089a3b58627c0d19b07fef0c06fdbf`，应用时必须保留 16-Stripe `payload.rs` / `job_repo.rs`）；
  - 同步推进上游 `oleanz-ab-codec` 修复（`patches/agent01_wave4_goldbach_oleanz_upstream_fix.patch`，SHA-256 `a7361bb1...`）；
  - 通过 `cargo run --locked -p xtask -- layers`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 与 10,000 例对抗 Fuzz 回归。
- **M4-P2.2（双栈 Worker 全网铺开，源站仍发 `.ltoc v1`）**：
  - 新版 `pmev-worker` 默认双栈支持 `TOC_DOMAIN` (v1) 与 `TOC_DOMAIN_V2` (`b"pmev-ltoc-v2\n"`)；
  - 现网继续分发 `.ltoc v1` 包，先验证 2-Tier `.cold/` 与 `InflightRawGate` 在西邮 `pmev-xupt` / `pmev-m7` 及 6 GiB 边缘机稳定运行 ≥ 24 小时、零分歧、零回源颠簸。
- **M4-P2.3（灰度发布首个 `.ltoc v2` 扩展包 + Custody 验签）**：
  - **硬前置条件：后台确认 `100%` 在线 `pmev-worker` 已升级到双栈版本**（严禁先发 `.ltoc v2` 后升 Worker，否则老 Worker 100% 拒签断链！）；
  - 用 `pmev-pack --codec s4` 发布 1 个非关键扩展包，验证公网 10M/100M 节点拉取水合、Custody 抽检及 `pmev-shadow` 对比 **0 分歧**。
- **M4-P2.4（源站全量切换 `.ltoc v2` + 1-Hop `C2-S11` 滚版流水线）**：
  - R2/OSS 源站全量切换 `OleanZ s4/s11`，并将 Mathlib/Goldbach 滚版脚本接入 `PMD1\x01` 1-Hop 增量产出；
  - 保留 `.ltoc v1` 索引作为一键秒级回滚开关（切回 v1 索引即可 0 数据损失回退）。

### 5.2 验收退出标准（Go / No-Go）

- [ ] `xtask layers`、`clippy -D warnings`、`cargo test --workspace` 全绿，`0/5` 核心冻结文件触碰；
- [ ] `PMOZ\x01` / `OleanzAppendPack` / `PMD1\x01` 全部通过 10 类对抗 Fuzz（`0` 漏放、`0` 崩溃、`0` OOM）；
- [ ] 6 GiB `tmpfs` 边缘实机跑满 100 笔真实作业：冷层 `≤ 0.6 GiB`、热回源 `= 0 B`、解压峰值 RSS `≤ 310 MiB`；
- [ ] `100 Mbps` 实网冷拉全量基座 `≤ 60 s`，`1-Hop` 跨版升级 `≤ 20 s`；
- [ ] 全网 `100%` Worker 完成双栈升级后再切源站 `.ltoc v2`，并实测一次切回 `.ltoc v1` 的无损回滚。
