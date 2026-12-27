# CAS 与 P2P：测试方法、实测数据和未完成事项

范围是 `crates/pmev-cas` 的包格式、下载、本地存储、P2P 和离线签名。重定位见 D31，签名发布步骤见 [BASE_PACKS.md](../deploy/release/BASE_PACKS.md)。
以下结果于 2026-12-25 在一台 i7-14650HX（Windows 11 与 WSL2 Ubuntu 24.04）上测得，测试时机器上有其他构建在运行。

## 运行测试

```sh
cargo test --locked -p pmev-cas --features p2p,publisher
cargo clippy --locked -p pmev-cas --all-targets --features p2p,publisher -- -D warnings
```

默认忽略的三个测试：

| 测试 | 条件 |
|---|---|
| `packfile::tests::real_lean_modules_round_trip` | `PMEV_LEAN_LIB` 指向 Lean 4.36.0 的 `lib/lean` |
| `r2_fetcher::tests::github_release_asset_over_https` | 能访问 GitHub |
| `p2p_swarm::tests::many_nodes_fetch_concurrently` | 用 `--release`；约 3.5 分钟。可用 `PMEV_SWARM_NODES`、`PMEV_SWARM_SEEDS`、`PMEV_SWARM_PACK_MIB` 调整规模 |

`deploy/scripts/test_cook_base_pack.py` 从打包、离线签名一直测到官方 Lean 加载，所需环境变量见文件开头。
Lean 4.36.0 从 [官方发布页](https://github.com/leanprover/lean4/releases/tag/v4.36.0)下载，Linux 包的 SHA-256 见 [LINUX_DEV.md](LINUX_DEV.md)。

### WSL 上的 P2P 测试必须隔离网络

WSL 与 Windows 共用 localhost 时，发往 Windows 已占用端口的回环 UDP 包会丢失：不含本仓代码的 Python 脚本发 4000 个包丢了 126 个，
P2P 测试因此随机失败。放进独立的网络命名空间后丢 0 个。但 `unshare -r` 把用户映射成 root，会让检查只读权限的用例失败，所以分两次运行：

```sh
cargo test --locked -p pmev-cas --features p2p,publisher -- --skip p2p_swarm
unshare -Urn bash -c 'ip link set lo up; cargo test --offline --locked -p pmev-cas --features p2p --lib p2p_swarm'
```

检查一台机器有没有这个问题：反复在 `127.0.0.1` 上绑定两个随机端口的 UDP 套接字，互发一个 1200 字节的包，看是否都能收到。

## 实测数据

- 真实打包：`Init` 与 `LeanChecker` 共 668 个模块、3,336 个文件、385,075,240 字节。zstd 3 级压到 127,193,088 字节，加字典为 126,083,072 字节；清单 239,910 字节，bao 树 492,480 字节。
- 限速：上限 2 MB/s 时传 3,149,824 字节用时 1.88 至 1.92 秒（含包头开销的理想值 1.76 秒）。单程延迟增加 60 毫秒后，约 0.4 秒内速率减半。
- 100 个节点同时各取 10 MiB，单机回环：

| 种子数 | 用时 | 来自对端 | 回源 |
|---|---|---|---|
| 100 | 7.8 秒 | 1,048,985,600 字节 | 0 |
| 50 | 14.5 秒 | 815,976,448 字节 | 330,526,720 字节 |
| 25 | 15.2 秒 | 468,738,048 字节 | 707,125,248 字节 |

种子不够时会回源，是上传限速加等待上限（10 秒）的结果：50 个种子合计约 89 MB/s，传完 1 GB 要 11.8 秒。
**计划书的门禁是 100 台机器各拉 1 GB 且中心出向为 0，这里没有按该规模测，也不是真实网络，记为未通过。**

## P2P 的现状

代码完整，但**没有接入 worker，也没有启用**：cargo feature `p2p` 默认关闭，默认策略只下载不上传。库代码不连接任何公共中继、DHT 或发现服务。

接入前要解决：

1. 协议缺对端地址。`PackRef.p2p_peers` 只有端点标识，而拨号需要 IP 和端口。可由节点上报对外 UDP 端口，中心配上已认证连接的来源 IP 下发。
   这会让志愿者互相看到 IP，须先由用户同意并告知志愿者。每个对端有一个可达的 IPv4 或 IPv6 地址即可。
2. 没有打洞协调。双方都在 NAT 后面时连不上，只有公网可达、做过端口映射或在同一局域网的节点能当来源。自建中继可以协调打洞，但需要服务器，本仓没有配置入口。
3. 上行带宽和 NAT 类型由调用方提供，本 crate 不测。应由用户配置，未知时保持只下载。
4. iroh 要求 Rust 1.91，高于本仓声明的 1.88，启用时须提高 `rust-version`。它约带入 311 个依赖。
5. iroh 会把本机的候选地址（含局域网地址）告诉已连接的对端，公开 API 不能关闭。

接口行为：

- `Swarm::refresh_shared` 首次收录一个包时重算整包哈希，应放在后台线程。计算期间不占 `LocalStore` 的锁，但会固定该对象，使其不被淘汰。启动后、装包后和信任根轮转后都要调用。
- 只分享清单已验签且本机存有整包的对象，因此要打开 `FetchConfig::keep_packs`。自行编译的 `.olean` 没有签名清单，不会被分享。
- `Swarm::set_upload_policy` 立即生效，限额为 0 时停止正在进行的上传，`status()` 也不再给出节点标识。

没有验证过：真实 NAT、公网、跨机器传输、IPv6 外网、macOS 和 ARM64。

## 其他未完成事项

- D38 的模块索引没有做：离线生成与导入工具，以及 server 侧调用 `fetch_policy` 产出 `precompiled_modules` 和 `compile_from_source_modules`。`fetch_policy` 本身已完成并有测试，只是还没有调用方。
- 没有上传过 R2。下载只对本地假服务器和一个 GitHub 发布文件测过。HTTP 客户端 ureq 不支持计划书所写的 HTTP/2。
- 离线签名的 `message` 与 `attach` 只用软件密钥测过，没有试过硬件密钥。
- 没有生成正式密钥，也没有正式信任根。
- 下一阶段面向低带宽志愿机与小内存 `tmpfs` 的压缩分发与 1-Hop 增量演进计划，见 [PHASE2_CAS_OLEANZ_ROADMAP.md](PHASE2_CAS_OLEANZ_ROADMAP.md)。
