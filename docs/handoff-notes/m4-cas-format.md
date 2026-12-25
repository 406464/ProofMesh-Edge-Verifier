# m4-cas-format 交接（2026-12-25）

仓内文档 `docs/CAS_P2P.md`（测试方法、数据、缺口）和 `deploy/release/BASE_PACKS.md`（签名步骤）是完整版，本文件只作索引。

## 已完成并实测
- packfile、bao_verify、fetch_policy、r2_fetcher、local_store、p2p_swarm（未启用）
- 离线分开签名：packfile/signing.rs，pmev-pack 的 root/show/sign/message/attach/merge；cook_base_pack.py 默认只出 packs.draft
- Windows：106 + 2 通过，3 忽略；三个忽略的测试单独运行均通过；clippy 两种 feature、fmt、check-layers 通过；cook 测试 5 项通过
- Linux：不隔离网络 86 + 2 通过（跳过 p2p_swarm），隔离网络下 p2p_swarm 21 通过；clippy 通过；cook 测试 5 项通过

## 写了但没测
- attach 配真实硬件密钥；P2P 的真实 NAT、公网、跨机器

## 没做
- D38 模块索引；P2P 接入 worker；R2 上传；100 x 1 GB 门禁

## 已知问题
- WSL 回环 UDP 丢包使 P2P 测试随机失败，做法见 docs/CAS_P2P.md
- 与本 crate 无关：E:\cache\temp 下有 959 个以上 .tmp*/store（pmev.sqlite3、writer.lock），某个使用 pmev-store 的测试没有清理

## 下一步
1. 用户决定是否允许志愿者互见 IP，再给协议加对端地址并接入 P2P。2. 做 D38。3. 用户离线生成 3 把基座密钥。

## 仓外值得保留的文件
无。m4-*.sh、udp.py、m4-p2p-probe 都可删除。
