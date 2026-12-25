# m3-worker-loop 交接（2026-12-25 21:15）

测试方法、测量数据、未接入部分和已知限制都写在仓内 docs/worker/README.md，这里只记收尾状态。

## 已完成并实测
- worker 主体、分块上传、导出器接线、地址锁（默认只在 39 位及以下启用）。
- Windows：clippy -D warnings 通过；124 passed，3 ignored；真机测试 2 passed（34.71 s）。
- Linux（pmev-dev）：clippy --no-deps 通过；130 passed，4 ignored；真机测试 3 passed（19.97 s）。
- 真实 server 加真实 worker：m1-server-internal 在 Windows 跑通，4 个下发的任务全部提交，空闲内存约 9 GB。这一轮早于直传 413 的改动；空闲低于 6 GB 时没有重测。
- xtask check-layers 通过。

## 本轮修的缺陷
- 空闲内存偏低时任务全被谢绝：领单时按空闲内存的 85% 上报。
- 直传凭证被中心以 413 拒绝时只记日志：改报 resource_limit。
- loop_runner 偶发失败：没有发现竞态，是开发配置下 SHA-256 太慢。根 Cargo.toml 单独优化 sha2，测试等待改为看有没有进展。

## 写了但没测
- musl 目标构建、aarch64、39 位地址空间下的地址锁。
- 真实中心加超过 16 MiB 的凭证。
- 根 Cargo.toml 的 sha2 优化只在 pmev-worker 上跑过测试，没有跑整个 workspace。

## 没做
- P2P 接入、取包策略 B 与三件套核对、prewarm_packs。

## 未查明
- self_updater::tests::accepts_signed_release_for_this_target 在高负载下失败过一次（6 轮中 1 轮），tests.rs:412，Err(HttpStatus(404))。已告知 m3-updater。

## 接手的下一步
1. 用真实中心跑一份超过 16 MiB 的凭证。
2. 在 39 位 ARM64 设备上测地址锁，没有收益就删掉。
3. 接策略 B 之前先补三件套核对（D38）。

## 仓库外文件
没有需要保留的。E:\cache\proofmesh-scratch\m3-worker-loop（Lean 副本约 2.5 GB 和临时脚本）、target\m3-worker-loop 都能重建。
