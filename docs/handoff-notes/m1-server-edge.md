# m1-server-edge 交接（2026-12-25 21:24）

## 已完成并实测（Windows，cargo test -p pmev-server：0 失败，6 项 ignored 未跑）
- 边缘接口：heartbeat、claim、start、renew、decline、submit-result、kproof-chunk；PAT 鉴权、限速、不透明句柄、调度器接入、工具链过滤。
- 分块上传（D28、D36）、每成员上传名额（发现 M）、.kproof 默认上限 64 MiB（D42，PM_VERIFY_EDGE_MAX_KPROOF_MIB，1..=256）。
- 声明被接受后，内容超出声明固定答 400，413 只用于声明超限（upload.rs 的 receive）。原先两种码随机出现，修后该用例连跑 60 次、edge_api 整套连跑 12 次，全过。
- 错误分类与恢复（D32、D33）、终审接线 central_review.rs（D34、D40）、DAG 任务不审不签。
- D41 第 1 至 5 条：成员报 failed、两名成员的证书被拒，有中心节点时都由中心节点定案。

## 写了但没有用真实部件测过
- central_review 的测试用假内核进程和假题面编译器；守卫、题面锁、存储、签名器是真的。
- 金丝雀只用假检查器测过。app.rs 没有注入 checkers，所以现在的部署不会下发金丝雀，指标 pmev_canary_checker_attached 为 0。
- Linux 上没有跑过本 crate 的这一版。没有接过真实 Host。

## 没做
- 带 required_modules 的任务仍答 dependency_unavailable：中心没有社区引理模块的数据来源。
- module-build 档位不派给边缘。草稿不做金丝雀。P2P 按指示取消。

## 已知缺陷
- 首份双内核拒绝只存在内存（central_review.rs 的 rejections）。server 在两份之间重启时，要多用一名成员才能定案。
- 任务已限定中心节点后，若 server 重启、首份拒绝丢失，而中心节点的证书也被两个内核拒绝，该中心成员会被排除；没有第二个中心成员时，任务等到 24 小时期限，以 infra_fault/environment 结束。没有用例。
- 任务限定中心节点后，中心节点一直不在线，同样到期限才结束。
- 没有中心节点，或 server 重启后中心节点尚未领单时，两名串通成员仍能让正确的证明被判 failed（D41 第 2、5 条）。
- 上行低于 128 KiB/s 的节点传不完大证书。

## 接手下一步
1. 接入金丝雀的 TrustedChecker（EdgeHooks.checkers）。
2. 用真实 Lean 与两个内核跑 full_chain 的 ignored 用例，环境变量见 docs/KERNEL_POOL.md。
3. 把 PM_VERIFY_EDGE_* 配置项写进部署文档；仓库文档里目前搜不到 UPLOAD_STALL、MAX_KPROOF_MIB、EDGE_CENTRAL_MEMBERS。

## 仓库外文件
- 没有需要保留的。构建目录 target\m1-server-edge 与 m1-server-edge-check.txt 都可删。
