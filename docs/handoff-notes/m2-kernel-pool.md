# m2-kernel-pool 交接（2026-12-25 21:30）
主文档：仓内 docs/KERNEL_POOL.md（签发条件、外部工具、修复逐项结论、实测、已知缺陷）。

## 完成并实测
- pmev-arbiter：Windows clippy 通过，84 过 0 败 17 忽略；pmev-dev clippy 通过，85 过 0 败 17 忽略。
- 真实双内核（Init 基座，Windows）7 过 0 败；完整 Mathlib 上两题端到端签出 passed。
- mutations.sh：7 项防护逐条去掉，全部被测试抓到。原第 8 条（不要求冻结题面）改后编译不过，由类型保证，已从脚本删除；删除后的脚本未整体重跑。
- D43：增速规则默认关闭；pmev-sandbox 测试在 Windows 与 pmev-dev 全过。中心编译 Mathlib 题面的数字见主文档。

## 没做或没测
- 真实内核与 Mathlib 测试没有在 Linux 上跑；两个内核没有同时常驻过 Mathlib；read-kernel 的 ml/p1.kproof、p11.kproof 原文件没有用 sieve 跑，跑的是同两个定理按平台格式重编的提交。
- 从 pmev-server 经 ReviewService 走到签发的整条链路，我没有跑过（接入由 m1-server-edge 做）。
- ReviewService 的参数（线程数、每进程份数）没有做过负载测试。

## 下一步
- 在中心机器上测双内核同时常驻的内存；确定中心编译内存上限；决定是否放宽 80 ms 目标。

## 仓库外的文件
- 日志：E:\cache\proofmesh-scratch\target\m2-kernel-pool-sieve\ 下 real-d34.log、e2e-mathlib.log、center.log、center2.log，数字已入主文档，可删。
- 其余（kp-mut、kp-mut2、pin-verify、构建目录）都能重建，可删。仓内测试与文档不依赖它们。
