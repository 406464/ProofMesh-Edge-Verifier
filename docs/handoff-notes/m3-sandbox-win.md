# m3-sandbox-win 交接

正式说明在仓库 docs/SANDBOX_WINDOWS.md（隔离方式、测量、复现、已知限制）。

## 已完成并实测（Windows，i7-14650HX）
- windows_job.rs、workspace_asm.rs；处理器集合限速（D26 修订）；管道句柄泄漏修正；Lean 4.36.0 沙箱实编译（只 Init）。
- fmt、clippy -D warnings、cargo test -p pmev-sandbox 通过；最终版 windows_job 连续 69 轮全过。
- E 核饿死复现脚本 crates/pmev-sandbox/tests/efficiency_core_starvation.ps1，已实跑。

## 写了但没在实机验证
- 同构 CPU、1-4 核、64 核、双处理器组、混合双组：只有注入拓扑的单元测试。

## 没做
- Mathlib 在沙箱内编译；其他 Windows 版本；管理员或服务账户运行。

## 已知缺陷与限制
- 恶意程序可能建出非管理员宿主删不掉的目录（推断，未测）。
- Windows 无单文件上限和内存压力指标；磁盘上限靠轮询。
- 机器整体卡顿时，准备与清理会慢数秒，原因未查明；沙箱外 whoami.exe 同时刻也卡。

## 接手下一步
- 在同构 CPU、2 核、超过 64 逻辑处理器的机器上跑 cargo test 和 foreground_latency_under_load。
- 用 Mathlib 基座测沙箱内编译。

## 仓库外文件
- 无需保留。E:\cache\proofmesh-scratch\m3-sandbox-win（约 3.6 MB 实验脚本与日志，结论已入仓）。
- 该目录之外由本人留下的：E:\cache\temp\pmev-junction-25559b70f7fa681e、E:\cache\temp\pmev-junction-f52a5bc5d8ebad51、E:\cache\temp\acp-decompress-b3-*.txt。
