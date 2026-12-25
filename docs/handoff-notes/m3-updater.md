# m3-updater 交接（2026-12-25）

## 已完成并实测
- 发布清单 v2：每个目标平台一份 files（worker 加任意附件），一起签名。v1 明确拒绝（UpdateError::RetiredFormat）。
- 自升级器：多文件一起切换、一起回滚；任一哈希不符整体放弃；断点续传；下载前查磁盘；附件缺失或损坏自动补装。
- 附件装在 <程序目录>/pmev-worker.components/<worker SHA-256>/<角色>/，worker 启动时按自己的哈希查找，不用填 kproof_export。
- 签名工具 --component；安装脚本 --component、续传、磁盘检查、D37 的 P2P 说明；deploy/release/README.md。
- deploy/release/e2e.sh：临时密钥走完整流程。Windows（真实 kproof-export.exe，112 MB）与 Linux（替身导出程序）都通过。
- Windows：worker 123 过 0 失败 3 忽略，xtask 22 过。Linux：worker 129 过 0 失败 4 忽略，xtask 22 过。clippy、check-layers、shellcheck 干净。
- 8 处变异都被测试抓到。Windows 沙箱里从附件目录运行真实导出程序成功。
- 影子双跑与发布签名工具见更早的报告，内容在 docs/STATUS.md。

## 写了但没测
- 真实 HTTPS 地址上的下载与续传（只用回环假服务器和假 curl 测过）。
- Linux 真实 kproof-export 随清单安装并在沙箱里运行。
- worker 进程级的完整升级：旧进程下载、退出、由 systemd 拉起新版、确认或因做不了正式档而回滚。各环节只有单元测试。
- 磁盘写满时的真实 ENOSPC（只测了事前检查）。
- 安装脚本遇到不支持续传的服务器（curl 退出码 33 / 22）时从头重下的分支。

## 没做
- 正式密钥、正式信任根、真实发布地址，须由用户离线准备（deploy/release/README.md）。
- Windows 没有安装脚本，也没有下载限速。

## 已知缺陷与注意
- 沿用原设计：手动替换过 pmev-worker 且该哈希不在清单里时，不会配附件，只接草稿任务，或自行填 kproof_export。
- 换 Lean 版本的发布：没装对应工具链的节点会降为只接草稿，不回滚。
- self_updater 测试在 pmev-dev 偶发 404（42 轮里 1 次）：WSL 镜像网络下，系统分配的端口偶尔与 Windows 程序相同（实测撞上 clash-verge 的 127.0.0.1:33331，2853 次里 1 次），连接被那个程序接走。tests.rs 的 Server::start 已加自检，连不到自己就换端口；自检没有在真实撞端口时验证过。其他模块的回环测试服务器没有这个自检，可能同样偶发。
- 在另一份源码副本里测试时不要共用 CARGO_TARGET_DIR，否则 cargo 会误用副本编译的旧程序。

## 下一步
1. 用 tools/kproof-export 构建 Linux 导出程序，设 PMEV_E2E_EXPORT 跑 e2e.sh，再按 kproof_exporter 的忽略测试在沙箱里跑一次。
2. 在有 systemd 的测试机上做一次真实升级与回滚。

## 仓库外文件
没有需要保留的。
