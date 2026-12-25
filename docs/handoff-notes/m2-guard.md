# m2-guard 交接

详细说明、复现命令和测量记录在仓库内 docs/m2-guard/README.md。

## 已完成并实测
- 守卫 guard_v2.rs：补上 `</`、`D-`、`D/`，真实 Lean 与 Mathlib 测试 26 项全过。
- 中心可信编译 statement_compiler.rs：Windows、Linux 都用真实 Lean 和真实沙箱测过。

## 写了但没测
- docs/m2-guard/compile_module.patch：只过 cargo check，未合入。

## 没做
- Mathlib 基座上的中心编译耗时和内存没有测量，默认 4 GiB、120 秒是否够用未知。
- 5 处变异没有结论，见 README。
- 含 Main/Statements/Lib.*/New.* 且未获 Host 批准的任务占多大比例，读不到上游数据库，要在影子双跑里统计。

## 已知缺陷
- 导入了未获批准的非 Mathlib 模块时归 infra_fault/environment（D29）。复现：allowed_imports 只有 Mathlib，源码写 import Main。
- 其他基座库若自带会吞掉注释界限的 token，守卫认不出；换基座时重跑 every_token_that_swallows_a_comment_delimiter_is_listed。
- 以 D 结尾的非 ASCII 标识符后紧跟 -- 时会误拒。

## 下一步
- 用真实 Mathlib 基座跑一次 LeanInstall::verify 和一次中心编译，按结果调 CompilerLimits。

## 仓库外文件
- 需要保留的都已移入仓库；E:\cache\proofmesh-scratch 下我的目录可以删除。
