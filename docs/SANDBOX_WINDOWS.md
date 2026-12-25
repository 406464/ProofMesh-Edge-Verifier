# Windows 沙箱：实测记录与接手说明

对应代码：`crates/pmev-sandbox/src/windows_job.rs`、`workspace_asm.rs`。决定见 `DECISIONS.md` 的 D7、D23、D26。
以下数字来自一台 i7-14650HX（8P+8E，24 个逻辑处理器，CPU 16-23 为 E 核）、Windows 10.0.28000、非管理员账户，测量时机器上还有其他并行构建。

## 隔离方式

- 每次运行用一个随机的 AppContainer 身份，不给任何网络能力，也不注册配置文件，所以不留注册表项和用户目录。
- 令牌由未公开的 `NtCreateLowBoxToken` 生成：未注册配置文件时，公开的 `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` 会让 CreateProcess 返回错误 2。
- 没有改防火墙。计划书写的是受限令牌加防火墙规则，这里改用 AppContainer。断网依赖系统的 BFE 与 MpsSvc 服务，任一未运行时返回 `Unsupported`。
- 启动后在程序运行前核对令牌、job、处理器集合和只读目录的有效权限，不符即不运行。
- 沙箱内程序须自带非系统 DLL。例如 `vcruntime140.dll` 不允许 AppContainer 读取，缺少时程序以 0xC0000022 退出。

## 处理器集合

默认用最快一类核心的一半，`Sandbox::with_cpu_percent(1..=100)` 可改。设不上返回 `Unsupported`。

沙箱内 24 个忙线程，沙箱外 NORMAL 探针每 5 ms 唤醒一次并工作 200 微秒，各 5 秒，交替 4 轮，背景 CPU 46% 至 48%。单位毫秒：

| 负载 | 4 轮中位数 | P99 范围 | 最大值范围 |
|---|---|---|---|
| 无 | 5.3, 5.2, 3.8, 6.9 | 8.7–12.8 | 11.0–16.3 |
| 不限（沙箱外忙线程） | 14.5, 14.6, 14.1, 15.2 | 27.4–33.4 | 29.5–35.6 |
| 25% | 3.8, 3.1, 5.3, 6.8 | 9.0–16.5 | 10.8–24.5 |
| 50%（默认） | 4.0, 3.9, 5.9, 6.7 | 8.1–15.7 | 10.3–17.7 |
| 100% | 6.6, 4.3, 6.7, 6.7 | 7.3–11.6 | 7.6–14.3 |

- 50% 时沙箱内线程最长停顿 11 至 24 ms，没有饿死。
- 复测（占满全部核心数分钟）：`PMEV_ROUNDS=4 cargo test -p pmev-sandbox --test windows_job foreground_latency -- --ignored --nocapture`
- CPU 速率控制的权重和 50% 硬上限对 job 外的程序没有可见的让位效果，已弃用。
- 同构 CPU、1 至 4 核、64 核、双处理器组、混合双组只有注入拓扑的单元测试，没有在实机上验证。

## E 核饿死

曾把 job 固定为 BELOW_NORMAL。E 核被 NORMAL 线程占满时，Windows 仍把低优先级线程留在 E 核上，线程一直处于 Ready，CPU 用时为 0，其他核心空闲也不调度；加 HighQoS 没有改善。现在用 NORMAL。

复现（无需管理员，掩码按机器调整）：

```
powershell -NoProfile -ExecutionPolicy Bypass -File crates\pmev-sandbox\tests\efficiency_core_starvation.ps1 -EfficiencyMask 0xFF0000
```

2026-12-25 用系统自带的 `where.exe` 实跑 3 轮：NORMAL 为 2389、719、750 ms 完成；BELOW_NORMAL 3 次都在 5 秒后仍未运行，线程为 `Ready/6`，CPU 0 ms。

## 管道句柄泄漏（已修）

创建子进程时管道句柄会短暂可继承。同一进程别处恰好用 `std::process::Command` 启动程序时，该程序会继承写端，原实现因此每个流最多多等 5 秒，并把输出误标为截断。现在 job 内进程全部结束后主动取消读写线程，管道中的剩余数据仍会读完。回归测试：`pipes_held_by_an_unrelated_program_do_not_delay_or_lose_output`。

## 真实 Lean

```
$env:PMEV_LEAN_TOOLCHAIN = '<Lean 4.36.0 安装目录>'
cargo test -p pmev-sandbox --test windows_lean -- --ignored --nocapture
```

工具链从 https://github.com/leanprover/lean4/releases/tag/v4.36.0 下载 Windows 版并解压，目录下应有 `bin\lean.exe`。测试复制约 600 MB，结束后删除。

2026-12-25 结果，上限 1024 MiB：编译 A 与经硬链接导入 A 的 B 均成功，峰值 440 与 442 MiB；错误证明被 Lean 拒绝；`#eval` 读沙箱外文件、写和删 CAS 硬链接均被拒，CAS 内容不变。只测了 `Init`，没有测 Mathlib。

## 已知限制

- Windows 没有单文件大小的内核限制，磁盘上限靠轮询，两次采样之间会超出一些；实测 60 至 490 ms 内击毙。
- 内存上限只计提交内存，不计映射的文件。没有内存压力指标，`pressure` 非空时返回 `Unsupported`。
- 恶意程序可能用 OWNER RIGHTS 权限项建出非管理员宿主删不掉的目录，此时 `run` 返回 `Io` 错误并留下垃圾目录。这是推断，没有测过。
- 机器磁盘或进程创建整体卡顿时，准备和清理会变慢数秒。对照监视显示沙箱外启动 `whoami.exe` 在同一时刻也卡 6 秒，原因没有查明。`wall_time` 只计程序运行的时间。
- 只在一台机器和一个 Windows 版本上测过。
