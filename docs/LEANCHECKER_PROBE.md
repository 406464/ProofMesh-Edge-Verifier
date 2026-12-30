# Lean 4.36.0 多目标检查复测（R21）

## 初测

2026-12-28 在本地 WSL2、x86_64-unknown-linux-gnu、Lean Release `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9` 执行 `python3 -B deploy/scripts/probe_mode_m.py --rounds 10`。脚本沿用 `test_cook_base_pack.py` 的 A、L、Z 固定样例。A 公开导入 Z，L 使用旧式文件。所有目标在同一临时目录编译，禁用转储，每次检查启动独立的 leanchecker 进程。

| 同一进程收到的目标 | 成功 | SIGSEGV | 超时 |
| --- | ---: | ---: | ---: |
| A L Z | 5 | 5 | 0 |
| A Z | 10 | 0 | 0 |
| A L | 10 | 0 | 0 |
| A | 10 | 0 | 0 |
| L | 10 | 0 | 0 |
| Z | 10 | 0 | 0 |

本轮仅三目标联合调用复现不稳定性，Python 子进程返回码为 `-11`。样本支持将该现象归为工具进程异常。尚未确定 Lean 内部的崩溃位置，也未把并发、加载次序和文件布局各自的影响隔离出来。单目标 30 次通过不能推断今后不会崩溃。脚本为离线诊断，联合调用失败会计入结果，不能把脚本退出码当作整批证明通过的依据。

## 追加对照

同日、同一 WSL2 发行版和工具链，按 [Mode-M 复现命令](MODE_M.md#复现) 重跑。为每组固定 10 轮，每轮单独启动一个进程，未因某组出现崩溃而只挑成功轮次。新增模块 I 与 A 使用同一份模板，声明名按模块替换，I 不导入 Z。I、L、Z 之间没有直接依赖，但仍共享标准库。所有文件均为该次实验在独立临时目录内编译的原始文件，未重定位。

| 进程的命令行目标顺序 | 成功 | SIGSEGV | 超时或输出不全 |
| --- | ---: | ---: | ---: |
| A L Z | 9 | 1 | 0 |
| Z L A | 7 | 3 | 0 |
| I L Z | 8 | 2 | 0 |
| A Z | 10 | 0 | 0 |
| A L | 10 | 0 | 0 |
| L Z | 10 | 0 | 0 |
| Z | 10 | 0 | 0 |
| A | 10 | 0 | 0 |
| L | 10 | 0 | 0 |
| I | 10 | 0 | 0 |

- 配套源码 `src/lean/LeanChecker.lean` 的 `checkOlean` 先枚举匹配模块，再通过 `IO.asTask (replayFromImports m)` 为各模块建任务，之后依次取回结果。命令行顺序不保证实际执行顺序。编译用的 `-j1` 不约束检查器。
- 本轮使用 `--verbose`。探针要求退出码为零，且每个指定目标恰有一行 `replaying <模块名>`，无额外目标。缺行、重行或额外目标记为 `incomplete`。该行只表明检查器列出了目标，不能证明输入侧车完整或定理已获中心复核。
- 本轮三目标 30 次出现 6 次信号退出，双目标 30 次、单目标 40 次均通过。I L Z 仍复现，排除了“被检查的目标之间必须存在直接导入”这一必要条件。尚不能将崩溃唯一归因于线程竞争、加载次序或某种文件布局。任一单目标失败会使脚本返回非零，联合组故障只记入诊断结果。两轮检查参数和夹具数量不同，分别记账。
- 工具链按 `--lean-bin` 选择同一目录内的编译器和检查器，校验编译器的完整发行版本格式，并将该目录置于子进程 `PATH` 首位。部署前仍须按受信清单核对整套工具，不能只看版本字符串。

## 单个参数可能触发多个回放任务

R21 需要分别记录命令行参数个数、匹配模块数和最终退出状态。在同一提交的 [LeanChecker.lean 第 92–130 行](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/LeanChecker.lean#L92-L130) 中，普通模式按模块名分量匹配前缀，先列出所有目标，再为每个目标创建任务。因此 `A` 可同时选中 `A` 和 `A.B`，不会选中 `Ab`。目录中仅有 `A/B.olean` 时，参数 `A` 仍能命中子模块。即使成功退出，也可能没有检查名为 `A` 的模块。

[同一版本的参数解析](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/LeanChecker.lean#L144-L158)没有将 `-j1` 作为限制回放任务数的开关。`--fresh` 只接受一个精确目标，但会在空环境中连同导入声明一起重放，改变了实验条件。上述行为解释了单参数调用的覆盖范围，现有证据仍不足以定位早先三目标进程异常的内部根因。

### Windows 实测

2026-12-28，`x86_64-w64-windows-gnu`，Lean 4.36.0 Release，同一提交 `611c117b`。使用工具链自带的 `SearchPath.findAllWithExt`、`searchModuleNameOfFileName` 和 `Name.isPrefixOf` 枚举实际库文件，未对下表中的多匹配组启动回放。

| 参数 | 匹配模块 | 逐模块检查的预检结果 |
| --- | --- | --- |
| `LeanExport` | `LeanExport`、`LeanExport.Basic`、`LeanExport.Parse` | 拒绝，3 个文件 |
| `LeanExport.Basic` | `LeanExport.Basic` | 通过，1 个文件 |
| `Std.Net` | `Std.Net`、`Std.Net.Addr` | 拒绝，2 个文件 |
| `Std.Net.Addr` | `Std.Net.Addr` | 通过，1 个文件 |

另在独立临时目录编译了 `R21Demo.single : True`（证明为 `True.intro`）。预检只匹配 `R21Demo.olean`，加 `--check` 后真实单目标回放成功。七项[回归测试](../deploy/scripts/test_probe_leanchecker_targets.py)全部通过，其中两项由真实 Lean 枚举工具链和临时目录，其余通过模拟子进程检查参数、异常退出、超时、缺行及首错停止。此轮未复跑 WSL2 多目标崩溃样例，未改变前两轮统计。

### 逐模块预检

[目标预检脚本](../deploy/scripts/probe_leanchecker_targets.py)锁定上述 Lean 版本。按依赖顺序列出简单模块名，使用 `--lib` 指定受信且只读的库根，可按搜索次序重复。扫描器用固定的 Lean 程序枚举文件名，额外的库根只参与枚举与路径解析。它不继承调用环境的 `LEAN_PATH`。检查前需已核对工具链、基座清单、侧车及依赖的完整性，直到检查结束都应保持这组文件不变。

在仓库根目录执行下列命令。`LEAN_BIN` 指向同一套 Lean 4.36.0 的真实 `bin` 目录，`FIXTURE_LIB` 指向已编译的 A、L、Z 夹具库根。

```sh
# 测试脚本，包含两项真实工具链枚举
PMEV_LEAN_HOME="$LEAN_BIN/.." python3 -B deploy/scripts/test_probe_leanchecker_targets.py

# 仅枚举，预期退出 1，整批不会启动回放
python3 -B deploy/scripts/probe_leanchecker_targets.py --lean-bin "$LEAN_BIN" LeanExport Std.Net

# 仅枚举，预期退出 0
python3 -B deploy/scripts/probe_leanchecker_targets.py --lean-bin "$LEAN_BIN" LeanExport.Basic Std.Net.Addr

# 隔离环境中的 A、L、Z 夹具，先检查 Z 再检查导入它的 A
python3 -B deploy/scripts/probe_leanchecker_targets.py --lean-bin "$LEAN_BIN" --lib "$FIXTURE_LIB" --check Z A L
```

[模块路径查找](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/Lean/Util/Path.lean#L57-L86)按首段名称选择库根。前一个根中的同名目录可能遮住后一个根的目标文件。预检要求每个目标只命中一个文件，模块名完全相同，且解析出的文件与枚举结果一致。重复文件、路径遮挡、额外子模块或缺少父模块都会停止整批。遇到前缀冲突，应在保留依赖与全部侧车的隔离副本中缩小搜索范围；若子模块是必要依赖，保留未验状态。

默认退出 0 只表示目标预检通过。显式加 `--check` 才会在所有目标通过预检后逐一启动 `leanchecker --verbose`。每次限时 120 秒，要求零退出且标准输出恰有一行对应目标的回放标记。任一步失败立即停止。该脚本独立于打包流程，不能代替签名包校验或中心终审。

## 安全执行规程

- 交付流程沿用 D58，一次一个模块，一个新进程。按依赖顺序检查，锁定 Lean 版本、基座及导入路径，不运行任意 Lake 钩子。执行前按上节确认目标文件唯一。Linux 上预检脚本会经 `without_core.py` 启动编译器和检查器。
- 按 D59 限制转储，另设超时和资源上限。遇信号退出、非零退出、超时或缺少完整输出，立即停止该批的验收与发布，隔离未完成产物。记录版本、目标顺序、退出状态和脱敏摘要，不将崩溃计作数学拒证，也不通过重试挑选成功结果。
- 诊断同时编译了八个 [Mode-M](MODE_M.md) 样例，包括依赖 `Private` 的两分支和汇合模块。撤走 `Private.olean.private` 后重新编译左分支退出 1。该结果只覆盖 Lean 编译和侧车读取，未据此签发 PMEV 回执。
