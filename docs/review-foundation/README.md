# 审查复现材料

对应 [REVIEW_FOUNDATION.md](../REVIEW_FOUNDATION.md)。全部是测试代码，不参与工作区构建。

## 外部工具

| 环境变量 | 内容 |
|---|---|
| `PMEV_LEAN_HOME` | Lean 4.36.0 的安装目录，来自 Lean 4 官方发布页或 elan |
| `PMEV_SIEVE` | sieve（fast-lean-kernel）可执行文件，从提交 07954486 用 `cargo build --release` 构建 |
| `PMEV_REPLAY` | `kproof-replay`，在 `tools/kproof-export` 运行 `lake build` 得到 |

## 内容

| 文件 | 用途 |
|---|---|
| `samples/` | 攻击样本。`rich` 覆盖全部标签，只供解析器使用 |
| `state.py sieve 10`、`state.py replay 10` | 跨请求状态测试，末行应为 `diffs 0` |
| `fuzz.py 21 25` | 双内核变异测试（种子、秒数） |
| `chain.py` | 长依赖链、深名称与层级、数字名称分量 |
| `gen.py 目录` | 生成深嵌套与大数文件 |
| `Attack.lean` | 样本的来源。放进 `tools/kproof-export` 并添加对应的 `lean_exe` 后构建 |
| `Scan.tail.lean` | 公理缓存与独立遍历的比较。接在 `Replay.lean` 去掉 `main` 后的内容之后构建 |
| `decoder-diff/` | 解析器与题面锁的攻击程序 |
| `sandbox-overcommit/run.sh` | O3 与杀进程测试，在有 systemd 用户会话的 Linux 上运行 |

`decoder-diff` 需要把 sieve 提交 07954486 的源码放到 `decoder-diff/sieve`，构建后：

```text
S=crates/pmev-arbiter/src/statement_lock/samples
lk one <文件>...
lk fuzz <种子> <次数> <输出目录> <文件>...
lk lock 6 150000 $S/center.kproof.bin $S/good.kproof.bin
lk split 1 40000 $S/center.kproof.bin $S/good.kproof.bin
lk mem 10000000
```

四个 Python 脚本中，state、fuzz、chain 已在此目录实际运行。两个 Rust 工程在仓库外构建并运行过，改成相对路径后没有重新构建。
