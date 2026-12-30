# Mode-M 受控模块实验

`lean4:dag-l2` 仅在专用监听器显式启用后接收 `POST /v1/enqueue-dag`。Mode-M 是这条入口的输入限制。单定理任务的 `guard_v2` 规则保持不变。

## 准入

`crates/pmev-server/src/dag_api.rs` 先解析清单、核对源码与摘要，再调用 `src/mode_m.rs`。超出范围的模块返回 HTTP 422 和 `manifest_rejected`，拒绝信息不回显源码或选项。拒收后不会写入作业。

- 入口只接收请求信封、清单、按 SHA-256 索引的 UTF-8 源码及可选提交人。清单为每个模块指定名称、角色、外部导入、直接依赖和证明签名。导入头由中心生成。源码不得自带导入，外部导入和内部依赖都不得以 `Lake` 或 `all` 为首段。
- `definitions` 只允许每行一条无参数的 ASCII `def`。名称由点分隔，每段以字母起首，后接字母、数字或下划线。显式类型限 `Nat`、`Int`、`Bool`、`Prop`。右侧原子限十进制非负整数、`true`、`false`、`True`、`False` 和已声明的定义名。定义必须来自本模块前文或清单 `deps` 的直接、传递依赖。兄弟分支即使排在前面也不能直接引用。整张图的定义不得重名，也不得与任一定理签名重名。允许以空白分隔的二元运算符 `+`、`-`、`*`、`=`、`<`、`<=`、`&&`、`||`。Lean 仍检查作用域与类型。定义模块由中心编译。
- `proof` 提交定理及冻结签名。入口额外拒绝模块头、实例、属性、编译选项、元编程命令、外部调用、`admit`、`sorryAx` 和 `native_decide` 等标记，注释也参与扫描。每条签名单独检查，禁止换行、控制字符、注释起始符、`:=` 和同样的禁用标记，避免生成 `axiom` 封口时夹带命令。派单和终审仍执行原有证明守卫与题面锁。
- 中心直接用固定工具链运行 Lean，保留 `-DautoImplicit=false`、`-DmaxHeartbeats=400000` 和沙箱资源限制。提交方不能指定工作目录、命令行、`lakefile`、插件或构建钩子。源码检查不能代替沙箱与闭包复核。

例如，清单为 `Big.Defs` 声明 `imports = ["Init"]`，源码只写

```lean
def Big.two : Nat := 1 + 1
```

证明模块在清单的 `deps` 中列出 `Big.Defs`，在 `signatures` 中填入 `theorem Big.A.main : Big.two = 2`，源码写

```lean
theorem Big.A.main : Big.two = 2 := rfl
```

## 语言特性实验

本地 WSL 用 Lean 4.36.0（提交前缀 `611c117`）运行 `deploy/scripts/probe_mode_m.py`，八个固定样例均编译成功。取走 `Private.olean.private` 后单独重编 `LeftBranch`，Lean 以 1 退出并指明私有文件缺失。脚本随后恢复侧车。该实验只验证 Lean 行为，未覆盖西邮环境、边缘派单、正式内核回放或根回执。

| 特性 | 离线样例与实测 | DAG 入口 |
| --- | --- | --- |
| `def` | `Defs` 定义 `two : Nat`，通过 | 只接收上述定义子集 |
| `instance` | `Inst` 为结构体补充 `Inhabited`，通过 | 拒绝 |
| `@[simp]` | `Attr` 为导入定义的等式添加全局属性，通过 | 拒绝属性 |
| `set_option` | `Option` 将 `autoImplicit` 设为 `false`，通过 | 即使值与固定选项相同也拒绝 |
| `module` | `Private` 中私有定义和公开定义共存，通过 | 拒绝用户模块头 |
| `import all` | `LeftBranch` 访问私有定义，`RightBranch` 访问公开定义，`Join` 汇合两支，均通过 | 只由清单生成普通 `import` |
| `.olean.private` | 取走后依赖私有定义的分支编译失败 | 源码依赖通道只承诺公开 `.olean` 的摘要，拒绝未绑定的私有侧车 |

带私有侧车的闭包若要进入正式派单，需要先绑定整组产物及导入语义，再重做跨机一致性与篡改测试。不得仅依据公开文件摘要接受任意侧车。

## 复现

在 Linux 隔离环境中将 `LEAN_BIN` 指向 Lean 4.36.0 Release 的实际 `bin` 目录，确保其中的 `lean` 与 `leanchecker` 来自同一工具链。从仓库根目录执行

```sh
prlimit --core=1:1 -- python3 -B deploy/scripts/probe_mode_m.py --lean-bin "$LEAN_BIN" --rounds 10
cargo test --locked -p pmev-server --lib mode_m
cargo test --locked -p pmev-server --test dag_api
```

脚本使用临时目录作为 `HOME`、`LEAN_PATH` 和工作目录，编译时固定单线程，编译器和检查器均经 `without_core` 启动。检查输出的 `compiled` 名单及 `missing_private`。另列的 `codes` 对应独立的 [leanchecker 多目标调用实验](LEANCHECKER_PROBE.md)。HTTP 测试用独立临时库核对拒收状态、作业查询 404 和未完成 DAG 为空。

2026-12-28 在 Windows 原生运行 `cargo test --locked --offline -p pmev-server --lib --test dag_api mode_m`，3 项单元测试和 1 项 HTTP 拒收测试均通过。测试用同一声明分别验证直接依赖和传递依赖可读，缺少依赖、定义重复和定义与后置证明重名均被拒绝。此处检查声明的引用范围，实际类型及证明有效性仍由 Lean 和中心复核判定。
