# 签名扩展包热注册（R23）

适用范围为单中心、本机受信运维目录、每个环境一份自包含的公开扩展包。基础包和信任根沿用已有配置。没有新增管理端口。适用于通过 `required_modules` 声明依赖的普通任务，DAG 内部派单继续使用中心封口清单。无需重启中心，未配置热注册目录的环境保留原 Strategy-B 流程。

## 生成候选

1. 为环境准备已签名的扩展清单和内容不可变的下载地址。先在隔离节点按发布流程检查包可下载、校验成功、模块及其所需侧车完整。旧地址必须继续可用。中心只在本地读清单，不在注册时下载对象做可用性探测。
2. 确认该环境的静态 `extension_packs` 为空，基座清单均已装载。候选的签名满足当前信任根，工具链匹配，`epoch` 大于历史最高值。禁止保留命名空间、基座同名模块、重复模块、基座同名包或相同内容根。签名验证绑定包名、内容根和长度，运维方负责控制候选中的环境及传输地址。模块名还要符合 Edge v2 约束，总长不超过 256 字节，每个点分量以 ASCII 字母起始，后续仅允许 ASCII 字母、数字和下划线。
3. 在中心状态目录的 `edge/extensions/<环境名 UTF-8 字节的小写十六进制>/` 下，以中心账户创建私有目录，禁止链接。放入 `next.json` 时先写同目录临时文件，刷盘后原子替换。切勿直接修改 `active.json`。创建目录后若尚无任何有效版本，涉及项目模块的派单会推迟。只引用已装载基座模块的任务沿用原有规划，不触发切换。
4. 以下示例从现有 `PackRef` JSON 和签名二进制 `.ltoc` 生成候选。仅使用公开、规范化、无查询参数、无片段、无凭据的 HTTPS 地址，`p2p_peers` 为空。候选不得占用中心任何环境已配置的私有 R2 包 ID、内容根或规范包对象地址，字典地址也受同一限制。不要写入私有 R2 临时授权。环境变量 `STATE`、`ENV_ID`、`PACK_REF` 和 `LTOC` 分别指定中心状态目录、环境、包描述文件和签名清单。先在隔离实例执行。

```python
import base64, json, os, pathlib, tempfile

env = os.environ["ENV_ID"]
folder = pathlib.Path(os.environ["STATE"], "edge", "extensions", env.encode().hex())
ref = json.loads(pathlib.Path(os.environ["PACK_REF"]).read_text(encoding="utf-8"))
ltoc = pathlib.Path(os.environ["LTOC"]).read_bytes()
assert len(ltoc) == ref["manifest_size"]
change = dict(environment=env, pack=ref, signed_ltoc_b64=base64.b64encode(ltoc).decode("ascii"))
with tempfile.NamedTemporaryFile("w", dir=folder, encoding="utf-8", delete=False) as f:
    json.dump(change, f, separators=(",", ":"))
    f.flush()
    os.fsync(f.fileno())
os.replace(f.name, folder / "next.json")
```

## 切换、回滚与回收

- 触发一次引用该扩展模块的新租约。中心读取至多 12 MiB 的候选，核对签名、D7 文件布局、工具链和全部模块。成功后同目录原子替换 `active.json` 并在 Unix 同步目录。核对其中 `current.pack.bao_root` 与预期一致，再核对新节点实际收到的包根。写入候选本身不代表切换成功。
- 非法签名、错包、截断、旧序号或不合规则的目录都不能激活新版本。有效旧版可继续使用，缺少可用的已验版本则推迟派发。重启时重新验签。变更信任根后不沿用旧根的验签结论。
- 将候选改为仅含 `rollback_from` 与 `rollback_to` 的 JSON 对象，值依次取当前版本和上一版本的 `pack.bao_root`。仍需原子替换和新租约触发，仍会验签。回滚保留历史最高序号。下一次发布必须高于该序号。运行中若日志丢失，进程只沿用内存中的已验版本并拒绝新候选。此时先从同一环境的受信备份恢复日志、核对最高序号，再重启。日志与历史一并丢失后，重启的进程无法区分首次部署和旧版本回放。
- 在途租约携带整份不可变引用，续租延长旧快照保留期。到期后下次构造依赖计划时才释放对应内存引用。重启不重写已下发的计划。磁盘日志只保留当前和上一版本，进程内租约缓存不会跨重启恢复。这里不删除远端包，运维回收前必须覆盖跨重启在途租约、最长续租及回退窗口。此版本不支持私有动态包、多包联合更新或多个中心并写同一目录。

## 本地验收

2026-12-28 在 Windows 上使用 Rust 1.98.1，运行以下命令。定向测试 6 项通过，0 项失败，0 项忽略。Clippy 通过。

```powershell
cargo test --locked --offline -p pmev-server --lib --test edge_api extensions:: --no-fail-fast
cargo clippy --locked --offline -p pmev-server --lib --test edge_api -- -D warnings
```

- 5 项单元测试覆盖错包、混装、保留命名空间、坏签名、签名有效但缺 D7 侧车、Edge v2 不支持的模块名、非规范 URL、跨环境私有包冲突、截断文件、重启、回滚、日志丢失与租约过期释放。
- 1 项回环 HTTP 集成测试连续发起四次领取。前两次分别拿到第一版和第二版。第三次提交不受信签名后仍拿到第二版，磁盘日志逐字节不变。第四次回滚后拿到第一版，最高序号保持 2，前两代租约均可继续续租。
- 初版的 Windows 和 WSL2 测试各 3 项通过。以上新增用例使用测试签名与合成清单，未向真实对象存储发布或删除包，不含实际网络下载和西邮现场验收。
