# 私有 R2 试点手册

这版让同一台边缘机在不同题目之间复用已验证的依赖，并把小型证明交给中心独立复核。沿用 `pm-host` 的入队、状态查询和回执协议。中心可以部署在西邮，Host 通过内网访问。用一个独立环境和测试身份先走完两单，再决定是否放量。

## 每一跳发生什么

| 阶段 | 数据流 | 验收点 |
| --- | --- | --- |
| 领单 | Host → 中心 → worker | 中心鉴权，按内存、通道、工具链和提交者排除规则授予租约。等待私有包清单通过校验后才发放短时 GET 地址。 |
| 准备依赖 | worker ↔ R2 | 直取签名清单 `.ltoc`、树 `.obao` 和 `.lcas` 的需要区间，必要时取字典。校验信任根、签名和 Bao 分组后才交给 Lean。命中缓存时不必再次传输相同的数据块。 |
| 编译与提交 | worker → R2，worker → 中心 | 先 start，按原协议续租。正式任务可申请一次限对象的 PUT，上传编码后的证明，再提交完成请求。 |
| 独立复核 | 中心 ← R2，中心 → Host | 中心自行构造 GET，流式校验大小、哈希、解码和证明头，落入本地凭证库。有效租约的提交进入复核队列。官方重放与配置的第二内核通过、题面锁定一致后，中心签发与本次尝试绑定的回执。 |

依赖包与证明文件不经过 Host 的应用接口。中心仍要下载凭证、读取包元数据并做持有挑战。两台机器共享签名快照，各自保持本地缓存。不会将边缘机提交的任意 `.olean` 直接发布给其他成员。单个模块入库、自动扩展包热注册、BSD 全库迁移和积分结算留给后续版本，见 [BSD 社区路线图](BSD_COMMUNITY_ROADMAP.md)。

## 上线前的材料

1. 新建或复用专用私有桶，关闭公开访问。已在聊天、日志或命令历史暴露的凭据应先[撤销或轮换](https://developers.cloudflare.com/r2/api/tokens/)，同步更新仍使用旧凭据的进程。中心用限定到试点桶的 S3 凭据。仅下载包时给读权限，上传启用后需读写。发布员使用独立凭据。不要让 worker 获得 S3 密钥、Cloudflare 管理令牌或回执密钥。
2. 按 [基座离线签名](../deploy/release/BASE_PACKS.md) 生成签名快照，按 [发布与读回核验](PUBLISH_R2_PACKS.md) 上传。每次使用新快照路径，例如 `packs/e7/`，保留上一版用于回滚。私钥、草稿、配置及根密钥不随包发布。
3. 仅给 `certificates/staging/` 配置对象到期规则，覆盖最长上传、重试和故障排查窗口，试点可先取 1 天。票据过期不会删除对象。不要对整个桶或签名包前缀设置相同的清理规则。见 [Cloudflare 对象生命周期](https://developers.cloudflare.com/r2/buckets/object-lifecycles/)。
4. 让中心和 worker 校时，允许二者直连 R2 账户端点。下载或上传预签名对象时不继承环境代理，不跟随重定向。R2 签名只授予指定操作，持有链接的人在有效期内可以重复使用。避免记录请求查询串、领单响应和上传票据。详见 [Cloudflare 预签名 URL](https://developers.cloudflare.com/r2/api/s3/presigned-urls/)。
5. 预先部署具备独立复核能力的中心，安装相同工具链、签名包信任根和正式题面所需的模块。按 [服务端手册](SERVER.md) 配好回调、内网 Host 端口和管理端口。只对外暴露 [Caddy 例子](../deploy/caddy/Caddyfile.example) 中的固定边缘路由。

## 生成环境并配置中心

以下示例假设 `PACK_DIR` 指向签名齐全的本地发布目录，`ENV_ID` 与 Host 的环境 ID 一致，`R2_ORIGIN` 是无尾斜杠的账户源，`BUCKET` 为桶名。`--out` 指向新文件，复用已有多环境配置时先在副本上使用 `--merge`。

```sh
cargo run --locked -p xtask -- gen-config environments \
  --env-id "$ENV_ID" --toolchain leanprover/lean4:v4.36.0 \
  --packs-tsv "$PACK_DIR/packs.tsv" --packs-dir "$PACK_DIR" \
  --base-url "$R2_ORIGIN/$BUCKET/packs/e7" --out environments.pilot.json
cut -f1 "$PACK_DIR/packs.tsv" | paste -sd , -
```

将末行输出用作私有包 ID 列表。只选择实际发布且在配置环境中出现的包。生成器处理基座包，带 `extension_packs` 或 `dictionary_url` 的已有环境要保留对应字段。对照 [完整配置](../deploy/pmev-server.env.example) 追加以下配置，先替换占位符。

```ini
PM_VERIFY_EDGE_BIND=127.0.0.1:8792
PM_VERIFY_EDGE_ENVIRONMENTS=/etc/proofmesh/environments.pilot.json
PM_VERIFY_EDGE_PACK_TRUST_ROOT=/etc/proofmesh/pack-trust.json
PM_VERIFY_EDGE_MAX_UNSTARTED_SECS=600
PM_VERIFY_R2_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
PM_VERIFY_R2_BUCKET=<private-bucket>
PM_VERIFY_R2_ACCESS_KEY_ID_FILE=/etc/proofmesh/r2/access-key-id
PM_VERIFY_R2_SECRET_ACCESS_KEY_FILE=/etc/proofmesh/r2/secret-access-key
PM_VERIFY_R2_PACK_PREFIX=packs
PM_VERIFY_R2_CERT_PREFIX=certificates
PM_VERIFY_R2_PACK_IDS=base-e7-0001,base-e7-0002
PM_VERIFY_R2_TTL_SECS=900
PM_VERIFY_R2_UPLOADS_ENABLED=1
```

- 纯回传试点可以省略 `PM_VERIFY_R2_PACK_IDS`，继续使用原有公开包。纯下载试点可省略 `PM_VERIFY_R2_UPLOADS_ENABLED`。两项都不用时移除整组 `PM_VERIFY_R2_*` 及相应私有包配置。
- 凭据文件每个只含一个值。Unix 路径须为绝对路径，全程不用符号链接，单硬链接、属主为服务用户或 root、权限 `0400` 或 `0600`，并保证进程可读。同名去掉 `_FILE` 可用进程内注入，两种来源互斥。不要与提交、管理、回调或回执密钥复用。
- 账户源只填规范 HTTPS 源，不含桶名、路径和参数。HTTP 字面回环地址仅用于本机回环测试。包前缀与凭证前缀不得嵌套，路径段仅使用字母、数字、点、下划线和连字符。配置中始终保存无签名的稳定对象 URL。相同 Bao 根不可跨公开和私有两种可见性，也不可绑定不同元数据。
- 链接寿命最大 3,600 秒，开启上传至少 4 秒。下载时必须比 `PM_VERIFY_EDGE_MAX_UNSTARTED_SECS` 大至少 30 秒。若冷启动时间窗超过 3,570 秒，需减小首包集合或调整试点配置。中心凭据与环境在启动时读取，轮换后重启。保留原状态目录及 `edge/r2-ticket.key`，不要在实例间混用不同数据库和票据密钥。

### 在 systemd 服务上部署回传

在这次 Linux 试点中，systemd 凭据目录里的文件带 ACL，显示为 `0440`，中心拒绝了直接读取。保留凭据检查。先用主机上的 `systemd-creds` 分别加密两项凭据，密文只允许 root 读取。下面是试点覆盖文件的结构，替换服务单元名和路径，令服务用户将解密后的文件复制到本服务专用的临时目录。这个目录随服务停止释放。保留上节中的账户源、桶、前缀、寿命和上传开关，删除旧的同名凭据变量。

```ini
[Service]
LoadCredentialEncrypted=pmev-r2-id:/etc/credstore.encrypted/pmev-r2-id
LoadCredentialEncrypted=pmev-r2-key:/etc/credstore.encrypted/pmev-r2-key
RuntimeDirectory=pmev-private-r2
RuntimeDirectoryMode=0700
ExecStartPre=/usr/bin/install -m 0400 /run/credentials/pmev-server.service/pmev-r2-id /run/pmev-private-r2/id
ExecStartPre=/usr/bin/install -m 0400 /run/credentials/pmev-server.service/pmev-r2-key /run/pmev-private-r2/key
Environment=PM_VERIFY_R2_ACCESS_KEY_ID_FILE=/run/pmev-private-r2/id
Environment=PM_VERIFY_R2_SECRET_ACCESS_KEY_FILE=/run/pmev-private-r2/key
```

切换前按 [Caddy 例子](../deploy/caddy/Caddyfile.example) 核对两个上传路由。试点入口未携带身份的 POST 应得到 401，GET 应得到 404。若 POST 也返回 404，先检查反向代理路径和方法。只看服务健康检查会漏掉这类故障。启用直传后应再做一笔实际正式作业，核对中心回读、复核次数和签名回执。默认配置的部署可按 [连续三数小题](../deploy/pilot/consecutive/README.md) 做分支回归。

## 节点与兼容性

先[登记试点节点](PILOT_ACCOUNT.md)，再切换所用环境的私有包。通过心跳下发的预热清单只包含公开包。私有包在领取相应任务后下发，草稿执行者也可能获得其任务所需的包。获准执行任务的成员可以保留已下载的文件。请只分发允许该用户群持有的内容。新版 worker 对私有包禁用 P2P，包括同一内容根的已有缓存副本。

从 0.4.0 起，worker 只在领单请求中发送 `x-pmev-private-packs: r2-get-v1`。中心在分配租约前检查能力。未声明、值不符、重复声明的客户端只能领取公开环境的任务。某个环境只要有私有基础包或私有扩展包，整个环境都需要新版客户端，包括草稿。反向代理要保留这个请求头。缺少能力会得到空领单响应，不耗用任务尝试次数。该请求头只表示协议能力，任务权限仍由中心根据身份独立判断。

直传需要给 worker 单独配置允许接收证明的账户源。Linux 的 `systemctl --user edit pmev-worker.service` 覆盖文件示例如下。

```ini
[Service]
Environment=PMEV_R2_UPLOAD_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
```

通过进程管理器启动时注入同名变量。配置中不用桶名或 S3 密钥。中心在可信身份的领单响应中返回 `x-pmev-kproof-upload: r2-put-v1`，worker 同时具备本地允许的源和该能力才走直传。旧客户端或任意一方未启用时沿用原提交方式。

| 条件 | 行为 |
| --- | --- |
| 已启动的正式租约，编码后证明 ≤ 16 MiB | 向 `/edge/v2/kproof-upload-ticket` POST 元数据，按票据 PUT，带 `Content-Length` 与 `x-amz-meta-sha256`。再向 `/edge/v2/kproof-upload-complete` POST 完成请求。两个 POST 均限 16 KiB。 |
| 编码后超过 16 MiB | 保留已有的 8 MiB 分块和续传接口，仍受中心配置的证明大小上限约束。 |
| 过期、断线或临时不可用 | 直传可重试时最多进行三轮。已接收的相同完成请求可重放，不重复记账。新一轮租约独立校验，旧租约回报不得替换获胜回执。 |
| 拉取依赖时收到 401 或 403 | 在 start 前报告依赖不可用，按既有退单策略处理。重复退单仍可能触发冷却。 |
| 草稿、编译错误、资源故障 | 沿用原有结果通道。回传失败不产生数学上的否决。草稿不发正式回执。 |

## 试点放量顺序

1. 在切换前保存 [运行快照](EDGE_HEALTH.md)。先用本机测试环境跑两道引用相同包的独立正式题，核对不同租约、独立回执和第二题的数据块复用。回环复现命令见下文。
2. 真实桶先开下载。在专门的测试环境上只让一台已升级的试点机领单，检查清单验签、缓存和依赖失败率。再给该节点开上传。预签名 GET 和 PUT 直接访问 R2，中心需有回读权限。
3. 接入第二台机器，例如 406 与 WSL2 各一台。使用不同成员、不同于提交者的身份。观察租约到期后的重新分配与迟到回报。让 Host 对照两次 `/v1/status` 的最终获胜回执。不要通过手改数据库或跳过金丝雀来制造在线状态。
4. 确认每个正式通过都可由 Host 验签，每次上传都可追溯到复核结果。遇到摘要不一致、重复结算或独立复核中断就停止放量。试点结果不能替代 M7 影子双跑。

| 指标 | 解读 |
| --- | --- |
| `pmev_r2_packs_enabled`、`pmev_r2_uploads_enabled` | 配置开关。不能证明桶连通。 |
| `pmev_r2_pack_grants_total` | 领单时按唯一私有包计数。命中本地缓存也会收到新授权。 |
| `pmev_r2_upload_tickets_total` | 包含重试的上传票据数量。 |
| `pmev_r2_uploads_staged_total`、`pmev_r2_upload_bytes_total` | 已进入复核的非重放提交及其编码字节数。需另外检查 `pmev_central_reviews_total` 和 Host 验签。 |
| `pmev_r2_upload_errors_total` | 启用的两个上传元数据端点上失败的请求数。直接 PUT 失败还要结合节点日志和桶侧指标。 |
| `pmev_canary_stock_status{lane,reason}` | `no_formal_origins` 表示缺少合格的正式通过样本。`checker_unavailable` 表示检查器未挂载。`baseline_unconfirmed`、`mutation_unconfirmed` 和 `duplicate_or_rejected` 要分别检查基准复核、突变复核和重复库存。 |

仅有草稿的通道不会自动生成正式金丝雀。`canaries_ready=0` 不能单独说明两个节点离线，库存充足也不能证明某节点满足派单条件。

## R03 迁移后离线复核

只处理获授权的隔离副本。先核对源端和接收端的文件清单、字节数与单独保存的 SHA-256。保留原始归档，对工作副本运行 SQLite 完整性检查。源机使用 WAL 时，优先通过 SQLite Online Backup API 从只读源取得一致性快照。若只有主文件及其 WAL，先在隔离副本恢复并重新导出完整的单文件快照。直接丢弃 WAL 可能丢失最近提交。遇到独立挂载的服务，先比对服务实际打开的文件和取数路径的设备号及 inode。

[离线核对脚本](../deploy/scripts/audit_r03.py)只接受单个正式 L1 小证明的工作目录。材料需来自同一中心和同一获胜租约。目录内使用以下固定文件名，两个 JSON 均为 UTF-8 对象，仅包含表中字段。不要传入签名 URL、票据全文、认证头、令牌或回执密钥。

| 文件 | 来源与字段 |
| --- | --- |
| `pmev.sqlite3` | 已关闭的中心一致性快照。脚本以 `mode=ro&immutable=1` 打开，遇见 WAL、SHM 或回滚日志即停止。禁止指向在用库。 |
| `upload.json` | 根据受限作业记录与原上传记录整理。字段为 `job_id`（整数）、`request_sha256`、`lease_sha256`、`object_sha256`、`encoding`、`encoded_size_bytes`（整数）和 `encoded_sha256`。编码信息取自成功的完成请求及相应 PUT 记录。 |
| `readback.json` | 独立回读记录。字段为 `object_sha256`、`http_status`（整数 200）、`content_length`（整数）、`metadata_sha256`（响应的 `x-amz-meta-sha256`）、`content_range` 与 `content_encoding`（二者均须为 `null`，对应响应中无此头）。 |
| `readback.bin` | 上述独立 GET 留存的完整响应体，保留上传时的编码。无独立回读或缺失上传摘要则记为证据缺失，不能用重压缩、解码后的副本、ETag 或累计字节数补填。 |

摘要统一为 SHA-256 小写十六进制。以下三个字段由受限记录的保管人在本地生成。每条记录都应从各自来源独立提取，禁止把一侧值直接抄到另一侧。

- `request_sha256` 对 Host 请求号的 UTF-8 原文取摘要，无换行。此字段仅用于定位作业。边缘票据的请求号为不透明句柄，不能直接与 Host 编号对照。
- `lease_sha256` 对上传记录的 `[worker_id, lease_id]` 取摘要。脚本用数据库的获胜租约核对，中心真实代次以 `jobs.winner_epoch` 和 `job_leases.epoch` 为准。
- `object_sha256` 对 `[账户源, 桶名, 完整对象键]` 取摘要。账户源使用无尾斜杠的规范 HTTPS 源，键含前缀、不带起始斜杠，保留大小写，用原始键名，不附查询串。两个数组均按 `json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")` 序列化。

```sh
python3 -B deploy/scripts/test_audit_r03.py
python3 -B deploy/scripts/audit_r03.py /path/to/isolated-working-copy
```

仅覆盖解码后小于 32 KiB、编码为 `identity` 或单帧 `zstd` 的直传。Zstd 需 Python 3.14 或更新版本的 `compression.zstd`。脚本按调度器的 ASCII 大小写不敏感规则排除提交人，核对非零规范租约编号、禁用草稿占位符的策略、无失败分类的通过结果及签名记录、中心已启动复核、来源与租约匹配。随后比较 GET 原始字节、响应元数据和原上传编码摘要，再将解码后证明与租约中的 `kproof_sha256`、`kproof_size_bytes` 对照。`submission_sha256` 覆盖提交消息，不能代替编码摘要。

退出码 0 只表示这些记录与字节一致。1 表示不匹配，2 表示材料缺失、输入无效或编码不支持。脚本不能证明 GET 的独立性、验证历史 HMAC 或替代内核重放。迁移后仍需核对受限访问记录的对象与时间，用受控验签环境复查原编号和回执，确认 19 个字段及签名不变。旧对象已清理且原始记录不足时，保留未决结论，另获授权后用新编号单独复测。

## 回滚

先停止向试点环境入新单，保留在途租约与中心复核所需的服务。等回传结束后，移除节点上传源，关闭中心上传开关，恢复上一个可用环境及其信任根配置。仅关闭下载开关还会留下无授权的私有 URL，需一并恢复此前的包地址。保留状态目录、已验证凭证和回执。泄露时立即撤销相应密钥并按故障流程恢复。不要将桶改成公开访问来排障。

## 在隔离环境复现

普通 Linux 用户需要具备委派 cgroup、沙箱支持、Lean 4.36.0 工具链和与本仓配套的导出器及官方重放器。`PMEV_TEST_LEAN` 指向工具链根目录，`PMEV_KPROOF_EXPORT`、`PMEV_REPLAY` 指向可执行文件。使用专用测试副本。对象存储和身份回调均为测试进程提供的回环服务，无需真实密钥。

```sh
cargo build --locked -p pmev-worker
cargo test --locked -p pmev-server --test edge_api
cargo test --locked -p pmev-server --test r2_worker_chain -- --ignored --nocapture --test-threads=1
python -B -m unittest discover -s deploy/scripts -p 'test_edge_health.py'
```

测试用真实 worker 和 server 进程、已签名 Lean 依赖、两道不同正式题以及仓内 Host 验签裁判。核对第一次下载、第二次命中缓存、两次独立上传与复核。跨机网络、真实 R2 的权限和生命周期、生产回调和线上切流仍需独立验收。

### 在 Mathlib 依赖闭包上复验

在上述环境中另备匹配 Lean 4.36.0 的完整 Mathlib 构建目录。`MATHLIB_DIR` 指向该仓库根目录。下面的 Bash 示例只预热 `p11` 直接导入的模块，打包范围仍由它们的传递依赖决定。为每次执行预留约 12 GiB 可用内存，两个测试串行运行。

```bash
case_file=crates/pmev-arbiter/src/final_review/tests/mathlib_cases/p11.lean
export PMEV_MATHLIB_PATH=$(printf '%s\n' "$MATHLIB_DIR"/.lake/build/lib/lean \
    "$MATHLIB_DIR"/.lake/packages/*/.lake/build/lib/lean | paste -sd: -)
export PMEV_PRELOAD=$(tr -d '\r' < "$case_file" | sed -n 's/^import //p' | sort -u | paste -sd, -)
export LEAN_NUM_THREADS=2
cargo test --locked -p pmev-server --test full_chain -- \
    --ignored --exact real_worker_real_lean_real_server_mathlib_official_only --nocapture --test-threads=1
cargo test --locked -p pmev-server --test full_chain -- \
    --ignored --exact real_worker_real_lean_real_server_mathlib_r2_official_only --nocapture --test-threads=1
```

第一项保留原有 HTTP 分发与凭证回传路径，第二项启用私有对象回环服务，检查每个签名包的授权、分段读取、上传与中心取回。两者都要求真实题目验签通过，并确认把同一凭证换到修改后的命题上时无法获得通过回执。
