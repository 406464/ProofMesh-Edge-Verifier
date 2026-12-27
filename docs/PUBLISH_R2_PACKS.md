# 私有 R2 基座包发布

[publish_r2_packs.py](../deploy/scripts/publish_r2_packs.py) 在 Linux 发布机上运行，需 Python 3.10 以上和与仓库匹配的 `pmev-pack`。默认只做本地验收。`--verify` 只读远端对象，只有 `--publish` 能创建缺少的对象。三个模式都会先在私有临时目录对同一批文件运行 `pmev-pack unpack`。

## 1. 离线准备和验收

先按[基座包签名流程](../deploy/release/BASE_PACKS.md)完成离线签名与合并。单独准备一个发布目录，示例为 `/srv/releases/lean436-e7`，其中只放 `packs.tsv` 和清单每行对应的 `.lcas`、`.obao`、已签名的 `.ltoc`。只有这三类包文件会传到 R2。索引、签名草稿、私钥及解包结果都不上传。额外条目、符号链接、硬链接、特殊文件、重复 ID 或 Bao 根会使验收失败。

下例使用 Bash。快照名以字母或数字开头，只含 ASCII 字母、数字、点、下划线和短横线，最长 128 字节。示例中 `BASE_A`、`BASE_B`、`BASE_C` 是从可信渠道核对过的十六进制公钥，门限 2 来自同一份基座信任根。请按实际根传入全部基座公钥和门限，勿从待发布目录取信任配置。

```bash
cargo build --release --locked -p pmev-cas --features publisher --bin pmev-pack
release=/srv/releases/lean436-e7
snapshot=e7
export TMPDIR=/var/tmp
publish=(python3 deploy/scripts/publish_r2_packs.py
    --packer "$PWD/target/release/pmev-pack" --packs "$release" --snapshot "$snapshot"
    --threshold 2 --public-key "$BASE_A" --public-key "$BASE_B" --public-key "$BASE_C")
"${publish[@]}"
```

临时目录需有足够空间容纳包副本和完整解包结果。脚本每次读取至多 1 MiB，`pmev-pack` 按自身的单包和单文件上限解包。每次最多 1,024 个同工具链包，单个 `.lcas` 不超过 512 MiB，`.ltoc` 不超过 8 MiB。小于等于 16 KiB 的数据包也需要零字节的 `.obao` 文件。

保留输出的 `Plan SHA-256`，可用它核对不同运行中的对象路径、排列顺序和内容是否一致。该摘要不包含桶名、账号、签名门限或密钥。

## 2. 显式发布和只读复核

联网模式需要 [Botocore](https://docs.aws.amazon.com/botocore/latest/reference/config.html)，使用 SDK 自带的 SigV4 和 path-style 请求。可在专用虚拟环境中安装经验证的版本。

```bash
python3 -m venv .local/r2-publisher
source .local/r2-publisher/bin/activate
python3 -m pip install 'botocore==1.45.8'
export PMEV_R2_PUBLISH_ENDPOINT="https://${ACCOUNT_ID}.r2.cloudflarestorage.com"
export PMEV_R2_PUBLISH_BUCKET=pm-base-private
```

`ACCOUNT_ID` 为 32 位小写十六进制。按[桶所在辖区](https://developers.cloudflare.com/r2/api/tokens/)可在账号后加 `.eu`、`.us` 或 `.fedramp`。只接受 HTTPS 源地址，不带路径、尾斜线、端口或查询参数。桶应已存在并保持私有。

用发布机的秘密管理工具注入专用的 `PMEV_R2_PUBLISH_ACCESS_KEY_ID` 和 `PMEV_R2_PUBLISH_SECRET_ACCESS_KEY`，分别为 32 和 64 位小写十六进制。使用限于目标桶的 S3 对象读写凭据，只读复核可用独立对象只读凭据。脚本不读取中心的 `PM_VERIFY_R2_*` 凭据，不接受 Cloudflare 管理令牌或命令行密钥。

```bash
"${publish[@]}" --publish
"${publish[@]}" --verify
```

脚本先逐一 GET 对照长度和 SHA-256。已有对象只要有一项冲突，就在首次写入前停止。仅对缺失对象执行 [`PutObject` 条件创建](https://developers.cloudflare.com/r2/api/s3/api/)（`If-None-Match: *`），先传数据和校验树，最后传已签名的清单。每次创建后重新 GET 核对完整内容，并发创建导致 412 时也必须读回一致。全程不覆盖或删除对象，不设置公开访问权限。整批操作没有跨对象事务保障。中断后可对相同目录和快照重跑；若有内容冲突，保留旧快照并另取新名。

## 3. 生成中心配置

确认所有对象读回一致后，在同一份已冻结的发布目录上运行现有 `xtask`。基础地址仅用于构造对象路径，不带签名或凭据。

```bash
base="$PMEV_R2_PUBLISH_ENDPOINT/$PMEV_R2_PUBLISH_BUCKET/packs/$snapshot"
cargo run --locked -p xtask -- gen-config environments \
    --env-id lean436-e7 --toolchain leanprover/lean4:v4.36.0 \
    --packs-tsv "$release/packs.tsv" --base-url "$base" --out environments.json
cut -f1 "$release/packs.tsv" | paste -sd, -
```

在中心侧单独配置同一账号、桶、`PM_VERIFY_R2_PACK_PREFIX=packs` 和 `PM_VERIFY_R2_PACK_IDS`（取上面最后一行命令的输出），并使用中心自身的凭据和可信根。若只允许该快照，也可将中心前缀限定为 `packs/e7`。所有被标记为私有的对象都必须位于此前缀内。详见[私有 R2 配置](PRIVATE_R2.md)。脚本不会修改服务配置、重启进程或切换流量。

## 本地测试

```sh
python3 -m unittest discover -s deploy/scripts -p test_publish_r2_packs.py -v
```

测试使用合成数据、模拟验包器与内存对象存储。装有 Botocore 时还会在回环 HTTP 服务验证 SDK 的条件请求、412 处理和逐对象读回。测试不需要 R2 账号。
