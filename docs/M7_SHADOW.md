# M7 影子双跑值班手册

适用 [R31](handoff-040/BACKLOG.md) 的隔离预演与获批后的 72 小时旁路观察。当前没有生产切流授权。西邮隔离实例、跨机回环、真实流量和现场退回耗时均待验。R32 草稿灰度、正式切流、稳定更新和 DAG 启用分别审批。

影子期由旧验证器给出唯一业务结果。代理把 `/v1/enqueue-lean` 和 `/v1/enqueue` 的提交另送候选端，独立跟踪两侧状态并核验正式回执。Host 查状态仍读旧侧，统计和健康检查只透传，旧 worker 和解除隔离请求仍直连旧验证器。候选端独立运行 worker，不参与发奖、生产结算或真实成员降权。

## 西邮只读基线

2026-12-28 20:18:47 北京时间，现有观察服务使用 Python 与 `observations` 表。当时未见独立 `pmev-shadow` 进程。两个中心运行进程的 `PM_VERIFY_HOLD_QUARANTINE_NOTICES` 均为 `1`。只核对指定标志，没有改变配置、投递通知或导入成员资料。

| 既有观察分类 | 条数 |
| --- | ---: |
| 匹配 | 3,560 |
| 差异 | 4 |
| 本地超时 / 未决 | 66 / 8 |
| 上游未决 | 409 |
| 请求拒绝 / 待处理 | 14 / 2 |

另有错误计数 `queue_limit=361`、`invalid_event=1`，不能直接与观察行相加。4 条差异均在 12 月 26 日。两条正式与两条草稿都是上游 `failed/proof_rejected`、本地 `passed`，正式记录的 `signed` 和 `verified` 标志均为 1。最近 24 小时没有新增差异，仍有 48 条本地超时。仅靠分类记录无法确认输入、版本、策略和证明是否一致，也无法归因为内核故障。

签收前需在隔离副本核对原始内容摘要、环境、允许的导入、主端拒绝原因与本地核验轨迹，并区分演练样本和业务样本。历史观察库与下文 `pmev-shadow` 的 `submissions/jobs/lost` 账本结构不同。禁止把这份快照直接计入连续 72 小时达标窗口。现有标志不能证明暂缓期间确实零通知，需按下一节实测。

## 1. 隔离预演

在只允许回环通信的独立环境运行，使用一次性测试账号、独立状态目录和模拟 Host。禁用真实回调、外网入口和自动更新。不要导入生产库或旧成员令牌。

```bash
cargo test --locked -p pmev-server --test shadow --test callback
cargo build --locked -p pmev-server --bin pmev-shadow
python3 -B deploy/scripts/test_audit_m7.py
```

核对 `shadow` 测试中旧响应字节不变、候选失联、无账本、队列满、错签和重启后分歧留存。核对 `callback` 的 `a_notice_survives_a_restart_and_is_then_delivered`。该测试使用模拟 Host，先确认暂缓期间零投递，再在独立测试数据中解除开关验证一次送达。**正式候选实例严禁照做解除开关的步骤。** 暂缓会积压待发记录，移除开关并重启可能补发旧通知。

准备下表所列的实验服务名。它们是本手册示例，需由值班人在实验机上预先配置。不要把示例名映射到现网或常驻试点服务。

| 对象 | 预置条件 |
| --- | --- |
| 独立旧验证器 | 回环 8791，预存已签通过与拒绝各一笔，封存其回执摘要。旧 worker 持续使用原地址 |
| `pmev-candidate-lab.service` | 回环 8891，状态库、工作目录、提交令牌、回执密钥、worker 池均独立。环境 ID 与旧端匹配。候选的 `PM_VERIFY_HOLD_QUARANTINE_NOTICES=1`，网络层禁止接入真实 Host 回调 |
| `pmev-shadow-lab.service` | 参考[服务单元](../deploy/systemd/pmev-shadow.service)和[环境模板](../deploy/pmev-shadow.env.example)。独立环境文件 0600，状态目录 0700，每场使用全新目录，实际路径在 `ReadWritePaths` 内。L1 回环 8781，主端 8791，候选 8891 |
| `m7-client-lab.service` | 专用合成请求客户端，最后一个 `EnvironmentFile` 指向 `/run/pmev-m7-lab/route.env`。启动本身不发单，读取 `PM_VERIFY_URL`，重启后保持历史请求编号。只允许本机实验管理员写该目录 |

在实验机的 Bash 中执行。下例是单档预演。安装前确认独立工作目录和服务均已准备，旧验证器已启动。禁止打印完整服务环境、开启命令跟踪或把回执密钥放入命令行。

```bash
set -eu
umask 077
route_dir=/run/pmev-m7-lab
install -d -m 0700 "$route_dir"
systemctl start pmev-candidate-lab.service
pid=$(systemctl show -p MainPID --value pmev-candidate-lab.service)
test "$pid" -gt 0
grep -zFxq 'PM_VERIFY_HOLD_QUARANTINE_NOTICES=1' "/proc/$pid/environ"
for port in 8791 8891; do
  curl --noproxy '*' -fsS --max-time 5 -o /dev/null "http://127.0.0.1:$port/healthz"
done
systemctl start pmev-shadow-lab.service
curl --noproxy '*' -fsS --max-time 5 -o /dev/null http://127.0.0.1:8781/healthz

# 仅改实验客户端专用的路由文件，不动系统服务定义。
set_lab_route() (
  set -eu
  case "$1" in
    previous) port=8791 ;;
    shadow) port=8781 ;;
    *) exit 2 ;;
  esac
  curl --noproxy '*' -fsS --max-time 5 -o /dev/null "http://127.0.0.1:$port/healthz"
  tmp=$(mktemp "$route_dir/.route.XXXXXXXX")
  printf 'PM_VERIFY_URL=http://127.0.0.1:%s\n' "$port" >"$tmp"
  mv -T -- "$tmp" "$route_dir/route.env"
  systemctl restart m7-client-lab.service
  systemctl is-active --quiet m7-client-lab.service
  client=$(systemctl show -p MainPID --value m7-client-lab.service)
  test "$client" -gt 0
  grep -zFxq "PM_VERIFY_URL=http://127.0.0.1:$port" "/proc/$client/environ"
)
set_lab_route shadow
```

逐项留证，任一步失败即停止新增演练请求并先恢复直连。

1. 用实验客户端查询启动前的两条旧编号并校验签名。新投一正一反两条正式样本，重放其中一条原请求，合计三次提交、两个不同编号。反例需具备两位独立确认者。记录两端分别验签和最终裁决，客户端始终只接受旧结果。
2. 核对候选端待发通知已保存，模拟 Host 接收计数不增加。拒绝使用真实成员触发异常。检查服务重新启动后开关和隔离仍有效。对照 [callback 测试](../crates/pmev-server/tests/callback.rs)。
3. 在第 2 节进行正常样本对账。将故障注入放到另一场独立账本，模拟候选离线、错签和切换期间查询。旧端无故障时业务结果不变，对账必须识别漏比或分歧。第 3 节演练退回，记录实测秒数。

## 2. 对账与 72 小时观察

根据每档实际环境设置 `PM_SHADOW_LANES`，每档使用不同监听端口。各档分别设置主端、候选端、双端验签密钥集合和独立提交令牌。指定可信 worker 的档位配置对应的 `WORKER_ID`。草稿要求 `signed=null`，不计入正式验签数。同机计划文件在旧端完成后可能被清理，记录为 `plan_unavailable` 的项目必须查明。

**入场。** 取得独立生产变更审批，核对 [R05](handoff-040/PILOT_A.md) 旧编号退版验签、旧端持续可达、跨机通知隔离、独立凭据、代理容量、旧路由快照及已演练的回退动作。核查候选服务实际进程的暂缓标志。任一条件不满足就留在实验环境。不得用实验命令直接操作生产。

**开始。** 记录起始时间、版本、每档入口计数与唯一编号基线。经已批准的发布系统将受控 Host 的各档提交与查询送至相应代理监听地址，主端仍为旧服务。各档覆盖 100% 提交，专用账本从空库开始。候选端保持隔离。健康检查只证明主端能响应，单独检查候选端、日志写入及通知计数。

**观察。** 每小时对照客户端提交计数，按班次留存各档汇总。检查入口非预期 4xx/5xx、超时、验签与契约报错、队列饱和、账本不可写、丢失、未镜像和通知外发。每 24 小时复查历史编号。默认跟踪期限 86,400 秒，是单个任务的跟踪上限。72 小时结束后先停止镜像新流量，保持旧端服务与代理跟踪，直至在途任务清空。等待期不抵扣 72 小时。在役库仅允许 `?mode=ro` 短连接，本脚本单次聚合后退出。

```bash
# 实验正例账本。STATE 为专用 PM_SHADOW_STATE 目录。
python3 -B deploy/scripts/audit_m7.py "$STATE" --lane L1=3,2 --minimum 2

# 正式示例数字须替换成同一观察窗口中 Host 的独立计数。
# 格式为 档名=全部提交次数,去重作业数。每个有流量的档位都要列出。
python3 -B deploy/scripts/audit_m7.py "$STATE" --lane L1=3060,3010 --minimum 3000
```

[只读脚本](../deploy/scripts/audit_m7.py)输出计数，无请求编号。退出 0 表示数量吻合，提交均有匹配的受理记录，唯一作业均有两侧相同的通过或拒绝裁决。1 表示存在缺口、未完成、样本不足或差异，2 表示参数或账本不可用。脚本对双方均报机器故障、两侧均拒绝入队和未决作业也要求复核。它不核对观察时长、Host 编号集合或原始签名，不单独决定发布。零流量档位需另行补样。

原生 `pmev-shadow report` 当前以读写方式打开库，分歧明细含编号。仅在受限实验目录或用 SQLite Online Backup API 从只读源制作的隔离一致性副本运行，勿复制单独的活库主文件。目录中应有 `shadow.db`。文件权限由执行账户保证。

```bash
umask 077
rc=0
pmev-shadow report "$SNAPSHOT_DIR" 3000 >"$SNAPSHOT_DIR/report.local" || rc=$?
printf 'report exit=%s\n' "$rc"
```

原生报告退出码 1 为分歧，2 为读取或用法错误，3 为样本不足，0 仍可能存在 `pending`、`inconclusive`、`lost`。核实 `expected` 的每种差异，特别是旧端无结论的样本。报告的 `compared` 包含机器故障和部分预期差异。补查受限账本中每档 `request_id` 集合与 Host 一致，按提交、去重作业、正式验签分别计数，不将重试算作新增裁决。已有正确回执不应因镜像而改变。

**签收。** 连续 72 小时、100% 入口覆盖、数千笔有效对照（本手册用 3,000 作运行阈值）、协议错误和健全性分歧均为零，未比较及丢失均为零，通知未外发且旧编号可查。记录实际起止时间、版本、每档计数、未决原因、差异复核人、回退用时。原始记录仅在受限环境留存。完成旁路观察不授权后续切流。

## 3. 一键退回与停机

当有误接收、错签、异常回调、旧链路受损或镜像失去观测时，立即停止放量。实验环境在上述 Bash 会话中执行一条命令恢复旧路由，可在候选端失联时独立执行。

```bash
time set_lab_route previous
```

1. 核验实验客户端实际路由、旧验证器健康和一笔新增请求，复查原正反编号均非 404、验签成功、摘要不变。未恢复时保留代理服务和账本，暂停新增提交，检查原服务、客户端启动和旧密钥集合。勿切向候选端。
2. 正常退回先让旧端在途任务继续完成，确认代理入口归零、账本清空未决后再执行 `systemctl stop pmev-shadow-lab.service`。保留候选隔离开关，随后停候选实验服务，封存数据库和通知队列。紧急退回无法排空时保留未决数，标为未完成。
3. 生产使用发布系统预先配置、经过隔离演练并单独获批的“恢复旧路由”动作，按档原子恢复所存旧地址，核验与停机顺序同上。没有审批和恢复动作时不得开始观察。全程不覆盖数据库，不把候选通知队列带到生产。
