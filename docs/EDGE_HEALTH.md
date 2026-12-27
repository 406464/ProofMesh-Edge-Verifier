# Edge 运行快照

从仓库根目录运行 [edge_health.py](../deploy/scripts/edge_health.py)，只需 Python 3.10 以上的标准库。工具按需读取一次数据，不启动 Web 服务、不修改配置，也不判定是否可以切流。

## 先看离线样例

```sh
python deploy/scripts/edge_health.py --demo --target-version 0.2.1 --html demo.html
python -m unittest discover -s deploy/scripts -p test_edge_health.py -v
```

样例使用合成数据，无需凭据或网络。打开新建的 `demo.html` 即可查看静态报告。HTML 不执行脚本、不加载外部资源，输出文件已存在时会拒绝覆盖。

已有两份原始快照时，可直接读取 UTF-8 文件。两种输入都支持单独使用，缺失的信号显示为 `n/a`。

```sh
python deploy/scripts/edge_health.py --stats stats.json --metrics metrics.prom --lane L1
```

## 在中心节点本机读取

先通过已有的凭据管理方式向当前进程注入需要的环境变量。下表端口沿用[配置示例](../deploy/pmev-server.env.example)，管理端口默认关闭。

| 参数 | 只读请求 | 环境变量 |
| --- | --- | --- |
| `--stats-port 8791` | 本机 Edge 对应档位的 `GET /v1/stats` | `PM_VERIFY_SUBMIT_TOKEN`，与该档位匹配 |
| `--admin-port 9791` | 本机管理端口的 `GET /metrics` | 独立的 `PM_VERIFY_ADMIN_TOKEN` |

只连接 `127.0.0.1`，忽略代理，不跟随重定向。不要将管理端口开放到公网。只看管理指标时可省略统计端口和提交令牌，反之亦然。工具无需 R2 密钥、回执密钥或成员令牌。原始统计包含节点与成员信息，请保存在受限目录。报告只保留汇总、固定状态和数字版本号。

```sh
python deploy/scripts/edge_health.py --stats-port 8791 --admin-port 9791 --json > before.json
# 在同一实例、同一档位经历一段实际流量后再采样
python deploy/scripts/edge_health.py --stats-port 8791 --admin-port 9791 --lane L1 --target-version 0.2.1 --previous before.json --html after.html
```

Windows PowerShell 5.1 请用 `| Set-Content -Encoding UTF8 before.json` 保存 JSON。退出码 0 表示报告生成成功，2 表示输入、鉴权、读取或输出失败。默认输出是终端摘要，`--json` 可留作下次比对。两次请求分别取样，不共享数据库快照。`--lane` 只选择金丝雀指标，须与所给统计端口或文件对应。时间为 UTC 报告生成时间，读取文件时采集时间以原始记录为准。

## 如何判读

| 信号 | 范围与限制 |
| --- | --- |
| Seen in 120s | 全实例近 120 秒有联系的节点，含观察期与已隔离记录，最多统计最近 20,000 台。不能据此推算当前连接数。 |
| Host online / Host draft pool | 当前档位的 `online_workers` 和 `draft_workers`。前者统计近期活跃和高信誉节点，后者还取决于共享池是否支持草稿。观察期节点可能接草稿。这两个数都无法证明单个节点有特定任务的领取资格或正式终审权限。 |
| Host idle slots | 用完整汇总的 `total_slots - busy_slots` 计算。按服务端统计口径，每台归属本档且无可见任务的就绪节点贡献一个空闲槽。实际并发上限以客户端配置为准。 |
| Worker sample | 明细按归属档位和响应大小裁剪。仅对其中 `ONLINE` 与 `PROBING` 行统计无可见任务数、版本和目标版本命中数。无可见任务不能证明节点有空闲资源。版本由客户端自报，缺失或非数字三段式归入 `unknown`，仍计入目标版本分母。 |
| Canary stock | 按档位显示检查器、已确认且未派发的库存和补货状态。`no_formal_origins` 表示没有匹配的已签通过正式来源，仅有草稿流量不会补货。`checker_unavailable` 时检查中心环境，`depleted` 时观察下一轮补货。库存为零本身不能判定原因。 |
| R2 transfers | 两个开关分别表示中心启用了私有包下发和证明直传。授权次数不代表完成下载。上传票据包括重试，入库数和编码字节只覆盖已记录待审的证明，不代表终审通过。错误计数覆盖中心 R2 上传接口，不能反映全部对象存储端故障。 |
| Leases reaped / Failures | 回收计数合并过期重排、耗尽和运行期限到期，不含金丝雀，不能单独推断网络超时。Edge HTTP 错误按请求计数。带星号的累计值跨档位，从进程启动起算。 |
| Server health | 核对数据库损坏标记、已接入中心复核的环境数、待审积压、隔离任务和信任根。根版本 0 表示未配置。过期或缺失根的节点计数窗口为 5 分钟。 |

`(+N)` 只表示与前一份报告可比的计数增量。任意共享计数下降时整组增量停用。服务重启后计数也可能已再次超过旧值，因此重启或切换实例后请重新建立基线。单次快照无法区分历史故障和近期新增故障。
