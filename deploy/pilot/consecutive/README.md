# 小题试点 · 连续三个自然数的乘积能被 6 整除

[Consecutive.lean](Consecutive.lean) 只依赖 Lean 4.36.0 的默认导入。整题用 4 个正式作业演示子题验收和局部修订。每个作业都带上它用到的全部祖先源码。脚本依次提交，下游必须等父题取得有效通过回执。

```text
pairStep ──→ pairEven ──┐
                       ├──→ sixDividesThreeConsecutive
tripleStep ────────────┘
```

1. `pairStep` 展开相邻两数的乘积在平移一步后的增量。
2. `tripleStep` 独立展开连续三数的乘积增量，得到相邻两数乘积的 3 倍。
3. `pairEven` 用第一条递推式归纳证明相邻两数乘积为偶数。
4. 根题合用后两条结论，归纳证明每一步的增量都能被 6 整除。

## 预览与本地检查

在仓库根目录运行。预览不会读取中心凭据或联网。Python 只用标准库。

```bash
python3 -I deploy/pilot/consecutive/run.py
python3 -B -m unittest discover -s deploy/pilot/consecutive
lean deploy/pilot/consecutive/Consecutive.lean
```

## 在试点中心提交

使用有权读取试点环境文件的中心运维账号。环境文件为不带引号的 `KEY=value` 行，提供 `PM_VERIFY_BIND`、`PM_VERIFY_ENVIRONMENT`、`PM_VERIFY_SUBMIT_TOKEN`、`PM_VERIFY_RECEIPT_KEY` 和可选的 `PM_VERIFY_RECEIPT_KEY_ID`。绑定地址应是本机或受保护的内网 IP。不要将文件发给社区用户或放进仓库。普通节点请按 [试点账号指南](../../../docs/PILOT_ACCOUNT.md) 登记。

```bash
python3 -I deploy/pilot/consecutive/run.py --submit \
  --env-file /etc/pmev-beta/center.env --run-id example-a --wait 180
```

运行前选定一组未使用的编号。每行输出一个 JSON 对象。`submitting` 表示开始提交，`verified` 表示回执的 MAC、规范编码、19 个字段、请求身份、租约、尝试次数及可信通过状态都已核对。输出只含题名、父依赖、请求标识、摘要、入队结果及尝试次数。

超时后可以用相同文件和相同的 `--run-id` 再运行一次。相同请求会返回 `replayed`。改了源码后继续使用相同编号会触发冲突。脚本超时只停止等待，中心已有的作业仍按正常策略结算。

## 只重验受影响的分支

在单独的工作副本里把 `pairStep` 的证明替换成下面这一行，保留题面和其余内容。

```lean
  rw [Nat.mul_add, Nat.mul_comm (n + 1) n, Nat.mul_comm (n + 1) 2]
```

```bash
python3 -I deploy/pilot/consecutive/run.py --submit \
  --env-file /etc/pmev-beta/center.env --run-id example-b --reuse-from example-a
```

`--reuse-from` 指向有全部 4 个请求记录的完整基线。脚本用当前源码和旧编号重建每个请求，只有原请求完全相同、回执有效时才沿用旧编号。这里 `tripleStep` 复用，另外 3 条的源码闭包都发生变化。再次执行同一次修订时保留两个参数。

## 独立拒绝确认

按 [真实编译测试](../../../docs/PRIVATE_R2.md) 配置好 `PMEV_TEST_LEAN`、`PMEV_KPROOF_EXPORT` 和 `PMEV_REPLAY`，在支持沙箱的普通用户环境执行下面的隔离测试。可通过 `PMEV_TEST_SERVER` 和 `PMEV_TEST_WORKER` 指定已发布的程序。

```bash
cargo test --locked -p pmev-server --test full_chain -- \
  --ignored --exact consecutive_missing_parent_requires_independent_confirmation --test-threads=1
```

测试使用独立数据库、回环身份服务和两个不同测试成员。完整源码先通过中心复核。随后去掉 `pairEven` 及其前置引理，保留根题对它的引用。单个失败报告没有签名，两名成员分别编译失败后，Host 验签逻辑确认 `failed/proof_rejected`，原题成功回执仍可重放。单成员线上环境请用隔离测试跑反例，避免作业长时间等待独立成员。

这个脚本只处理固定题面与版式，依赖由脚本声明。它直接调用 PMEV 的正式 L1 接口，不创建站内公开题目，不负责社区授权、原生多模块调度或贡献结算。安全判断仍由服务端和内核完成。
