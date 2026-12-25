# m1-store 交接（2026-12-25 21:37，代码未提交）
## 已完成并测过
- D29、D32–D36、D40、D41 的 store 部分；发现 N；complete 拒绝 lean4:dag-module 的一切回执；DAG、Quorum、金丝雀持久化。
- fmt、clippy -D warnings、xtask check-layers 通过；cargo test -p pmev-store：lib 3、review_attacks 7、store 119 全过，无跳过。
- crates/pmev-store/tests/mutations/run.sh：35 个补丁逐个撤销修复，全部被测试抓住。
- 吞吐（release，其他代理同时在跑）64 线程两轮，次/秒：入队 308/311，领单 3885/6521，开始 4292/8741，续租 6152/8480，提交 3434/2378，完成 2511/3348；写负载下状态查询 P99 1.903/7.523 ms。1 线程 P99 1.921 ms。
## 没测
- 真实断电（只测过杀进程）、Linux、独占机器的吞吐；pmev-server 只做过 cargo check，未跑它的测试。
## 已知缺陷与没做的
- 计划书 15,000 次更新/秒未达到；P99 < 5 ms 不稳定，最后两轮有一轮为 7.523 ms。复现：cargo run --release -p pmev-store --example throughput -- 64 10000 <目录>。
- retire_module（m5-canary 请求）没做：dag-module 任务在 DAG 通道启用前无法结案，会占未结名额。
- 中心成员自己的证书若走 reject_evidence 会被永久排除；只有一个中心成员时任务等到 24 小时期限才结束。
- 没有中心节点，或 server 重启后中心节点尚未再次领单时，两名成员一致即签 failed（D41 残余风险）。
- schema 仍为 v1，直接改过建表语句：旧开发库不兼容，须删除重建。
## 下一步
- 先定吞吐门禁是否调整，并在独占机器和 Linux 上重测；启用 DAG 通道时去掉 complete 里的拦截并补 retire_module。
仓库外没有需要保留的文件。
