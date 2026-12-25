# review-control-plane 交接

- 报告：仓库 docs/REVIEW_CONTROL_PLANE.md。攻击用例：crates/pmev-store/tests/review_attacks.rs（7 项，全过）。其余缺陷的回归用例位置见报告。
- 已实测：修 T 之前的版本，pmev-server 单元 80 过、edge_api 36 过、review_attacks 7 过；pmev-store 119 过；pmev-arbiter 84 过（默认忽略 17 项，其中 guard_v2 的 7 项先前用真实 Lean 跑过）。
- 没测：T 的修复；修 S 之后没有重跑 pmev-store 主套件与 pmev-arbiter；报告“未审范围”所列各项。
- 已知缺陷：edge_api 整套在修 T 之前 20 次失败 3 次，其中 2 次原因未知。没有中心节点可用时，两名成员串通可使真命题被签 failed（D41）。
- 下一步：edge_api 整套连跑 20 次以上并保留失败输出；DAG、P2P 接线前另审。
- 仓库外没有需要保留的文件。scratch 的 review-2 目录可随 E:\cache\proofmesh-scratch 删除。
- 这些目录之外：没有创建 AppContainer、计划任务、服务或注册表项。测试使用系统临时目录，%TEMP% 下有 7750 个 .tmp* 目录（约 506 MB，21:19 统计），由多方产生，无法区分归属，没有删除。
