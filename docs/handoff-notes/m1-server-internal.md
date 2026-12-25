# m1-server-internal 交接（2026-12-25）

接线、测试方法、实测数据与已知缺口都在仓内 docs/SERVER.md；配置在 deploy/pmev-server.env.example。

- 已完成并实测：Host 端口、多档监听、同机计划（Unix）、隔离回调、指标、启动恢复、损坏库停止受理、中心终审装配、真实全链路（Windows 与 WSL2）。
- 写了没测：整套 systemd 单元、Caddy 示例、HTTP/2、终审运行时的长轮询。
- 没做：金丝雀检查器接线；environments.json 与 central.json 的生成工具。
- 未达标：长轮询下状态查询 P99 < 5 ms 不稳定。
- 仓库外没有需要保留的文件。本人产生的脚本与日志是 E:\cache\proofmesh-scratch 下的 m1si-*、m1-server-internal*、m1-probe.py，以及 m1si-tool（导出器副本，源自 tools/kproof-export），都可删除。
- WSL 内：/home/pmev/src/m1-server-internal（源码快照）与 /home/pmev/target/m1-server-internal（构建输出），可删除。
