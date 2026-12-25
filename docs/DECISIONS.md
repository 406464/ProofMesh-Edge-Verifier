# 决策记录

## D1 共享协议类型的来源

`crates/pmev-contract/src/pm_v1.rs` 与 `lane.rs` 移植自 ProofMesh-Verifier 提交 `8326f0fa2203b42ac2ff0449cdf1d2b36f32a991` 的 `src/protocol.rs` 与 `src/lean.rs`。验签裁判取自 ProofMesh 提交 `42f7ba38ac8bab770290655664d4553bd2bb08de` 的 `rust/crates/pm-service/src/verifier/client.rs`。

## D2 compat_pm_host_e2e 的位置

计划书第 3 章把测试放在根目录 `tests/`，第 9 章又要求 `cargo test -p pmev-contract --test compat_pm_host_e2e` 可运行，而签名器在 `pmev-arbiter`。因此文件放在 `tests/`，由 `pmev-contract` 用 `[[test]] path` 注册，并以 dev-dependency 引用 `pmev-arbiter`。`check-layers` 检查普通依赖和构建依赖，不检查 dev-dependency。
