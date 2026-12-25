# Linux 开发环境（WSL2 发行版 pmev-dev）

`pmev-dev` 专供本仓的 Linux 沙箱、预加载钩子和内核的构建与测试使用。以下结果均于 2026-12-25 在本机实测，未实测的内容会单独注明。

## 使用边界

- 本机的 `mz-*` 发行版属于其他项目，不得进入、修改、停止、导出或注销。
- 不要执行 `wsl --shutdown`，它会停掉所有发行版。只重启本发行版用 `wsl --terminate pmev-dev`，执行前先确认没有别人在用。
- 不要更改默认发行版、`.wslconfig` 或系统网络和代理设置。所有命令都显式写 `-d pmev-dev`。
- 所有 WSL2 发行版共用一个内核和一份内存（本机为 15.8 GiB，另有 4 GiB swap）。加载内核模块、改 `vm.*` 等操作会影响其他发行版。

## 直接运行测试

在 Windows PowerShell 里复制运行。源码直接读 `/mnt/e`，构建目录在发行版内部的 ext4：

```powershell
wsl -d pmev-dev -u pmev --cd /mnt/e/AI/ProofMesh-Edge-Verifier -- bash -lc 'CARGO_TARGET_DIR=$HOME/target/pmev CARGO_BUILD_JOBS=4 cargo test --locked -p pmev-contract'
```

在 cmd 里：

```bat
wsl -d pmev-dev -u pmev --cd /mnt/e/AI/ProofMesh-Edge-Verifier -- bash -lc "CARGO_TARGET_DIR=~/target/pmev CARGO_BUILD_JOBS=4 cargo test --locked -p pmev-contract"
```

- 换 crate 时改 `-p`；全仓用 `--workspace`；clippy 用 `cargo clippy --locked -p <crate> --all-targets -- -D warnings`。
- 多人并行时各用各的目录，例如 `$HOME/target/sandbox`，否则会互相等 cargo 的目录锁。
- `--locked` 防止从 Linux 侧改写共享的 `Cargo.lock`。若报锁文件需要更新，先在 Windows 侧更新它。
- 必须用 `bash -l`，否则 PATH 里没有 `cargo` 和 `lean`。
- Windows PowerShell 5.1 会去掉单引号字符串里的内层双引号。命令里需要双引号时，写成 LF 换行的 `.sh` 文件，再用 `bash -l /mnt/e/.../x.sh` 执行。
- “检测到 localhost 代理配置，但未镜像到 WSL”这条提示不影响使用。

## 已安装内容

| 项目 | 版本或位置 |
|---|---|
| 发行版 | Ubuntu 24.04.5，磁盘文件 `E:\cache\wsl\pmev-dev\ext4.vhdx` |
| WSL / 内核 | WSL 3.0.1.0 / `6.18.40.1-microsoft-standard-WSL2` |
| 用户 | `pmev`（uid 1000，默认用户，密码已锁定，已启用 linger）；需要 root 时用 `wsl -d pmev-dev -u root` |
| C 工具链 | gcc 13.3.0（build-essential）、clang 18.1.3、libseccomp-dev、pkg-config |
| Rust | stable 1.101.0，含 clippy 和 rustfmt；`/home/pmev/.cargo`、`/home/pmev/.rustup` |
| Lean | 4.36.0，commit `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`；`/opt/lean-4.36.0-linux/bin/lean` |
| 其他 | git 2.43.0、Python 3.12.3、strace、shellcheck 0.9.0、uidmap |

### 来源与校验

| 文件 | 官方 SHA-256（本地计算一致） |
|---|---|
| [ubuntu-24.04.5-wsl-amd64.wsl](https://releases.ubuntu.com/24.04/ubuntu-24.04.5-wsl-amd64.wsl) | `bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e` |
| [lean-4.36.0-linux.tar.zst](https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst) | `2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb` |

Ubuntu 的 `SHA256SUMS` 已用 CD 镜像签名密钥 `8439 38DF 228D 22F7 B374 2BC0 D94A A3F0 EFE2 1092` 验签通过。Lean 的校验和取自 GitHub Release API 的 `digest` 字段。rustup-init 用 static.rust-lang.org 的 `.sha256` 核对。

## 能力实测

### 可用

| 能力 | 结果 |
|---|---|
| cgroup v2 | 纯统一层级，挂载选项含 `nsdelegate` |
| 控制器委派 | `user@1000.service` 得到 `cpu memory pids`；`systemd-run --user --scope -p Delegate=yes` 成功，并可自建子 cgroup |
| memory 限额 | 子组 `memory.max=64M`、`memory.swap.max=0`，申请 300 MiB 的进程被 OOM kill（退出码 137，`oom_kill 1`） |
| pids 限额 | 子组 `pids.max=16`，超出后 fork 报 `Resource temporarily unavailable` |
| 其他 cgroup 接口 | `cgroup.kill` 写入成功；`memory.peak`、`memory.oom.group`、子组 `memory.pressure` 存在 |
| systemd --user | 状态 `running`，`XDG_RUNTIME_DIR=/run/user/1000` |
| 非特权 namespace | user、net、mount、pid、ipc、uts、cgroup 可单独或同时创建 |
| 断网 | 新 net namespace 内只有 `lo`，外连报 `Network is unreachable` |
| Landlock | ABI 7；限制只读 `/usr` 后，读 `/etc/hostname` 得到 EACCES |
| seccomp | filter 模式可用；测试过滤器使 `getppid` 返回 EPERM |
| PSI | memory、cpu、io 均有；普通用户可注册 memory 触发器（`some 150000 2000000`） |
| 虚存预占 | 以 `PROT_NONE`、`MAP_NORESERVE`、`MAP_FIXED_NOREPLACE` 映射 `[64 GiB, 448 GiB)` 成功（在 Python 进程内测试，未测 `lean` 进程） |
| 网络 | IPv4 可用，访问 crates.io 和 github.com 均返回 200 |
| Lean | 能编译含 `omega` 的定理并输出公理 |

### 不可用或受限

| 能力 | 情况 |
|---|---|
| zram | 默认没有设备。root 可以加载模块并写入（已实测，随后卸载）；只支持 `lzo` 和 `lzo-rle`，没有 zstd 和 writeback。模块由所有发行版共用，因此没有启用 zram swap |
| zswap | 未编译进内核 |
| fs-verity | 未编译进内核 |
| io、cpuset 控制器 | 没有委派给普通用户 |
| AppArmor | 未启用。内核 LSM 为 `capability,landlock,yama,safesetid,selinux,ima` |
| IPv6 外网 | 未连通：测试域名 `ipv6.google.com` 解析失败 |
| 网络模式 | 当前为 `consomme`。首次启动时 WSL 报告 NAT 配置失败并自动回退；没有改动系统设置 |
| systemd 整体状态 | `degraded`，唯一失败的单元是 `systemd-binfmt.service`（binfmt_misc 只读），不影响以上能力 |
| 常驻进程 | 发行版空闲后会自动停止：最后一条命令结束 25 秒后仍在运行，另一次在一两分钟内已停止。linger 不能阻止。不要跨 `wsl` 调用依赖后台服务、`/run` 或其他运行时状态 |

### 写沙箱时要注意

- 在新的 user 和 mount namespace 里，对 `/usr` 做非递归 bind 会得到 EINVAL，因为 WSL 在 `/usr/lib/wsl/drivers`、`/usr/lib/wsl/lib` 和 `/usr/lib/modules/<版本>` 下有子挂载。改用 `MS_BIND | MS_REC`（`mount --rbind`）即可。
- `remount,bind,ro` 只作用于顶层挂载。要让子挂载也只读，应使用 `mount_setattr` 加 `AT_RECURSIVE`（未实测）。
- 判断 Landlock 是否可用，应调用 `landlock_create_ruleset` 查询 ABI。`/sys/kernel/security/lsm` 依赖 securityfs，镜像默认没有挂载，这里通过 `/etc/fstab` 补上。
- 这里没有 AppArmor 对非特权 user namespace 的限制。原生 Ubuntu 24.04 默认带有该限制，在本环境通过不代表在那里也能通过，需另行测试。
- `/mnt/e` 是 9p，文件权限恒为 0777。涉及权限、硬链接、`O_NOFOLLOW` 或性能的测试，应把临时目录放在 `/tmp` 或家目录（ext4）。

## 重建步骤

下载文件、配置脚本和探测脚本 `probe.py` 都在 `E:\cache\wsl\pmev-dev-downloads`。重建前先确认名称和目录都不存在，并核对上表的校验和：

```powershell
wsl --import pmev-dev E:\cache\wsl\pmev-dev E:\cache\wsl\pmev-dev-downloads\ubuntu-24.04.5-wsl-amd64.wsl --version 2
$s = "/mnt/e/cache/wsl/pmev-dev-downloads"
wsl -d pmev-dev -u root --cd / -- bash $s/provision-root.sh        # 系统包、用户、wsl.conf、linger
wsl --terminate pmev-dev
wsl -d pmev-dev -u pmev --cd / -- bash $s/provision-rust.sh        # 核对并安装 Rust stable
wsl -d pmev-dev -u root --cd / -- bash $s/provision-lean.sh        # 核对并安装 Lean 4.36.0
wsl -d pmev-dev -u root --cd / -- bash $s/provision-securityfs.sh  # 挂载 securityfs
wsl -d pmev-dev -u root --cd / -- apt-get install -y --no-install-recommends shellcheck
```

重新测量各项能力：

```powershell
wsl -d pmev-dev -u pmev --cd / -- bash -lc "python3 /mnt/e/cache/wsl/pmev-dev-downloads/probe.py"
```

Rust stable 和 apt 包会随上游更新，重建后的版本可能与上表不同。
