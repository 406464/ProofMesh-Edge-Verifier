# Linux 边缘节点的 Compose 试验部署

默认仍用原生 worker。容器方案面向 Linux Docker Engine 28+（rootful、无 userns-remap）、
Compose v2.39.4+、runc、AppArmor 4 和统一 cgroup v2。要求宿主机允许嵌套用户命名空间、
Landlock 及原生 worker 所需的内核特性。尚未完成实机接单验收。

## 隔离边界

常驻容器只托管一个 worker。每次执行仍走 SandboxRunner 和 linux_ns.rs。
入口只向非 root worker 委托私有 cgroup 根下的 worker 子树。原生代码用
clone3(CLONE_INTO_CGROUP) 直接把子进程放进任务组，单独创建 PID、网络、挂载等
命名空间，按 ExecSpec 绑定只读输入，用 tmpfs 暂存并按清单收回产物。
超时、取消、内存限制和 OOM 归因仍走 linux_cgroup.rs。不要挂宿主机 cgroup 树或 Docker socket。

Docker 默认策略会挡住创建命名空间、挂载及切换根目录。worker-seccomp.json 是外层
允许列表，Lean 仍受内层 seccomp 和 Landlock 限制。为让子 PID 命名空间挂载私有
procfs，systempaths=unconfined 移除了 Docker 默认路径遮罩与只读列表。这会改变
外层进程可见的系统路径，专用 AppArmor 策略另行限制敏感路径，并非与默认遮罩等价。
入口检查策略为 enforce，缺失就退出。容器没有 CAP_SYS_ADMIN，AppArmor 中的
capability sys_admin 只允许内核检查已有的权限，供新用户命名空间内挂载使用。

## 准备

使用专用试点节点和独立目录。先从仓库根目录构建，或将 PMEV_BIN 指向已验签、
与容器架构和 glibc 兼容的 Linux 发行二进制。示例内存值仅适用于总内存至少 16 GiB、
可用内存至少 14 GiB 的机器。自行下调至不超过总量一半和可用量六成中的较小值。

```sh
cargo build --locked --release -p pmev-worker
export PMEV_BIN="$PWD/target/release/pmev-worker"
export PMEV_HOME="$HOME/.local/share/pmev-compose"
export PMEV_TOOLS="$HOME/.elan/toolchains"
export PMEV_MEMORY=8g
mkdir -p -m 700 "$PMEV_HOME"/config "$PMEV_HOME"/cache "$PMEV_HOME"/state
cd deploy/docker
# 在 Docker 宿主机上审阅并加载策略，变更后重新加载
sudo apparmor_parser -r ./pmev-worker.apparmor
```

将已登记的专用节点的 config.json 和 token 放在 PMEV_HOME 下的 config 目录。
token 权限设为 0600。配置中的 toolchains 保留原键，路径改为 /opt/toolchains 下的实际目录，
不要使用指向挂载外的符号链接。省略 update_feed_url，关闭 P2P。确认宿主机 UID:GID 与容器内一致，
1000:1000 可以读取配置和工具链、写入 cache 和 state。
只挂专用目录，不与正在运行的原生节点共享身份或可写缓存。

## 验收与回退

```sh
docker compose config --quiet
docker compose run --rm worker self-check
docker compose run --rm worker benchmark
docker compose up -d worker
docker compose logs -f worker
```

self-check 仅检查二进制。启动脚本在私有层级中创建子组，委托给非 root 用户，
每次 start 前运行原生 benchmark。至少一个工具链成功才继续。核对输出覆盖所需版本，
再在试点中心确认实际领取并交回一项已知任务。仅显示在线不足以通过验收。
启动后的资源或工具链状态变化仍由原生 worker 处理。检查停止时租约回收及重建后的缓存复用。

容器常驻，任务仍由原生沙箱隔离。内存与内存加 swap 的上限相同，要求宿主机支持
swap 限额，入口检查容器根 memory.swap.max 为 0。此设置也排除 zram swap，
不修改宿主机。没有测量吞吐或磁盘开销。

停止并移除容器用 `docker compose down`，绑定目录保留。升级需停止后替换二进制并重建容器。
若委托、内核能力或权限不满足，停止容器后按原生方式运行，恢复宿主机工具链路径。
