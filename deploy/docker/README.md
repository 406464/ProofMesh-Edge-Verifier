# Linux 边缘节点的 Compose 试验部署

默认仍用原生 worker。此方案需要已注册 sysbox-runc 的 Docker Engine、Compose v2、
统一 cgroup v2、可写的私有 cgroup 根、嵌套用户命名空间及原有 Linux 沙箱所需的内核能力。
普通 Docker 默认的只读 cgroup 挂载无法用于接单。尚未在 Sysbox 上完成端到端验证。
不要使用 privileged、宿主机 cgroup 树、Docker socket 或关闭沙箱来解决启动失败。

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
```

将已登记的专用节点的 config.json 和 token 放在 PMEV_HOME 下的 config 目录。
token 权限设为 0600。配置中的 toolchains 保留原键，路径改为 /opt/toolchains 下的实际目录，
不要使用指向挂载外的符号链接。省略 update_feed_url，关闭 P2P。确认在 Sysbox 的
UID 映射下容器内 1000:1000 可以读取配置和工具链、写入 cache 和 state。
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
swap 限额，运行时核对容器根 memory.swap.max 为 0。此设置也排除 zram swap，
不修改宿主机。没有测量吞吐或磁盘开销。

停止并移除容器用 `docker compose down`，绑定目录保留。升级需停止后替换二进制并重建容器。
若委托、内核能力或权限不满足，停止容器后按原生方式运行，恢复宿主机工具链路径。
