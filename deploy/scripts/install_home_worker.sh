#!/usr/bin/env bash
# 家用机安装脚本（Linux 与 WSL2）。只写当前用户的目录，不需要 root，不使用 Docker。
# 下载内容在 SHA-256 核对通过之前没有执行权限，也不会被运行。
#
# 节点互传（P2P）默认关闭，本脚本不会替你打开。在配置中主动开启后，其他成员的节点会看到本机的公网 IP。
set -euo pipefail
umask 077

# 发布流程把版本、地址和哈希填进这里；仓库里的模板留空，此时必须用参数给出哈希。
RELEASE_VERSION=""
RELEASE_URL_X86_64=""
RELEASE_SHA256_X86_64=""
# 一起安装的附件，以空格分隔，每个是“角色,Lean 版本,SHA-256,下载地址”。
RELEASE_COMPONENTS_X86_64=""
# 全部文件的总字节数，用来提前检查磁盘空间。
RELEASE_BYTES_X86_64=""
RELEASE_URL_AARCH64=""
RELEASE_SHA256_AARCH64=""
RELEASE_COMPONENTS_AARCH64=""
RELEASE_BYTES_AARCH64=""
# 仅在发布模板中按对应制品的实际依赖填写。自带的 --file / --url 不受此限制。
readonly MIN_GLIBC_X86_64=""

readonly MAX_BYTES=$((128 * 1024 * 1024))
readonly MAX_COMPONENT_BYTES=$((512 * 1024 * 1024))
readonly DISK_MARGIN=$((256 * 1024 * 1024))
readonly SERVICE="pmev-worker.service"
staging=""

usage() {
  cat <<'EOF'
用法：install_home_worker.sh [选项]

  --url URL          下载地址，只接受 https://
  --file PATH        安装本地文件，不下载
  --sha256 HEX       制品的 SHA-256；用 --url 或 --file 时必填
  --version VERSION  核对程序自报的版本
  --component 角色,LEAN版本,SHA256,来源
                     一起安装的附件，来源是本地文件或 https:// 地址；与 --url 或 --file 同用，可重复。
                     正式档任务需要 kproof-export，没有它只接草稿任务
  --proxy URL        为下载和 systemd 用户服务配置代理，如 http://127.0.0.1:7890
                     服务使用 pmev-worker.service.d/proxy.conf。请勿传入敏感凭据
  --server-url URL   首次写入中心边缘地址（HTTPS），须与 --toolchain 同用
  --toolchain 名称=目录
                     例如 leanprover/lean4:v4.36.0=/opt/lean。已有配置不会被覆盖
  --no-service       不安装 systemd 用户服务
  --skip-capability-check
                     缺少沙箱所需的系统能力时仍安装；worker 在补齐之前不会执行任务
  --uninstall        停止服务并删除程序，保留凭据、状态和缓存
  --purge            与 --uninstall 同用，连同凭据、状态和缓存一起删除
  --help             显示本说明

下载中断后重新运行会接着下载。
节点互传（P2P）默认关闭；在配置中主动开启后，其他成员的节点会看到本机的公网 IP。
EOF
}

die() {
  printf '错误：%s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [[ -n $staging ]]; then
    rm -rf -- "$staging"
  fi
}

have_user_systemd() {
  command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

configure_proxy() {
  local proxy=$1
  [[ $proxy =~ ^(https?|socks5h?)://[^[:space:][:cntrl:]]+$ &&
    $proxy != *\"* && $proxy != *\'* && $proxy != *\\* ]] ||
    die "--proxy 需要 HTTP、HTTPS 或 SOCKS5 代理地址，不允许空白、引号或反斜线"
  export HTTPS_PROXY="$proxy" HTTP_PROXY="$proxy" https_proxy="$proxy" http_proxy="$proxy"
  export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost,proofmesh.goldbach.tech}"
}

write_proxy_dropin() (
  # systemd 会展开 % 说明符。使用私有临时文件，原子替换旧的配置。
  local dir=$1 proxy=${2//%/%%} tmp
  [[ ! -L $dir ]] || die "不通过符号链接写入代理配置"
  mkdir -p -- "$dir"
  tmp=$(mktemp -- "$dir/.proxy.XXXXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  cat >"$tmp" <<EOF
[Service]
Environment=HTTPS_PROXY=$proxy
Environment=HTTP_PROXY=$proxy
Environment=NO_PROXY=127.0.0.1,localhost,proofmesh.goldbach.tech
EOF
  mv -fT -- "$tmp" "$dir/proxy.conf"
)

check_glibc() {
  local required=$1 current=""
  current=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
  current=${current#glibc }
  if [[ -z $current ]]; then
    current=$(ldd --version 2>/dev/null | head -n 1 | grep -oE '[0-9]+\.[0-9]+$' || true)
  fi
  if [[ ! $current =~ ^[0-9]+\.[0-9]+$ ]] ||
    [[ $(printf '%s\n' "$required" "$current" | sort -V | head -n 1) != "$required" ]]; then
    missing "glibc $required 或更新版本（当前 ${current:-未知}）。请使用满足要求的发行版"
  fi
}

missing() {
  capabilities_ok=no
  printf '缺少：%s\n' "$*" >&2
}

# 沙箱要用到的系统能力。这里只检查并说明原因，不改任何系统设置。
check_capabilities() {
  capabilities_ok=yes
  local release controllers pressure
  if [[ -n $1 ]]; then
    check_glibc "$1"
  fi
  release=$(uname -r)
  if [[ ! $release =~ ^([0-9]+)\.([0-9]+) ]] ||
    ((BASH_REMATCH[1] < 5 || (BASH_REMATCH[1] == 5 && BASH_REMATCH[2] < 14))); then
    missing "Linux 内核 5.14 或更高版本（当前 $release）"
  fi

  if ! have_user_systemd; then
    missing "systemd 用户实例，worker 要在 Delegate=yes 的单元里运行（WSL2 在 /etc/wsl.conf 的 [boot] 下设 systemd=true 后重启发行版）"
  fi
  if [[ ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
    missing "cgroup v2 统一层级（内核仍在使用 cgroup v1 或混合模式）"
  else
    controllers=$(cat "/sys/fs/cgroup/user.slice/user-$EUID.slice/user@$EUID.service/cgroup.controllers" 2>/dev/null || true)
    if [[ " $controllers " != *" memory "* || " $controllers " != *" pids "* ]]; then
      missing "委派给当前用户的 memory 和 pids 控制器（现有：${controllers:-无}）"
    fi
  fi

  # 内核带 psi=0 启动时文件仍在，但读取会失败。
  pressure=$(cat /proc/pressure/memory 2>/dev/null || true)
  if [[ $pressure != some* ]]; then
    missing "PSI 内存压力统计（内核未编译 CONFIG_PSI，或需要启动参数 psi=1）"
  fi

  if [[ ! -r /sys/kernel/security/lsm ]]; then
    echo "提示：读不到 /sys/kernel/security/lsm，无法确认 Landlock 是否启用，由 worker 启动时判断。" >&2
  elif [[ ,$(</sys/kernel/security/lsm), != *,landlock,* ]]; then
    missing "Landlock（内核未编译，或启动参数 lsm= 中没有 landlock）"
  fi

  if ! command -v unshare >/dev/null 2>&1; then
    echo "提示：没有 unshare（util-linux），无法确认非特权 user namespace，由 worker 启动时判断。" >&2
  elif ! unshare --user --map-root-user --net --mount --pid --fork true >/dev/null 2>&1; then
    missing "非特权 user namespace：$(namespace_reason)"
  fi
  [[ $capabilities_ok == yes ]]
}

namespace_reason() {
  local sysctl=/proc/sys
  if [[ $(cat $sysctl/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null) == 1 ]]; then
    echo "被 AppArmor 限制。可由管理员为 $program 添加带 userns 规则的 AppArmor 配置，装好后用 --skip-capability-check 安装"
  elif [[ $(cat $sysctl/kernel/unprivileged_userns_clone 2>/dev/null) == 0 ]]; then
    echo "sysctl kernel.unprivileged_userns_clone 为 0"
  elif [[ $(cat $sysctl/user/max_user_namespaces 2>/dev/null) == 0 ]]; then
    echo "sysctl user.max_user_namespaces 为 0"
  else
    echo "被内核、容器或 LSM 策略拒绝"
  fi
}

# 只初始化一条本机工具链。版本由 worker 在沙箱内核对，令牌仍由 enroll 保存。
init_config() (
  local target=$1 server=$2 name=${3%%=*} root=${3#*=} tmp
  local dir=${target%/*}
  [[ ! -L $dir && ! -L $target ]] || die "不通过符号链接初始化配置"
  if [[ -f $target ]]; then
    echo "已保留原配置 $target，忽略 --server-url 和 --toolchain。" >&2
    return
  fi
  local https='^https://([a-zA-Z0-9._-]+|\[[0-9a-fA-F:.]+\])(:[0-9]{1,5})?(/[-a-zA-Z0-9._~%/]*)?$'
  local loop='^http://(127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/[-a-zA-Z0-9._~%/]*)?$'
  [[ $server =~ $https || $server =~ $loop ]] || die "请给出 HTTPS 中心地址，不能包含凭据、查询或片段"
  local port=${BASH_REMATCH[2]#:}
  [[ -z $port ]] || ((10#$port > 0 && 10#$port <= 65535)) || die "中心端口无效"
  [[ $name =~ ^leanprover/lean4:v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-rc[0-9]{1,6})?$ ]] ||
    die "工具链名称应为 leanprover/lean4:vX.Y.Z 或其 -rcN 版本"
  [[ $root == /* && ! $root =~ [[:cntrl:]] && -f $root/bin/lean && -x $root/bin/lean ]] ||
    die "工具链目录应为绝对路径，且包含可执行的 bin/lean"
  root=${root//\\/\\\\}
  root=${root//\"/\\\"}
  mkdir -p -- "$dir"
  tmp=$(mktemp -- "$dir/.config.XXXXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  printf '{"server_url":"%s","toolchains":{"%s":"%s"}}\n' "$server" "$name" "$root" >"$tmp"
  # 同目录发布，若并发创建了配置，保留对方的版本。
  ln -T -- "$tmp" "$target" || die "无法新建配置，未覆盖已有文件"
)

write_unit() {
  cat >"$1" <<'UNIT'
[Unit]
Description=ProofMesh edge verifier worker
# 新版本最多试运行 3 次后回滚，这里必须留出足够的重启次数。
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=exec
# Linux pipes ignore a zero core limit. One byte skips the pipe (including WSL).
LimitCORE=1
CoredumpFilter=0x0
# Cap glibc malloc arenas for the worker daemon; Lean child processes use mimalloc.
Environment=MALLOC_ARENA_MAX=2
# 可选。只填允许接收 KProof 的 R2 账户域名，不给 worker 配置 S3 密钥。
# Environment=PMEV_R2_UPLOAD_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
ExecStart="%h/.local/share/pmev-worker/bin/pmev-worker" start
# 自升级和回滚都靠退出后重新拉起来换用磁盘上的程序。
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=yes

# 让出桌面：任务子进程继承同样的低优先级。
Nice=10
CPUWeight=20
IOWeight=20
# 沙箱会按空闲内存算出更低的上限；这里是整个服务的兜底。
MemoryMax=50%
# 单个任务被 OOM 终止时，守护进程要活着上报升档。
OOMPolicy=continue
# 沙箱在本单元之下为每个任务建立子 cgroup，没有委派就不能执行任务。
Delegate=yes

[Install]
WantedBy=default.target
UNIT
}

# 与 worker 共用任务锁（flock）：有任务在执行时不换程序，锁在脚本退出时释放。
lock_idle() {
  mkdir -p -- "$state_dir"
  if ! command -v flock >/dev/null 2>&1; then
    [[ ! -e $program ]] || die "需要 flock（util-linux）才能确认没有任务在执行"
    return
  fi
  exec 9>>"$state_dir/activity.lock"
  flock --exclusive --nonblock 9 || die "worker 正在执行任务或升级，请稍后再试"
}

matches() {
  [[ -f $2 ]] && printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

fetch() {
  local url=$1 output=$2 limit=$3
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error \
    --location --max-redirs 5 --connect-timeout 15 --speed-limit 1024 --speed-time 60 \
    --max-time 21600 --max-filesize "$limit" --continue-at - --output "$output" -- "$url"
}

# 取得一个文件并核对。下载位置与自升级器相同，中断后可以续传。
obtain() {
  local source=$1 hash=$2 limit=$3 target=$4 part=$components/downloads/$2.part status=0
  if [[ $source != https://* ]]; then
    [[ $source != *://* ]] || die "下载地址必须是 https://"
    [[ -f $source ]] || die "找不到文件：$source"
    cp -- "$source" "$target"
  else
    if ! matches "$hash" "$part"; then
      command -v curl >/dev/null 2>&1 || die "需要 curl"
      mkdir -p -- "${part%/*}"
      fetch "$source" "$part" "$limit" || status=$?
      # 33：服务器不支持续传；22：断点已超出文件末尾等 HTTP 错误。从头再试一次。
      if [[ -s $part ]] && ((status == 33 || status == 22)); then
        rm -f -- "$part"
        status=0
        fetch "$source" "$part" "$limit" || status=$?
      fi
      ((status == 0)) || die "下载失败（curl $status）。已下载的部分会保留，重新运行可接着下载"
    fi
    if ! matches "$hash" "$part"; then
      rm -f -- "$part"
      die "SHA-256 不匹配，已丢弃"
    fi
    mv -- "$part" "$target"
  fi
  chmod 600 -- "$target"
  (($(stat -c %s -- "$target") <= limit)) || die "制品超过大小上限"
  matches "$hash" "$target" || die "SHA-256 不匹配，已丢弃"
}

# 把附件放进 $staging/set，格式与自升级器写的相同。
stage_components() {
  local entry role lean hash source files="" set=$staging/set
  mkdir -- "$set"
  for entry in "$@"; do
    IFS=, read -r role lean hash source <<<"$entry"
    hash=${hash,,}
    [[ $role =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ && $lean =~ ^[0-9A-Za-z.+-]*$ &&
      $hash =~ ^[0-9a-f]{64}$ && -n $source ]] || die "附件写法不正确：$entry"
    mkdir -- "$set/$role" 2>/dev/null || die "附件重复：$role"
    obtain "$source" "$hash" "$MAX_COMPONENT_BYTES" "$set/$role/$role"
    chmod 755 -- "$set/$role/$role"
    sync -- "$set/$role/$role"
    files+="${files:+,}{\"role\":\"$role\",\"sha256\":\"$hash\"${lean:+,\"lean_version\":\"$lean\"}}"
  done
  printf '{"files":[%s]}\n' "$files" >"$set/bundle.json"
  sync -- "$set/bundle.json"
}

check_disk() {
  local free
  free=$(df --output=avail -B1 -- "$app_dir" | tail -n 1)
  ((free >= $1 + DISK_MARGIN)) ||
    die "磁盘空间不足：需要 $((($1 + DISK_MARGIN) / 1048576)) MiB，剩余 $((free / 1048576)) MiB"
}

# 与自升级器共用，避免两边同时写同一个下载文件。
lock_downloads() {
  mkdir -p -- "$state_dir"
  if command -v flock >/dev/null 2>&1; then
    exec 8>>"$state_dir/download.lock"
    flock --exclusive --nonblock 8 || die "worker 正在下载更新，请稍后再试"
  fi
}

uninstall() {
  if have_user_systemd; then
    systemctl --user disable --now "$SERVICE" >/dev/null 2>&1 || true
  fi
  rm -f -- "$unit_path"
  if [[ $1 == yes && ! -L ${unit_path}.d ]]; then
    rm -f -- "${unit_path}.d/proxy.conf"
    rmdir -- "${unit_path}.d" 2>/dev/null || true
  fi
  if have_user_systemd; then
    systemctl --user daemon-reload || true
  fi
  if [[ -L $link && $(readlink -- "$link") == "$program" ]]; then
    rm -f -- "$link"
  fi
  rm -rf -- "$app_dir"
  if [[ $1 == yes ]]; then
    rm -rf -- "$state_dir" "$HOME/.config/pmev-worker" "$HOME/.cache/pmev-worker"
    echo "已卸载，并删除凭据、状态和缓存。"
  else
    echo "已卸载。凭据、状态和缓存仍保留；加 --purge 可一并删除。"
  fi
}

main() {
  local url="" file="" sha256="" version="" service=yes action=install purge=no check=yes
  local bytes="" entries=() server_url="" toolchain="" config_path proxy="" min_glibc=""
  while (($#)); do
    case $1 in
      --url | --file | --sha256 | --version | --component | --server-url | --toolchain | --proxy)
        (($# >= 2)) || die "$1 缺少参数"
        case $1 in
          --url) url=$2 ;;
          --file) file=$2 ;;
          --sha256) sha256=$2 ;;
          --version) version=$2 ;;
          --component) entries+=("$2") ;;
          --server-url) server_url=$2 ;;
          --toolchain) toolchain=$2 ;;
          --proxy) configure_proxy "$2"; proxy=$2 ;;
        esac
        shift
        ;;
      --no-service) service=no ;;
      --skip-capability-check) check=no ;;
      --uninstall) action=uninstall ;;
      --purge) purge=yes ;;
      --help)
        usage
        return
        ;;
      *) die "未知选项：$1（--help 查看用法）" ;;
    esac
    shift
  done

  [[ $(uname -s) == Linux ]] || die "只支持 Linux 与 WSL2"
  ((EUID != 0)) || die "请用普通用户运行，不要使用 root 或 sudo"
  [[ ${HOME:-} == /?* && -d $HOME ]] || die "HOME 未设置或不是目录"
  app_dir=$HOME/.local/share/pmev-worker
  program=$app_dir/bin/pmev-worker
  # worker 按自己的 SHA-256 在这里查找附件，所以换掉 worker 就换掉了整套文件。
  components=$program.components
  state_dir=$HOME/.local/state/pmev-worker
  link=$HOME/.local/bin/pmev-worker
  unit_path=$HOME/.config/systemd/user/$SERVICE
  config_path=$HOME/.config/pmev-worker/config.json

  if [[ $action == uninstall ]]; then
    uninstall "$purge"
    return
  fi
  [[ $purge == no ]] || die "--purge 只能与 --uninstall 同用"
  [[ -z $url || -z $file ]] || die "--url 与 --file 只能选一个"

  if [[ -z $url && -z $file ]]; then
    [[ -z $sha256 && -z $version && ${#entries[@]} -eq 0 ]] ||
      die "--sha256、--version 和 --component 要与 --url 或 --file 同用"
    version=$RELEASE_VERSION
    case $(uname -m) in
      x86_64)
        min_glibc=$MIN_GLIBC_X86_64
        url=$RELEASE_URL_X86_64 sha256=$RELEASE_SHA256_X86_64 bytes=$RELEASE_BYTES_X86_64
        read -ra entries <<<"$RELEASE_COMPONENTS_X86_64"
        ;;
      aarch64)
        url=$RELEASE_URL_AARCH64 sha256=$RELEASE_SHA256_AARCH64 bytes=$RELEASE_BYTES_AARCH64
        read -ra entries <<<"$RELEASE_COMPONENTS_AARCH64"
        ;;
      *) die "没有适用于 $(uname -m) 的发布包" ;;
    esac
    [[ -n $url ]] || die "此脚本没有写入发布信息，请用 --url 或 --file 加 --sha256 指定制品"
  fi
  sha256=${sha256,,}
  [[ $sha256 =~ ^[0-9a-f]{64}$ ]] || die "需要 64 位十六进制的 --sha256"

  if ! check_capabilities "$min_glibc"; then
    [[ $check == no ]] || die "系统能力不足，未安装。补齐后重试，或加 --skip-capability-check 先装上程序"
    echo "已跳过能力检查；补齐之前 worker 不会执行任务。" >&2
  fi

  mkdir -p -- "$app_dir/bin"
  staging=$(mktemp -d -- "$app_dir/.staging.XXXXXXXX")
  trap cleanup EXIT
  local candidate=$staging/pmev-worker
  [[ -z $url || $url == https://* ]] || die "下载地址必须是 https://"
  if [[ -n $bytes ]]; then
    check_disk "$bytes"
  fi
  lock_downloads
  obtain "${url:-$file}" "$sha256" "$MAX_BYTES" "$candidate"

  chmod 755 -- "$candidate"
  local report
  report=$(timeout 30 "$candidate" self-check </dev/null) || die "程序自检失败，未安装"
  [[ $report =~ ^pmev-worker\ ([0-9A-Za-z.+-]+)\ self-check\ ok$ ]] || die "程序自检输出异常，未安装"
  [[ -z $version || ${BASH_REMATCH[1]} == "$version" ]] || die "程序版本是 ${BASH_REMATCH[1]}，预期 $version"
  version=${BASH_REMATCH[1]}

  if ((${#entries[@]})); then
    stage_components "${entries[@]}"
  fi
  lock_idle
  sync -- "$candidate"
  if [[ -n $server_url || -n $toolchain ]]; then
    [[ -n $server_url && -n $toolchain ]] || die "--server-url 与 --toolchain 须一起提供"
    init_config "$config_path" "$server_url" "$toolchain"
  fi
  local old set
  old=$(sha256sum 2>/dev/null <"$program" || true)
  # 先放好附件再换程序：换程序是一次改名，之前的一套始终完整。
  if ((${#entries[@]})); then
    mkdir -p -- "$components"
    rm -rf -- "${components:?}/$sha256"
    mv -T -- "$staging/set" "$components/$sha256"
  else
    echo "提示：没有附带 kproof-export，worker 只接草稿任务。" >&2
  fi
  mv -fT -- "$candidate" "$program"
  # 重装同一版本时可能还有一次升级在试运行，旧的附件要留给回滚用。
  if [[ ${old%% *} != "$sha256" ]]; then
    for set in "$components"/*/; do
      case $set in
        "$components/$sha256/" | "$components/downloads/") ;;
        *) rm -rf -- "$set" ;;
      esac
    done
  fi
  # 先放开任务锁，重启后的 worker 才能领取任务。
  exec 8>&- 9>&-
  mkdir -p -- "${link%/*}"
  if [[ -L $link || ! -e $link ]]; then
    ln -sfn -- "$program" "$link"
  else
    echo "提示：$link 已存在且不是链接，未改动。"
  fi
  echo "已安装 pmev-worker $version：$program"
  echo "节点互传（P2P）默认关闭；在配置中主动开启后，其他成员的节点会看到本机的公网 IP。"

  if [[ ! -f $config_path ]]; then
    echo "启动前请先创建 $config_path，或重跑本脚本并同时指定 --server-url 与 --toolchain。仅登记令牌无法启动。" >&2
  fi
  if [[ $service == no ]]; then
    echo "未安装服务。登记后手动运行：systemd-run --user --scope -p Delegate=yes $program start"
  elif have_user_systemd; then
    mkdir -p -- "${unit_path%/*}"
    write_unit "$unit_path"
    if [[ -n $proxy ]]; then
      write_proxy_dropin "${unit_path}.d" "$proxy"
      echo "已为 systemd 服务写入代理配置：${unit_path}.d/proxy.conf"
    elif [[ -n ${HTTPS_PROXY:-${https_proxy:-}} && ! -f ${unit_path}.d/proxy.conf ]]; then
      echo "提示：systemd 用户服务不会自动继承终端代理设置。如需配置代理，请使用 --proxy。" >&2
    fi
    systemctl --user daemon-reload
    systemctl --user enable "$SERVICE"
    # 只重启已在运行的服务；首次安装要先登记。
    systemctl --user try-restart "$SERVICE"
    echo "登记：$program enroll"
    echo "体检：systemd-run --user --scope -p Delegate=yes -- $program benchmark"
    echo "启动：systemctl --user start $SERVICE"
    if grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; then
      echo "WSL2 下请保持发行版运行。关闭最后一个会话后，虚拟机可能休眠，节点会离线。"
    else
      echo "若要在未登录时也运行：loginctl enable-linger"
    fi
  else
    echo "没有可用的 systemd 用户实例，未安装服务。启用后重新运行本脚本。"
  fi
}

main "$@"
