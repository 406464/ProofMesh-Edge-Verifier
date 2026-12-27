# 给新成员开通 PMEV 0.4.0 试点

正式验证需要 PM 账号和一枚带 `trusted_verifier` 的有效个人访问令牌。只体验草稿可用 `draft_verifier`。算力权限与出题、拆题、解题权限分开管理。

## 成员与管理员各做什么

1. 新成员用自己的 GitHub 账号登录 [PM 个人中心](https://proofmesh.atan2.cc/account)，把成员名告知管理员。
2. 管理员打开 [GitHub 团队](https://proofmesh.atan2.cc/admin?tab=github)，找到这名成员。保留已有的非验证角色，将验证角色选为 `trusted_verifier`，点「保存角色」。无须授予 `admin`。
3. 成员重新登录或刷新权限，打开 [个人访问令牌](https://proofmesh.atan2.cc/account/tokens)，单独签发一枚短期令牌，只选 `trusted_verifier`，备注写清机器名。明文只在签发时显示，直接在目标节点登记。

如果已经有一枚有效的草稿验证令牌，管理员也可以在 [成员令牌](https://proofmesh.atan2.cc/admin?tab=access) 核对成员名、备注和令牌提示，点「设为可信算力」。这个动作会调整对应的验证权限。纯解题令牌不能直接提升为算力令牌。已有服务可保留原凭据，等中心的身份缓存刷新后检查。

同一账号再签一枚令牌可以给另一台机器用。判定两个独立成员时中心按成员 ID 去重。家庭节点无需加入 `PM_VERIFY_EDGE_CENTRAL_MEMBERS`，也无需 R2 密钥或回执密钥。

## 新节点安装

适用于有 systemd 用户会话的 Linux 或 WSL2，x86-64、glibc 2.39 及以上。使用普通用户。先装 Lean 4.36.0，在 `lean --version` 对应这个版本的目录执行以下 Bash 命令。仅供全新节点，已有配置请按 [0.4.0 自愿试点发布说明](https://github.com/ProofMesh-org/pmev-packs-pilot/releases/tag/worker-pilot-v0.4.0) 升级。

```bash
(
  set -euo pipefail
  umask 077
  cfg="$HOME/.config/pmev-worker"
  if [[ -e "$cfg/config.json" || -e "$cfg/token" ]]; then
    echo '请按现有节点升级流程操作' >&2
    exit 1
  fi
  lean --version | grep -F 'version 4.36.0,'
  root=$(lean --print-prefix)
  tmp=$(mktemp -d)
  cd "$tmp"
  trap 'rm -f -- "$tmp/install_home_worker.sh" "$tmp/worker-config.example.json" && rmdir -- "$tmp"' EXIT
  base=https://github.com/ProofMesh-org/pmev-packs-pilot/releases/download/worker-pilot-v0.4.0
  for file in install_home_worker.sh worker-config.example.json; do
    curl -fLsS --proto '=https' --proto-redir '=https' "$base/$file" -o "$file"
  done
  sha256sum -c - <<'SUMS'
2a6d307415b0b7dd58a62d956b8e4435ff579f22a779b9f56e6f4b50f92e85fc  install_home_worker.sh
ff232f4facc1f47f8c471d9b412c6be2f03d0c4e00d749950d98326d2b312d31  worker-config.example.json
SUMS
  mkdir -p "$cfg"
  python3 - "$root" "$cfg/config.json" <<'PY'
import json, pathlib, sys
config = json.loads(pathlib.Path("worker-config.example.json").read_text())
config["toolchains"]["leanprover/lean4:v4.36.0"] = sys.argv[1]
with open(sys.argv[2], "x", encoding="utf8") as output:
    json.dump(config, output, indent=2)
PY
  bash install_home_worker.sh
  "$HOME/.local/bin/pmev-worker" self-check
)
```

首次登记时，在节点本机的 Bash 终端粘贴新签发的令牌。输入不回显。只在自己的节点执行，避免替换别人的身份。

```bash
(
  set +x
  set -euo pipefail
  IFS= read -rs -p 'PM 个人访问令牌 ' pat </dev/tty
  printf '\n'
  printf '%s\n' "$pat" | "$HOME/.local/bin/pmev-worker" enroll
  unset pat
  systemctl --user start pmev-worker.service
)
```

## 如何判断接入成功

- 用 `systemctl --user is-active pmev-worker.service` 检查进程，稍后用 `~/.local/bin/pmev-worker status` 检查最近心跳、工具链、预热和正式任务能力。WSL2 需保持发行版运行。
- 管理员在[运行快照](EDGE_HEALTH.md)中确认节点版本、心跳和抽检记录。`PROBING` 期间可以收到抽检和符合条件的作业。0.4.0 晋级至少需要 4 次抽检通过、评分达到 0.8，授权和晋级是两个步骤。
- 若接不到正式任务，先确认令牌角色、导出器、环境和单任务可用内存。提交者不能参与自己任务的验证。令牌只交给 worker。可选的 [R2 直传](PRIVATE_R2.md) 另由管理员提供允许的账户源。
- 退出试点时停止用户服务，在个人中心吊销专用令牌。若需撤回成员后续签发权限，管理员还应检查 GitHub 团队中的角色和其他已签发令牌。
