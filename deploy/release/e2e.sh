#!/usr/bin/env bash
# 用临时密钥走一遍完整发布流程，核对 worker 与安装脚本都接受结果。在仓库根目录运行：
#   bash deploy/release/e2e.sh
# 可选：PMEV_E2E_EXPORT 指向真实的 kproof-export（用 tools/kproof-export 构建），缺省用一个替身程序。
# 密钥只写在系统临时目录，退出时删除。不联网，不安装服务。
set -euo pipefail

die() {
  echo "失败：$*" >&2
  exit 1
}
refuse() {
  if "$@" >/dev/null 2>&1; then die "本应拒绝：$*"; fi
}

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
exe=""
case $(uname -s) in
  Linux) target=$(uname -m)-unknown-linux-gnu ;;
  *)
    target=x86_64-pc-windows-msvc exe=.exe
    # Git Bash 会改写参数里像路径的部分，把下载地址弄坏。
    export MSYS2_ARG_CONV_EXCL='*'
    work=$(cd "$work" && pwd -W)
    ;;
esac
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}
cargo build -q --locked -p xtask
cp -- "$CARGO_TARGET_DIR/debug/xtask$exe" "$work/rel$exe"
rel() { "$work/rel$exe" release "$@"; }

declare -A public
for key in root-a root-b root-c release-a release-b; do
  public[$key]=$(rel keygen --out "$work/$key.key")
done
root_options=(--root-key "${public[root-a]}" --root-key "${public[root-b]}" --root-key "${public[root-c]}"
  --root-threshold 2 --release-key "${public[release-a]}" --release-key "${public[release-b]}"
  --release-threshold 2 --valid-days 730)
rel root "${root_options[@]}" --out "$work/root.draft" >/dev/null

# 两个签名人各自签名再合并。参数：草稿 密钥前缀 输出
both() {
  rel sign --yes --key "$work/$2-a.key" --in "$1" --out "$1.a" 2>/dev/null
  rel sign --yes --key "$work/$2-b.key" --in "$1" --out "$1.b" 2>/dev/null
  rel merge --in "$1.a" --in "$1.b" --out "$3"
}
both "$work/root.draft" root "$work/root1.json"
refuse rel embed --root "$work/root.draft.a"
rel embed --root "$work/root1.json" >"$work/root.json" 2>/dev/null

plain=$work/plain-worker
cargo build -q --locked -p pmev-worker
cp -- "$CARGO_TARGET_DIR/debug/pmev-worker$exe" "$plain"
PMEV_UPDATE_ROOT_JSON=$(<"$work/root.json") cargo build -q --release --locked -p pmev-worker
cp -- "$CARGO_TARGET_DIR/release/pmev-worker$exe" "$work/$target"
cp -- "${PMEV_E2E_EXPORT:-$work/rel$exe}" "$work/$target.export"
version=$("$work/$target" self-check | cut -d" " -f2)

url=https://example.invalid
component=$target=kproof-export=4.36.0=$work/$target.export=$url/$target.export
manifest() {
  rel manifest --embedded "$work/root1.json" --version "$version" "$@" >/dev/null
}
refuse manifest --first --artifact "$target=$plain=$url/$target" --out "$work/bad"
manifest --first --artifact "$target=$work/$target=$url/$target" --component "$component" \
  --out "$work/m.draft"
both "$work/m.draft" release "$work/m.signed"
refuse rel assemble --embedded "$work/root1.json" --first --manifest "$work/m.draft.a" --out "$work/bad"
rel assemble --embedded "$work/root1.json" --first --manifest "$work/m.signed" --out "$work/feed.json"
rel check --embedded "$work/root1.json" --feed "$work/feed.json"
# 后续版本不能丢掉附件。
version=99.0.0 refuse manifest --previous "$work/feed.json" \
  --artifact "$target=$work/$target=$url/$target" --out "$work/bad"
rel renew --embedded "$work/root1.json" --previous "$work/feed.json" --out "$work/renew.draft" >/dev/null

PMEV_RELEASE_E2E=$work cargo test -q --locked -p pmev-worker --bins -- \
  --include-ignored release_tool_output_is_accepted

if [[ $(uname -s) == Linux ]]; then
  # 填好的安装脚本在临时 HOME 里运行；假 curl 从本地文件取内容。
  template=$work/template.sh
  tr -d '\r' <deploy/scripts/install_home_worker.sh |
    sed 's/^readonly MIN_GLIBC_X86_64=""$/readonly MIN_GLIBC_X86_64="2.39"/' >"$template"
  rel installer --embedded "$work/root1.json" --feed "$work/feed.json" --template "$template" \
    --out "$work/install.sh"
  mkdir -p "$work/home" "$work/stub"
  cat >"$work/stub/curl" <<'SH'
#!/bin/bash
set -eu
touch "$HOME/download"
[[ $HTTPS_PROXY == http://127.0.0.1:7890 && $https_proxy == "$HTTPS_PROXY" ]] || exit 64
while (($#)); do
  [[ $1 == --output ]] && out=$2
  url=$1
  shift
done
cat -- "$HOME/../${url##*/}" >"$out"
SH
  chmod +x "$work/stub/curl"
  install_test() {
    env -i HOME="$work/home" PATH="$work/stub:/usr/bin:/bin" \
      bash "$work/install.sh" --proxy http://127.0.0.1:7890 --no-service "$@"
  }
  if [[ $(uname -m) == x86_64 ]]; then
    printf '#!/bin/sh\necho "glibc 2.35"\n' >"$work/stub/getconf"
    chmod +x "$work/stub/getconf"
    if install_test >"$work/check.log" 2>&1; then die "应在下载前拒绝旧 glibc"; fi
    grep -q 'glibc 2.39.*2.35' "$work/check.log"
    [[ ! -e $work/home/download ]] || die "不兼容时已经开始下载"
    printf '#!/bin/sh\necho "glibc 2.39"\n' >"$work/stub/getconf"
  fi
  install_test --skip-capability-check >"$work/install.log" 2>&1 || { cat "$work/install.log" >&2; exit 1; }
  cat "$work/install.log"
  [[ -e $work/home/download && ! -d $work/home/.config/systemd ]]
  if grep -q 'glibc 2.39' "$work/install.log"; then die "误判了兼容的 glibc"; fi
  bin=$work/home/.local/share/pmev-worker/bin
  hash=$(sha256sum <"$bin/pmev-worker" | cut -d" " -f1)
  cmp -- "$work/$target" "$bin/pmev-worker"
  cmp -- "$work/$target.export" "$bin/pmev-worker.components/$hash/kproof-export/kproof-export"
fi
echo "发布流程端到端通过：$target $version"
