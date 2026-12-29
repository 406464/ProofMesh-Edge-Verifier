#!/usr/bin/env bash
# Run at the repository root with musl-tools and the Rust musl target installed.
set -euo pipefail

out=${1:?usage: deploy/staging/build.sh OUTPUT_DIRECTORY}
revision=$(git rev-parse HEAD)
if [[ ! "$revision" =~ ^[0-9a-f]{40}$ || "$revision" != "${GITHUB_SHA:-$revision}" ]]; then
    echo "Expected the checked-out revision" >&2
    exit 1
fi

target=x86_64-unknown-linux-musl
export CC_x86_64_unknown_linux_musl=musl-gcc
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
cargo build --release --locked --target "$target" -p pmev-server \
    --bin pmev-server --bin pmev-shadow

mkdir -p "$out"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/bin" "$stage/templates"
for name in pmev-server pmev-shadow; do
    install -s -m 0755 "${CARGO_TARGET_DIR:-target}/$target/release/$name" "$stage/bin/$name"
    elf=$(readelf -l -d "$stage/bin/$name")
    if [[ "$elf" == *INTERP* || "$elf" == *NEEDED* ]]; then
        echo "$name must be statically linked" >&2
        exit 1
    fi
done

install -m 0644 deploy/staging/templates/{server,shadow}.env.example \
    deploy/staging/templates/pmev-staging-{server,shadow}.service "$stage/templates/"
printf '%s\n' "$revision" > "$stage/REVISION"
(
    cd "$stage"
    sha256sum REVISION bin/* templates/* > SHA256SUMS
    sha256sum --check SHA256SUMS
)
tar -czf "$out/pmev-staging.tar.gz" -C "$stage" bin templates REVISION SHA256SUMS
(cd "$out" && sha256sum pmev-staging.tar.gz > pmev-staging.tar.gz.sha256)
