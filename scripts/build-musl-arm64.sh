#!/bin/bash
# 编 aarch64 musl 版 → dist/libsbxfusion-musl-aarch64.so
# 依赖：rustup target aarch64-unknown-linux-musl + aarch64-linux-musl-gcc
#（没有的话脚本会尝试从 musl.cc 下载到 /opt/aarch64-linux-musl-cross）
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
CROSS_DIR="${CROSS_DIR:-/opt/aarch64-linux-musl-cross}"
if [ ! -x "$CROSS_DIR/bin/aarch64-linux-musl-gcc" ]; then
  mkdir -p "$(dirname "$CROSS_DIR")"
  curl -sSL https://musl.cc/aarch64-linux-musl-cross.tgz | tar -xz -C "$(dirname "$CROSS_DIR")"
fi
export PATH="$CROSS_DIR/bin:$PATH"
export CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc
export RUSTFLAGS="-C target-feature=-crt-static"
export CARGO_TARGET_DIR=target-arm64
cargo build --release --lib --target aarch64-unknown-linux-musl -j 4
mkdir -p dist
cp target-arm64/aarch64-unknown-linux-musl/release/libsbxfusion.so dist/libsbxfusion-musl-aarch64.so
sha256sum dist/libsbxfusion-musl-aarch64.so
