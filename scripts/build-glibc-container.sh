#!/bin/bash
# 在 Debian 11 (bullseye, glibc 2.31) 容器内执行：编 x86_64 glibc 版
# 产物最高符号 GLIBC_2.30（Debian 11 / Debian 12 / Ubuntu 20.04+ 均可加载）
set -euo pipefail
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.99.1
fi
export PATH=/root/.cargo/bin:$PATH
export CARGO_TARGET_DIR=target-bullseye
cargo build --release --lib --target x86_64-unknown-linux-gnu -j 4
mkdir -p dist
cp target-bullseye/x86_64-unknown-linux-gnu/release/libsbxfusion.so dist/libsbxfusion-glibc-x86_64.so
sha256sum dist/libsbxfusion-glibc-x86_64.so
