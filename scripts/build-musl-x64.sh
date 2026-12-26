#!/bin/bash
# 编 x86_64 musl 版 → dist/libsbxfusion-musl-x86_64.so
# 依赖：rustup target x86_64-unknown-linux-musl + musl-gcc (apt install musl-tools)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$CC_x86_64_unknown_linux_musl"
# -crt-static 必须关：否则 rustc 静默丢弃 cdylib（dropping unsupported crate type）
export RUSTFLAGS="-C target-feature=-crt-static"
export CARGO_TARGET_DIR=target-musl
cargo build --release --lib --target x86_64-unknown-linux-musl -j 4
mkdir -p dist
cp target-musl/x86_64-unknown-linux-musl/release/libsbxfusion.so dist/libsbxfusion-musl-x86_64.so
sha256sum dist/libsbxfusion-musl-x86_64.so
