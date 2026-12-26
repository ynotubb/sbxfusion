#!/bin/bash
# 编 aarch64 glibc 版 → dist/libsbxfusion-glibc-aarch64.so
# 依赖：rustup target aarch64-unknown-linux-gnu + zig（用它的 glibc 2.17 stub 链接，控制符号下限）
# zig 没装时脚本从 ziglang.org 下载 0.17.1 到 /opt/zig
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
ZIG="${ZIG:-/opt/zig/zig}"
if [ ! -x "$ZIG" ]; then
  mkdir -p /opt/zig
  curl -sSL https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz \
    | tar -xJ --strip-components=1 -C /opt/zig
fi
rustup target add aarch64-unknown-linux-gnu >/dev/null
# rustc 与 cc crate 的交叉 cc 都走这个 wrapper：
# - 丢掉 rustc 对 aarch64 默认传的 --fix-cortex-a53-843419（zig 的 lld 不认）
# - -target 放最后，覆盖 cc crate 自己追加的 --target，保证 glibc 版本钉在 2.17
WRAP="$(mktemp)"
cat > "$WRAP" <<W
#!/bin/sh
i=0; n=\$#
while [ "\$i" -lt "\$n" ]; do
  a=\$1; shift; i=\$((i+1))
  case "\$a" in
    *--fix-cortex-a53-843419*) ;;
    *) set -- "\$@" "\$a" ;;
  esac
done
exec "$ZIG" cc "\$@" -target aarch64-linux-gnu.2.17
W
chmod +x "$WRAP"
trap 'rm -f "$WRAP"' EXIT
export CC_aarch64_unknown_linux_gnu="$WRAP"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$WRAP"
export CARGO_TARGET_DIR=target-glibc-arm64
cargo build --release --lib --target aarch64-unknown-linux-gnu -j 4
mkdir -p dist
cp target-glibc-arm64/aarch64-unknown-linux-gnu/release/libsbxfusion.so dist/libsbxfusion-glibc-aarch64.so
sha256sum dist/libsbxfusion-glibc-aarch64.so
