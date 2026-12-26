#!/bin/bash
# 四个目标一次编完：glibc-x86_64 / glibc-aarch64 / musl-x86_64 / musl-aarch64 → dist/
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
bash "$ROOT/scripts/build-glibc.sh"
bash "$ROOT/scripts/build-glibc-arm64.sh"
bash "$ROOT/scripts/build-musl-x64.sh"
bash "$ROOT/scripts/build-musl-arm64.sh"
echo "== dist =="
ls -l "$ROOT/dist"
sha256sum "$ROOT"/dist/*.so
