#!/bin/bash
# 宿主机入口：用 Debian 11 (bullseye) 容器编 x86_64 glibc 版 → dist/libsbxfusion-glibc-x86_64.so
# 依赖：docker（首次会自动 build 镜像 scripts/Dockerfile.bullseye）
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${IMAGE:-sbx-bullseye-build}"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -t "$IMAGE" -f "$ROOT/scripts/Dockerfile.bullseye" "$ROOT/scripts"
fi
docker run --rm \
  -v "$ROOT":/src -w /src \
  -v "$HOME/.cargo":/root/.cargo \
  -v "$HOME/.rustup":/root/.rustup \
  "$IMAGE" bash /src/scripts/build-glibc-container.sh
