#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
unset NODE_OPTIONS NODE_PATH

if ! command -v node >/dev/null 2>&1; then
  echo "[错误] 未检测到 Node.js，请先安装 Node.js 22.14 或更高版本。"
  exit 2
fi

exec node "${DIR}/defense.cjs" "$@"
