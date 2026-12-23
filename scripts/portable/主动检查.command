#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
unset NODE_OPTIONS NODE_PATH

if ! command -v node >/dev/null 2>&1; then
  echo "[错误] 未检测到 Node.js，请先安装 Node.js 22.14 或更高版本（https://nodejs.org 或 brew install node@22）。"
  exit 2
fi

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
if [ "${NODE_MAJOR}" -lt 22 ]; then
  echo "[错误] 当前 Node.js 版本过低（$(node -v)），需要 Node.js 22.14 或更高版本。"
  exit 2
fi

if [ ! -f "${DIR}/active.local.json" ] && [ -f "${DIR}/active.example.json" ]; then
  cp "${DIR}/active.example.json" "${DIR}/active.local.json"
  echo "[提示] 已在当前目录创建 active.local.json，请先填入你的本地项目目录后再重新运行。"
  exit 2
fi

echo "Source Guard (macOS) - 正在执行本地项目全链路配置与网关安全检查..."
if [ "${1:-}" = "--no-open" ]; then
  exec node "${DIR}/defense.cjs" --active --config-only
else
  exec node "${DIR}/defense.cjs" --active --config-only --open
fi
