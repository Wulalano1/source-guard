# Source Guard · macOS 使用说明

本说明面向 **macOS（Apple Silicon / Intel）** 同事，帮助你在 Mac 上快速体验与评审 Source Guard。

---

## 一、macOS 支持范围说明

| 能力 | macOS 支持情况 | 说明 |
| --- | --- | --- |
| **浏览器离线手动审查 (`Source-Guard.html`)** | ✅ 完整支持 | 零安装，Chrome / Edge / Safari 直接打开即可 |
| **配置与网关检查 (`GW-01`~`GW-06`、`WM-01`~`WM-07`、`DC-01`~`DC-08`、`DF-01`、`SD-01`~`SD-02`)** | ✅ 完整支持 | 默认逐项目检查。需要全链路分析时，使用 `./review.sh --active --config-only --full-chain` |
| **单项目深度配置核对 / 基准比对 / 脱敏访问日志分析** | ✅ 完整支持 | 通过 `./review.sh --root ...` / `--baseline ...` / `--input ...` |
| **Semgrep CE + Trivy 双引擎 AppContainer 隔离扫描** | ⚠️ 当前仅 Windows x64 完整版 | Windows 版依赖 Windows AppContainer 无网络沙箱与固定版 `.exe`；macOS 如需完整双引擎扫描，可在 Windows 机器或内部统一扫描机运行（后续可扩展 macOS 沙箱适配） |

---

## 二、方式 1：零安装浏览器体验（最推荐评审使用）

1. 解压压缩包后，进入 `Source-Guard/` 目录。
2. 直接双击 **`Source-Guard.html`**（或拖入 Chrome / Edge / Safari 浏览器）。
3. 点击页面中的目录选择按钮，选中你本机的任意项目目录（如 `docker-compose`、`dispatch-on-webman` 等），点击 **「开始手动审查」**。
4. 即可在浏览器本地离线看到中文核对结果，支持导出 HTML / JSON 或打印为 PDF（页面 CSP 禁止任何外网连接）。

---

## 三、方式 2：macOS 一键主动检查（命令行 / Finder）

### 1. 前置环境
需要 **Node.js 22.14 或更高版本**。可在终端检查：
```bash
node -v
```
如未安装或版本偏低，可用 Homebrew 安装：
```bash
brew install node@22
```

### 2. 配置本地项目清单 `active.local.json`
在 `Source-Guard/` 目录下，复制 `active.example.json` 为 `active.local.json`，填入你 Mac 本地的项目路径：
```json
{
  "projects": [
    { "name": "dispatch-on-webman", "type": "backend", "root": "/Users/你的用户名/work/audit/dispatch-on-webman" },
    { "name": "frontend-app", "type": "pc", "root": "/Users/你的用户名/work/audit/frontend-app" },
    { "name": "docker-compose", "type": "generic", "root": "/Users/你的用户名/work/audit/docker-compose" },
    { "name": "backend-app", "type": "backend", "root": "/Users/你的用户名/work/audit/backend-app" }
  ]
}
```
> 提示：也支持相对路径（相对于 `active.local.json` 所在目录），例如 `"../audit/docker-compose"`。

所有类型的项目默认独立检查。双击 `主动检查.command` 或填写多个项目都不会自动开启全链路分析。启用 `--full-chain` 时，至少需要两个可读取的项目。

### 3. 赋予脚本执行权限并运行
因为 zip 解压后 macOS 可能清除可执行位并附加隔离属性，首次运行前在终端执行一次：
```bash
cd /path/to/Source-Guard
chmod +x 主动检查.command review.sh
xattr -d com.apple.quarantine 主动检查.command review.sh 2>/dev/null || true
```
之后即可：
- **一键主动检查并自动打开中文报告**：
  ```bash
  ./主动检查.command
  ```
  （也可以直接在 Finder 中双击 `主动检查.command`；如不希望自动弹浏览器，运行 `./主动检查.command --no-open`。）
- 报告将自动保存在 `Source-Guard/reports/<日期>-xxxxxx/defense.html` 与 `defense.json`。

---

## 四、macOS 常用命令行示例（`review.sh`）

```bash
# 1. 按指定清单逐项目检查配置（不弹浏览器）
./review.sh --active --config-only --config ./active.local.json

# 仅本次启用多项目全链路分析
./review.sh --active --config-only --config ./active.local.json --full-chain

# 2. 单项目深度核对（仅输出 HTML 和 JSON，不生成候选基准）
./review.sh --root /Users/你的用户名/work/audit/docker-compose --out ./reports --report-only

# 3. 单项目核对 + 生成候选基准 candidate.json
./review.sh --root /Users/你的用户名/work/audit/dispatch-on-webman --out ./reports

# 4. 对照已批准的基准检查文件变更
./review.sh --root /Users/你的用户名/work/audit/dispatch-on-webman --baseline /Users/你的用户名/approved.json --out ./reports

# 5. 单独分析脱敏访问日志（UTF-8 JSON Lines）
./review.sh --input /Users/你的用户名/logs/access.jsonl --out ./reports
```

---

## 五、macOS 常见提示

- **提示「无法打开，因为来自身份不明的开发者」**：这是 macOS Gatekeeper 对下载压缩包的默认拦截，执行上面的 `xattr -d com.apple.quarantine 主动检查.command review.sh` 或在终端直接运行 `bash 主动检查.command` 即可。
- **提示「仅支持本机普通文件和目录」**：请确保 `active.local.json` 中的路径不是软链接（symlink）、iCloud 占位文件或网络挂载盘（SMB/NFS），且输出目录 `--out` 不在被查项目目录内部。
- 更多规则说明、全链路防入侵视图解读与误报豁免配置，请查看同目录的 **[使用说明.md](./使用说明.md)**。
