# Source Guard

Source Guard 在开发机上离线检查一个或多个本地源码目录，输出中文报告。各类服务共用同一套工具和报告格式。当前只提供 Windows x64 版。

0.8.0 可根据本地源码和依赖文件生成[业务风险核对清单](#业务风险核对清单)。每个项目单独识别功能，列出适用性、判断依据、责任方和人工核对进度。业务测试由开发人员按需在项目中编写，工具不会执行项目代码。

仓库检查同时运行 Semgrep CE 和 Trivy。前者检查自研源码，后者检查依赖公告、配置风险和疑似凭据。两个引擎使用各自的本地数据，在同一份中文报告里分开计数。只支持代码仓库，Dockerfile 属于仓库内的文本配置。未启用镜像和服务器扫描。

从 0.3.x 升级时先运行一次 `node bin/guard.mjs update --trivy-only`，再用 `doctor` 离线自检。首次需要下载官方 Windows 版 Trivy、漏洞库和配置规则包。请给本机临时目录预留至少 4 GiB 空间。参见 [PHP 与多语言规则库调研](docs/安全规则库调研.md) 和 [OWASP 人工核对清单](docs/OWASP-核对清单.md)。

## 从这里开始

已装好引擎和规则的机器可以直接运行以下命令。`demo` 只用内置合成文件，不需要业务仓库。

```powershell
node bin/guard.mjs status
node bin/guard.mjs doctor
node bin/guard.mjs demo
node bin/guard.mjs coverage
```

- `status` 展示两个引擎的版本、规则快照、Trivy 数据日期和摘要、各语言规则数及 KEV 目录版本。`trivy.ready` 仅表示所需文件存在，运行 `doctor` 时才实际校验和试运行。
- `doctor` 离线检查引擎、规则加载、示例命中和对照样例。`demo` 走完整检查流程，并核对每条预期记录的文件、规则编号、行和列。
- `coverage` 根据当前启用的规则生成清单。表中的规则数无法换算成漏洞数量或检出率。

### 仅检查安全规则

`scan` 的 `--root` 和 `--config` 两种输入方式都支持 `--security-only`。省略该参数时照常执行全部规则。也可以先离线查看规则数量和合成样例。

```powershell
node bin/guard.mjs status --security-only
node bin/guard.mjs coverage --security-only
node bin/guard.mjs demo --security-only
```

仅安全模式跳过 JS/TS 的 9 条 `BUG-*` 质量检查。SDK 安全检查继续使用本地语法解析器，解析失败会标记为检查不完整。0.7.0 配合快照 `55e1f51bcd411bfd` 启用 947 条源码安全规则，其中 Registry 821 条、社区补充 98 条、MobSF 9 条、团队规则 19 条。Trivy 的漏洞公告单独统计。具体见[本次增补及适用边界](docs/专项安全规则.md)。

`status` 中的 `version` 表示公开规则快照，`toolVersion` 表示工具版本。随工具分发的规则总数为 `localPolicyRules`，`localPolicyBreakdown` 列出其中的 MobSF 和团队规则。复核历史报告时应同时核对工具版本和快照。

Markdown 报告标注“仅安全规则”或“全部规则”。JSON 的 `ruleset.mode` 和 SARIF 的 `runs[].properties.ruleset.mode` 分别用 `security-only` 或 `all` 表示选择，`count` 表示启用的规则总数。库调用可传 `scan(projects, { securityOnly: true })`。规则更新和 `doctor` 自检始终使用完整的对照样例。

### 业务风险核对清单

`scan` 随扫描报告生成清单。只需要给开发人员分发核对表时，可以单独运行 `checklist`。它在本机读取指定目录的源码和依赖文件，不联网，不运行项目脚本，也不启动 Semgrep 或 Trivy。

```powershell
# 根据本机配置为多个项目生成动态清单
node bin/guard.mjs checklist --config .\projects.local.json

# 为单个项目生成动态清单
node bin/guard.mjs checklist --root ..\my-app --type pda

# 只看完整类型模板，不读取项目目录
node bin/guard.mjs checklist --type pda
```

结果默认保存在 `reports` 的新子目录下，可加 `--out <目录>` 指定输出位置。独立清单包含 `checklist.md` 和 `checklist.json`，本机已配置 `python-docx` 时还会生成可编辑的 `checklist.docx`。

#### 如何判断适用性

| 适用性 | 判断依据 | 开发人员要做什么 |
|---|---|---|
| 确认适用 | 识别到功能调用或特征，项目明确启用，或属于通用核对项 | 按核对内容确认实际实现 |
| 可能适用 | 仅有模块导入、依赖声明、锁文件、封装线索，或代码与配置冲突 | 先确认项目是否用到该功能 |
| 不适用 | 项目明确排除，且未识别到直接使用或模块导入 | 不列入待办，保留排除记录 |

例如，同为后端服务，未识别到对象存储线索时不列出 OSS 项，只有锁文件包含相关 SDK 时提示“可能适用”，代码里使用对象存储客户端时列为“确认适用”。跨租户对象写入还需要多租户依据。每个项目都会保留敏感信息、依赖与发布、运行配置三项通用核对内容。

没有识别到使用依据不代表没有使用。内部 SDK、动态加载、生成代码、未支持的语法和间接调用都可能漏识别。清单采用本地静态特征匹配，不能证明功能已上线或存在漏洞。项目名称和类型只用于分配核对范围及责任方。

#### 如何补充或排除功能

通常不需要额外配置。如果项目通过内部封装使用对象存储，并且已确定没有热更新，可以在 `projects.local.json` 里这样记录。

```json
{
  "projects": [
    {
      "name": "mobile-app", "root": "../mobile-app", "type": "pda",
      "features": { "oss": true, "update": false }
    }
  ]
}
```

不填的功能自动判断。只有明确知道是否使用时才填写布尔值。若填了 `false` 但代码仍有相关调用或导入，报告会提示“代码与配置冲突”，由开发人员复核。配置仅影响核对表。

| 范围 | 支持的功能名 |
|---|---|
| 存储和传输 | 对象存储 `oss`、文件传输 `upload`、请求与跳转 `network` |
| 身份和页面 | 身份与权限 `auth`、多租户 `tenant`、页面渲染 `render`、跨域 `cors` |
| 移动端 | 本地存储 `storage`、离线同步 `sync`、内嵌页与外链 `webview`、应用更新 `update`、设备权限 `device` |
| 服务和数据 | 查询与命令 `query`、数据解析 `parse`、接口服务 `api`、业务写入 `transaction`、重试 `retry` |

识别过程复用本地源码遍历，另读取 Vue、Svelte、Objective-C 和 Dart 文件，单个源码文件上限 2 MiB。依赖文件限于 `package.json`、`composer.json`、`package-lock.json`、`composer.lock`、`yarn.lock` 和 `pnpm-lock.yaml`，单文件上限 8 MiB。按现有策略排除依赖目录、测试、构建产物、隐藏文件和符号链接。清单只保留预定义依据和汇总，不写入源码片段、配置值或绝对路径。读取失败或超限会单独提示。

#### 如何记录核对结果

“适用性”用于选题，“核对进度”由开发人员维护。请在工作副本填写负责人和验证依据，将“待核实”按实际情况改为“已确认风险”“已修复”“验证通过”或“不适用”。重新生成时不继承已填写的状态。

扫描报告的 Markdown、HTML 和 Word 将清单与实际命中分开。JSON 的 `projects[].checklist.items` 为待核对项，`excluded` 记录明确排除项。清单不写入 SARIF 结果，不影响规则数量、风险计数和退出码。重排旧报告时保留原有清单，不读取当前代码。SDK 中 `projectChecklist({type:'pda'})` 仍返回静态模板。

### 新机器安装

需要 Windows x64、Node.js 22.14 或更高版本、64 位 Python 3.11 或更高版本，以及可创建临时 AppContainer 的用户环境。在本工具的独立目录运行，勿将它装到要检查的业务项目中。

```powershell
npm ci --ignore-scripts --no-audit --no-fund
python -I -B scripts/install_engine.py --download
node bin/guard.mjs update
node bin/guard.mjs doctor
```

安装脚本从 PyPI 下载固定的 [Semgrep CE 1.189.0](https://pypi.org/project/semgrep/1.189.0/) Windows 包，先核验整包 SHA-256，再校验引擎及 DLL。已有对应的 Windows wheel 时，可将 `--download` 替换为本机 `.whl` 文件路径。Python 路径或工具目录变更后需重新安装引擎。更新规则不会自动升级引擎。暂不支持 Linux Runner。

### 接入代码库

在 `projects.local.json` 中用 `name` 指定报告里的名称，用 `root` 指定本地项目目录。相对路径从配置文件所在文件夹算起。建议为每个项目填写 `type`，可选 PC 前端 `pc`、移动端 `pda`、后端 `backend`、前后端合仓 `fullstack` 和通用项目 `generic`。合仓按编号去重。新增服务只需追加一项，配置文件已被 Git 忽略。

未填 `type` 时按项目名推断。常见的 `frontend`、`mobile`、`backend` 分别对应 PC、PDA、后端。无法判断时按通用项目处理，仍会按代码识别功能。直接用 `scan --root` 时按目录名推断，也可以用 `--type` 为这批目录指定同一类型。使用 `--config` 时请逐项目填写类型。类型只影响核对清单，不影响扫描规则选择。

[示例清单](projects.example.json) 中，订单和账单服务的目录都叫 `api`，分别用 `orders-api` 和 `billing-api` 区分。去掉首尾空格后，名称在同一批内须唯一。每批可列 1 至 100 个项目，更多项目可以分批处理。同一批中尽量避免同时列出父目录和子目录，以免重复计数。

新服务第一次接入时，先在 `report.md` 中核对文件类型、已检查文件数和适用规则数。遇到尚未覆盖的语言或依赖格式，先确认缺口，再决定是否补充通用规则。

首次使用清单时，先复制示例。

```powershell
Copy-Item -LiteralPath .\projects.example.json -Destination .\projects.local.json
```

将示例中的目录改成本机实际路径后，即可使用清单。

```powershell
node bin/guard.mjs scan --config .\projects.local.json
```

临时检查也可以直接用 `--root` 指定一个或多个目录，项目名取各目录的最后一级名称。默认输出到工具目录下的 `reports/<日期>-<随机后缀>/`。可用 `--out` 指定本地父目录。不要放到自动同步或对外公开的位置。检查不会执行目标项目代码、安装项目依赖、提交改动或访问线上接口。

### 按 PHP 框架核对规则

0.3.1 可以用一个本地 `composer.lock` 核对 PHP 安全规则的适用条件。以下命令只读取指定的依赖清单和本机规则资料，不遍历业务目录，不启动 Semgrep、Composer 或项目脚本。

```powershell
node bin/guard.mjs coverage --security-only --composer ".\service\composer.lock"
```

将路径换成对应服务的锁文件。只解析不超过 8 MiB 的 UTF-8 JSON，按 `packages` 统计生产依赖，忽略 `packages-dev`、下载地址和仓库配置。报告只列出预先指定的框架与组件名称和数字版本。指定文件不可用时返回 2，不生成推测结果。

普通源码报告遇到 PHP 文件时也会附上这份统计。项目内只有一份可用锁文件、且所有候选 PHP 文件都在它所在的目录树下时才关联依赖。多服务仓库可以逐个传入锁文件核对。缺少依据时框架规则标为待确认。JSON 和 SARIF 的 `coverage.phpScope` 分别给出安全规则总计和其中的 GitHub 补充数量。

例如，生产依赖包含 Slim 4、Slim PSR-7 和独立的 Eloquent，未安装阿里云 PHP OSS SDK 及其他目标框架时，0.7.0 配合上述快照的 67 条 PHP 规则中，有 38 条通用、2 条匹配 Slim 依赖、2 条取决于 Eloquent 写法、25 条未见对应依赖。依赖统计只用来解释适用条件，不会关闭任何规则。

## 结果怎么判断

优先打开同目录的 `report.docx` 看分级汇总，逐条核实时打开 `report.html`。网页默认列出危急和高危记录，点任一级别可以切换列表。输入 `#37` 可直接定位 Word 表中的第 37 条记录。点开一行可查看处理建议和复验方法。支持离线搜索及打印当前筛选结果。

Word 表按项目分节。Trivy 结果按危急、高危、中危、低危、未定级统计，源码规则的错误、警告和提示单独列入复核表。相同组件的多条公告可以合并展示，数量按原始记录计算。Word 文档使用已配置的 Python 环境中的 `python-docx`，不会自动联网安装。缺少该库时仍会生成完整的离线网页。已有的本地 `report.json` 可以通过 `review --input` 重新排版，输出到新目录，原始记录和检查日期不变。

先看检查状态，再看每条规则涉及的文件和代码。源码命中是一条待核实的线索。置信度指代码写法与规则的匹配把握。生产环境是否受影响还取决于实际配置、部署入口、数据来源和权限边界。

| 本地报告 | 用处 |
|---|---|
| `report.docx` | 可编辑的 Word 审查表，首页先列风险分布和危急项，按组件归并依赖公告 |
| `report.html` | 可筛选的单文件离线明细，支持项目筛选、按编号搜索、展开复核建议和打印 |
| `report.md` | 逐项目列出候选文件数、检查异常、命中位置、规则编号、处理建议和验证方式 |
| `report.json` | 结构化结果，含项目名、相对路径、错误码和独立的风险清单 |
| `checklist.md`、`checklist.json`、`checklist.docx` | 用 `checklist` 单独生成的人工核对表，Word 输出取决于本地环境 |
| `report.sarif` | SARIF 2.1.0 格式，供本地编辑器查看。每个项目单独一组，列号使用 UTF-16 |
| `coverage.md` | 由 `coverage` 生成，列出类别、语言、来源和 GitHub 社区目录重合数 |
| `php-scope.md`、`php-scope.json` | 指定 `coverage --composer` 后生成，逐条列出 PHP 安全规则的来源、规则组和适用条件 |
| `review.md` | 随 `coverage` 生成的 OWASP 人工核对表，供单独记录证据 |
| `failure.md`、`failure.json` | 本地规则快照缺失、校验失败或引擎隔离失败时记录中止阶段，未提供的计数均为未知 |

### Trivy 仓库检查

- 在 `report.md` 查看各库的严重、高危数量，再按项目查看文件、依赖的当前版本与可用修复版本、配置编号、疑似凭据位置、建议和复验步骤。没有行号或修复版本时留空。疑似凭据只保留检查编号、级别和位置。
- `report.json` 的 `projects[].trivy` 给出本次实际用到的引擎、漏洞库和配置规则包信息。`report.sarif` 将结果合并到对应项目，规则编号以 `trivy.` 开头。`targets` 是引擎返回的目标条数，不等同于输入文件数。没有相关锁文件时，不能据此断定所有依赖都安全。
- `--security-only` 同样运行 Trivy。严重和高危对应 `error`，中危对应 `warning`。只有锁文件或配置的项目可仅由 Trivy 完成。缺少数据、摘要不符、隔离失败或未完成的检查返回 2，不会临时联网下载。
- Trivy 只读取[允许的文本文件](src/trivy_input.py)，包括 Composer、npm、Yarn、pnpm 等清单和锁文件、源码、Dockerfile、Terraform 和 Kubernetes 配置。单文件上限 8 MiB，合计 256 MiB，最多 5 万文件。排除隐藏项、测试、第三方依赖、生成文件、凭据命名文件、二进制、非 UTF-8、链接、云占位符，以及仓库提供的 Trivy 配置和忽略文件。不检查 Git 历史、压缩包或 JAR，因此不下载 Java 归档索引。

### 如何核对报告范围

1. 看 Git 基准。只读项目根目录下 Git 的本地提交元数据，不调用 Git 命令、钩子或过滤器。分支名和提交号不能证明工作区干净。无版本信息时明确标注，分离 HEAD 单独显示。
2. 看项目适用数。全库规则按当前模式统计，项目适用数按候选文件涉及的语言去重。同一条规则可能覆盖两种语言。语法、框架、规则路径约束和解析结果还会影响实际执行情况。
3. 看文件和排除项。表内文件类型按“已检查 / 候选”显示。排除目录只统计入口、不读取内部文件，未知扩展名归为“其他”。超限、非 UTF-8、二进制、缺少适用规则及未完成检查单列。
4. 看异常。引擎返回的错误和跳过规则逐批计次。检查异常数包含批次状态和本地处理异常，与引擎错误次数的口径不同，不能相加。即使检查文件数量相等，也要看引擎是否有异常。
5. 看类别。每条规则只归入一个主类别，未映射到具体类别的安全规则归为“其他安全类别”。空白或零命中不能证明相关业务安全。

JSON 的 `projects[].revision`、`projects[].coverage` 与 SARIF 的 `runs[].properties.revision`、`runs[].properties.coverage` 对应。历史报告没有这些统计字段，不用当前目录推算当时的执行记录。

默认只生成报告。`--fail-on error` 对错误级命中返回 1，`--fail-on warning` 对警告级和错误级命中返回 1。阈值只适用于已启用的规则，使用 `--security-only` 时质量问题不会触发失败。已完成且未触发所选阈值时返回 0。检查不完整、没有候选文件、目录不可读、安装或参数错误均返回 2。引擎无法隔离时停止执行。

### 实际验证过的例子

| 场景 | 规则判断 | 边界和验证 |
|---|---|---|
| 阿里云 OSS | JS/TS、PHP 和 Go 的部分公共读写调用，JS/TS 的通配跨域来源及显式 HTTP 端点 | 跨域设置不授予写权限。另查对象归属、签名范围、最终访问地址和存储桶策略 |
| 访问控制与 Slim | Express 跨域来源回显且允许带凭据、Spring Security 剩余请求放行、DRF 默认匿名、Slim 返回异常详情和部分通配跨域响应头 | 核对部署配置、最终响应及路由权限。公开接口本身可能符合需求 |
| Android 和 iOS | Java/Kotlin 的部分 WebView 设置及文件共享权限，Swift 的文件保护、TLS 和钥匙串设置 | 需要原生源文件。React Native 的 JS 代码不能代替原生模块检查，未分析 APK 或 IPA |
| 会话保护 | `express-session` 和 `cookie-session` 中明确将 `httpOnly` 或 `secure` 设为 `false` | 区分两种包的参数结构。忽略没有明确取值的调用和无法判断的覆盖。验证代理后的实际 Cookie，检查登录轮换与退出失效 |
| 传输保护 | 使用公开规则检查 PHP cURL 对端证书验证选项 | 核对最终参数和可信 CA，在测试环境分别验证可信与不可信证书 |
| 页面渲染 | React 直接渲染 HTML | 核对来源和上游清洗。用组件测试检查最后的 DOM |
| 日志及存储 | 完整请求头、PHP 请求数据写入日志，移动端会话字段使用通用存储等 | 核实是否已脱敏或加密，合成标记不可出现在最终日志和普通存储中 |
| 常见代码缺陷 | JS/TS 重复条件、相同分支、重复键、空 catch、异步回调等 | 核对调用语义和失败路径。缺陷提示单独标识，不计作已确认安全漏洞 |

将“OSS”按对象存储处理。公共读写权限设置与对象名注入是不同问题。当前不自动判定任意对象名、跨租户访问、上传签名越权或劫持事件。动态构造、二次封装、跨文件调用和运行时策略仍需结合业务测试。对于会话保护，已停用一组可能把框架默认值当成缺失保护的宽泛审计规则，替换为上述显式配置检查。未显式设置 `secure` 也要复核生产环境。

### 检查范围

检查公开规则覆盖的查询构造、网页输出、解释器调用、文件操作、数据解析、网络请求、认证、会话、加密与日志等安全编码问题。对单个项目的覆盖取决于语言、框架和具体写法。CE 规则以单文件分析为主，不能据此证明完整业务流程安全。

- 已接入 JS、TS、PHP、Kotlin、Java、Swift、Python、Go、Ruby、Rust、C#、Bash、Scala、C 和 HTML。各语言规则数差异很大。准确扩展名见 [catalog.mjs](src/catalog.mjs)，未单独解析 Vue 单文件组件、模板嵌入语言或打包后的移动应用。
- 默认排除隐藏目录和文件、链接、依赖、构建产物、常见测试目录、指定生成文件名和疑似凭据文件名。这些文件不计入候选数。检查针对工作目录，也包含符合条件的未跟踪源码，不读 Git 历史。排除逻辑见 [source.mjs](src/source.mjs)。
- 超过 2 MiB、不是有效 UTF-8 的候选文件、引擎漏扫或解析失败会影响结果完整性。检查异常不能按零命中处理。
- 本版只启用 `providers.source`。`providers.server.enabled` 为 `false`，指定 `--scope server` 会被拒绝。未启用主机、端口、API、云端策略、镜像或运行时检查。
- 业务越权、幂等、并发、数据隔离和状态迁移由项目开发人员结合角色及数据归属复核，按需补充单元测试、集成测试或端到端测试。

## 更新和回退

```mermaid
flowchart LR
  A[公开规则包、KEV 和 Trivy 数据] --> B[下载与结构校验]
  B --> C[隔离引擎和正反例验证]
  C -->|通过| D[切换本地快照]
  C -->|失败| E[保留原快照]
  D --> F[Semgrep CE 与 Trivy 离线仓库检查]
  G[指定的本地源码] --> F
  F --> H[本地报告]
```

```powershell
node bin/guard.mjs update
node bin/guard.mjs update --trivy-only
node bin/guard.mjs watch --trivy-only
node bin/guard.mjs watch-status
node bin/guard.mjs stop-watch
node bin/guard.mjs rollback --trivy-only
```

以上是可分别执行的操作。`update` 立即同步 Trivy 和源码规则，两个数据源独立更新和回退，任一更新失败返回 2。加 `--trivy-only` 仅操作 Trivy 漏洞库与配置包。更新命令不接受项目路径或报告输入，也不启动业务扫描。

`watch` 启动后立即检查，默认每 6 小时再次检查，允许用 `--hours` 调整为 1 到 168 个小时。更新失败时保留上次通过验证的版本，到下一周期再试。打开另一个终端运行 `watch-status` 查看结果，`stop-watch` 可请求停止。每个工具目录只允许一个更新进程。退出此进程或注销后，循环停止。

希望在当前 Windows 登录会话后台更新时，可在工具目录用 PowerShell 运行以下命令。启动后使用 `watch-status` 确认 `running`、`hours` 和 `result`。首次同步期间会显示 `updating`。

```powershell
$guard = (Resolve-Path -LiteralPath .\bin\guard.mjs).ProviderPath
Start-Process -FilePath (Get-Command node.exe).Source -ArgumentList ('"' + $guard + '" watch --trivy-only') -WorkingDirectory (Get-Location).ProviderPath -WindowStyle Hidden
```

有计划任务注册权限的 Windows 机器也可以用 `.\scripts\trivy-schedule.ps1 -Action Enable` 注册当前用户的交互式任务。首次在 6 小时后执行，无需保存登录密码。用 `-Action Status` 查看、`-Action Disable` 移除。计划任务只执行 `update --trivy-only`，需要用户已登录。与常驻进程二选一，回退前先停用自动更新。

### Trivy 数据来源与隔离

首次安装从 [Trivy 0.77.0 官方发行页](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) 下载固定的 Windows x64 ZIP，分别校验[压缩包和二进制文件摘要](src/trivy-pin.json)。首次和定期更新从官方默认镜像源 `mirror.gcr.io/aquasec` 读取 [trivy-db:2 和 trivy-checks:2](https://trivy.dev/docs/latest/configuration/db/)，校验 OCI 清单、数据层大小、类型、SHA-256 和结构。仅在隔离自检通过后切换本地版本。保留当前、上一个版本和近期使用的归档。摘要用于检测内容变化，不等于发布者签名。

漏洞库从发布日期起跨过两个自然日即在报告提示过期。离线时仍使用已校验的旧数据。配置规则单独标注日期，凭据内置规则随固定引擎升级。引擎不会自动跟随最新版。已知依赖公告和源码规则计数相互独立。

运行检查时仅使用本地缓存。原生引擎启动前验证 Windows AppContainer 令牌及零网络能力。Trivy 关闭数据库、配置、VEX、版本检查、遥测和在线依赖查询，只访问准备好的本地输入副本。未设置非隔离回退。详见 [Trivy 网络依赖说明](https://trivy.dev/docs/latest/guide/advanced/air-gap/)。

更新访问 [Semgrep Registry](https://semgrep.dev/registry) 的 `default`、`security-audit`、`owasp-top-ten`、`php`、`javascript`、`typescript`、`react` 七个包和 [CISA KEV](https://github.com/cisagov/kev-data) 公开目录。首次安装缺少社区归档时仅从 GitHub 的 codeload.github.com 读取[固定提交](https://github.com/semgrep/semgrep-rules/tree/bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3)。后续更新重新校验缓存、与当次 Registry 数据比对，并复测样例。固定归档不跟随上游分支自动变化。运行检查、看报告和回退都不请求网络。不会将项目、命中或凭据发给更新源。KEV 仅用于已公开利用记录的优先级排序。

快照按 SHA-256 保存，校验规则数量、关键语言、目录回退和合成样例。校验和用于检测内容变化，不等同于发布者签名。更新失败后保留原版本。已有两个不同的可用快照时，用 `node bin/guard.mjs rollback` 重新验证并切回上一版。回退前先停止 `watch`，以免被下一次同步切回。规则缓存和本地报告均不随 Git 分发。

MobSF 规则子集和团队规则随 Source Guard 版本发布，`update` 和 `rollback` 不改变它们。详见 [MobSF 上游版本、许可和变更记录](vendor/mobsfscan/NOTICE.md)。每次切换源码快照前检查匹配条件和正反样例，出现重复或非预期命中时保留原快照。

### 离线核对 GitHub 目录

`coverage` 使用固定编号索引核对差异，并从有效快照读取通过验证的规则和隔离记录。PHP 表列出每条候选的正反例、置信度和状态。每次更新保留现有 Registry 规则优先级和停用列表。仅在匹配条件、语言范围、路径、版本和选项都一致时合并不同编号的规则。不会加载外部脚本或运行样例代码。

归档只在本地 `.local` 保存，校验 SHA-256 后在内存中读取。上游规则保留原始匹配条件和许可，补全编号的修改已注明。快照的 `community` 保存来源、样例统计及补充编号。报告的 `ruleset.community` 只保留来源和汇总，不导出规则内容。损坏归档会中止更新，不影响已通过验证的离线快照。回退到 0.2.0 的旧快照后，补充统计为空，规则数量也会恢复。测试补充包需要新版快照和对应本地归档。

维护者工具 `scripts/build_rule_index.py` 和更新器共用归档版本与摘要。OWASP 清单可用 `node docs/verify-owasp.mjs` 校验版本对应的条款编号和等级。

### 离线汇总已有报告

支持 Psalm JSON、PHPCS JSON 和包含内嵌结果的 SARIF 2.1.0。每次读取一份不超过 64 MiB 的本地 UTF-8 文件。示例只读取已有报告。

```powershell
node bin/guard.mjs summarize --input .\reports\existing.sarif --out .\reports
```

生成 `summary.md` 和 `summary.json`，只保留计数、格式及执行状态，不输出路径、源码、外部消息和规则原文。不会运行外部工具、打开报告引用的文件或访问网络。外部结果可能包含质量检查或重复记录，单独统计。缺失执行状态会标注未核实，执行不完整会输出汇总并返回 2，格式错误会直接返回 2。成功汇总返回 0，不代表外部检查通过。

### 复用 Trivy 的结果

```powershell
node bin/guard.mjs prioritize --input .\reports\trivy.json
```

接受本地 UTF-8 Trivy JSON，或有“公告或规则”和“级别”两列的 CSV。`priorities.json` 按 CVE 去重，优先列出 KEV 收录的编号，再按严重程度排序。仅保留编号、级别、目录标记和公告日期字段。无 CVE 编号的公告不参与排名。KEV 收录不能证明当前项目已经受到攻击。

## 开发与验证

```js
import { scan, exitStatus, renderMarkdown } from './src/index.mjs'

const result = scan([{ name: 'example', root: '../example' }])
const report = renderMarkdown(result)
process.exitCode = exitStatus(result, 'never')
```

```powershell
npm test
python -I -B test/trivy_input_test.py
python -I -B test/trivy_bridge_test.py
python -I -B test/review_checklist_test.py
npm run test:offline
```

单元测试只使用临时数据和模拟输入。`npm run test:offline` 验证离线功能识别、清单独立生成、项目隔离和报告脱敏，并用本地引擎检查三个合成项目，核对中文定位、阈值和 Trivy 结果整理。新增规则需保留应命中、正常和容易混淆的样例，涉及既有规则变化时应复核 [fixture.mjs](src/fixture.mjs) 的期望结果。避免仅为了通过测试而放宽判断。

Node 在本地读取所选源码，并用 TypeScript 解析 JS/TS。Python 桥接程序把当前批次复制到临时工作目录，验证 CE 文件摘要，在无网络能力的 Windows AppContainer 中运行原生引擎，结束后清理。报告保留项目名、文件相对路径及位置，不写入匹配源码、凭据值和原始诊断。请使用受信任的本地磁盘，并限制对工具目录、临时目录和报告的访问。

### 复用依据

- 公开规则来自 [Semgrep 规则库](https://github.com/semgrep/semgrep-rules) 对应的 Registry 包，核对了 [Express Cookie 规则](https://github.com/semgrep/semgrep-rules/blob/develop/javascript/express/security/audit/express-cookie-settings.yaml) 和 [PHP cURL 规则](https://github.com/semgrep/semgrep-rules/blob/develop/php/lang/security/curl-ssl-verifypeer-off.yaml)。本工具用于内部检查，第三方规则受 [Semgrep Rules License](https://semgrep.dev/legal/rules-license/) 约束，不将规则缓存分发或作为对外服务提供。
- 会话配置依据 [express-session](https://github.com/expressjs/session)、[cookie-session](https://github.com/expressjs/cookie-session) 和 [OWASP 会话管理指南](https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Session_Management_Cheat_Sheet.md)。
- 对象存储依据 [ali-oss SDK](https://github.com/ali-sdk/ali-oss)、[Object ACL](https://www.alibabacloud.com/help/zh/oss/developer-reference/manage-object-acls-3) 和 [Bucket ACL](https://www.alibabacloud.com/help/zh/oss/user-guide/oss-bucket-acl)。
