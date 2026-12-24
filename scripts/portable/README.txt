Source Guard 离线安全检查工具

一、主动检查
完整解压 Windows 便携包，先编辑同目录下的 active.local.json（首次运行若不存在会自动从 active.example.json 复制），在 projects 数组中填入待检查的本地项目目录（1 至 100 项，每项填写 root，可选 name、type、features），然后双击“主动检查.cmd”。

示例 active.local.json：
{
  "projects": [
    { "name": "frontend-app", "type": "pc", "root": "D:\\work\\audit\\frontend-app" },
    { "name": "backend-app", "type": "backend", "root": "D:\\work\\audit\\backend-app" }
  ]
}

在完整版 Source Guard 安装目录中运行时，主动检查会实时执行专项配置核对并调用 Semgrep CE + Trivy 双引擎离线扫描，完成后在 reports 子目录生成 defense.html、defense.json 和交互筛选版 review.html，并自动打开中文汇总页，不汇总历史报告。
若仅解压独立便携包（未安装 Semgrep CE / Trivy 引擎），请使用 review.cmd --active --config-only 进行专项配置核对；未加 --config-only 时报告会明确提示缺少离线检查模块，不会将未检查项判为通过。
没有适用专项配置的仓库会标明“无适用项”。请勿把个人清单或报告打包分享。
计划任务调用 review.cmd --active 即可执行同一检查，不自动打开页面。可以用 --config 指定其他项目清单。
所有项目默认独立检查。需要全链路分析时，运行 review.cmd --active --full-chain 或 ./review.sh --active --config-only --full-chain。至少需要两个可读取的项目，开关仅在本次运行生效。

按需手动审查
单独审查其他材料时，在 Chrome 或 Edge 打开 Source-Guard.html，展开手动审查。
先在本机选择一个项目目录，如 docker-compose。需要时单独导入脱敏访问日志。
点击“开始手动审查”即可核对现有配置。第一次不用选基准，也不用准备日志。
按需保存 HTML、JSON 或打印为 PDF。
浏览器对目录选择可能提示“上传”。处理在本地进行，页面禁用网络连接。
只选本地磁盘。报告和基准含相对文件名，请保存在项目外的授权目录。

二、先看配置内容
即使配置从未改过，也会按以下发布要求核对。同一份声明每次都会检查。
DC-01 至 DC-03　核对容器特权设置、全部 Linux 能力、显式关闭隔离或提权限制的声明。
DC-04 至 DC-07　复核宿主命名空间共享、根用户、关闭日志驱动、未声明版本或使用 latest。
DC-08　遇到继承、合并或无法独立检查的编排声明，提示补充最终配置。
DF-01　核对 Dockerfile 中外部基础镜像的版本或摘要，变量和复杂写法保留为待确认。
SD-01、SD-02　核对 systemd 服务运行身份及 NoNewPrivileges 声明，不推断主机实际值。
WM-01 至 WM-03　核对生产调试开关、全局分发入口和主分发防护组件的登记顺序。
WM-04 至 WM-07　核对已登记组件的 IP 防护与流量控制开关、容量和速率，以及登录保护开关。
主分发约定 IpBan、LeakyBucket、Throttle 在 Dispatch 前各登记一次。轻量分发单独检查
DispatchLite，不套用主分发约定。替代实现、合理例外以及运行时生效情况由项目负责人核实。
出现“配置问题”先核实该模板是否用于生产。“人工复核”需要确认设计和例外审批。
“证据不足”包含环境变量、表达式和需要外部材料确认的设置。手动审查中，未提供的可选材料单列。
数字按配置声明计数，不能据此推断线上服务数量。未出现的规则没有可统计的适用项。
报告只保留相对文件名、可定位的行号和固定说明，不输出配置原文、环境变量值或日志正文。

三、按需核对文件变化
1. 从经审核的干净副本另存 candidate.json。确认分支、提交、文件清单和发布单。
2. 经负责人确认后，独立保管为 approved.json，限制对基准的写入，不和待审仓库一起更新。
3. 再次审查时选择同一范围的项目和 approved.json。审查新增、删除和内容变化。
4. 核实变更原因和审批后才可替换基准。工具不执行脚本，不自动放行、修复或封禁。
摘要为文件原始字节 SHA-256。换行、格式化或构建版本差异也会产生变化。
未列入的文件不会比较。文件变更需要人复核，无法直接证明入侵或发现全部异常。

四、在 Windows x64 定时复核
直接运行包内 review.cmd，不需要系统安装 Node。示例中的路径请换成本机路径。
以下示例只生成审查报告，不写候选清单。请在解压目录下的 PowerShell 中执行。

.\review.cmd --root "D:\Review\snapshot" --out "D:\Review\reports" --report-only

如需提取候选基准，去掉 --report-only。已有批准的清单时可以运行以下命令。

.\review.cmd --root "D:\Review\snapshot" --baseline "D:\Review\approved.json" --out "D:\Review\reports"

可选参数 --input 指向一份 JSON Lines 日志。也可仅使用 --input，不传 --root 和 --baseline。
其他系统已装 Node.js 22.14 或更高版本时，使用 node defense.cjs 加相同参数。
如需定时审查，在已有任务调度器中调用包内 node.exe，将 defense.cjs 的绝对路径作为第一个参数，
其后为上述 --root、--baseline 和 --out。请使用本地普通账号和绝对路径，任务无需服务器权限。
只检查执行时本机已有的快照，不更新 Git、不更新基准、不常驻、不自动创建任务或发送消息。
每次新建报告子目录。退出码 0 表示本次核对没有待审记录，仍可能缺证据。
退出码 1 表示有待审事项，2 表示输入错误、检查未完成或双引擎证据不齐。带 --open 时，无法生成或打开报告返回 3。
报告只在本地保存，使用者按需清理。无输入或参数错误时不会创建空白成功报告。

五、材料范围
关键文件包括 Caddyfile、nginx.conf、Compose YAML、特定 Collector 配置、Dockerfile、
.github/workflows 下的 YAML、config 或 configLite 下的路由和中间件等配置、常用依赖声明与锁文件、采集及安装脚本和系统服务文件。
编排检查仅看 YAML 中明确声明的值。采集管道核对限同目录 ./ 文件形式的 Collector 挂载。
分发检查只解析 config 或 configLite 下的静态 PHP 返回数组，不执行 PHP、读取 .env 或解析跨文件引用。
app.php、loginSecurity.php 仅在有相关分发配置的目录加入审查。旧基准缺少这两类文件时提示范围变化。
不展开变量、不对配置覆盖顺序作推断，不根据单份模板判断是否已部署。
其他关键文件仅做摘要对比，不分析业务权限、漏洞或运行时状态。没有日志管道证据不代表线上没有采集。
日志仅支持每行一个 JSON 对象，status 为 100 至 599 的整数。可以只提供 {"status":200}。
应使用同一入口、同一业务范围的脱敏样本。至少 100 行有效记录时，按整份文件统计
401/403 合计、429、5xx 的占比，分别达到 20%、5%、5% 时提示复核。参考值不是攻击定论。
编排、采集 YAML、Dockerfile、systemd 服务单元和分发配置的解析上限为 1 MiB。每个关键文件及基准不超过 8 MiB，最多 2000 个关键文件合计 128 MiB，单份日志最多 32 MiB 及 50 万行。
文件链接、网络目录、二进制日志或超限输入不在支持范围内。浏览器只核对文件选择器交付的文件。
浏览器版和脚本版使用相同审查逻辑。此包不含完整版的 Semgrep、Trivy、漏洞库及团队数据。
