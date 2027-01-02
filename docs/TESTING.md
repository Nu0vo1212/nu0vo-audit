# 测试说明与覆盖情况

运行方式（运行时零依赖；类型检查与构建需要 `npm install` 安装 typescript / @types/node）：

```powershell
npm run typecheck   # tsc --noEmit
npm test            # node --test
npm run build       # 编译到 dist/
```

本次结果：**类型检查 0 错误 168 项测试 0 失败**（Windows 11 + Node 22.23.2：163 通过 5 项 POSIX 专属跳过；Linux 无 `pwsh` 时回退 `/bin/sh` 由 CI 用 `NU0VO_COMMAND_SHELL=sh` 再跑一遍）

另用真实 OpenAI 兼容端点（`deepseek-v4.1-flash`）跑过一次完整流程：扫描 → 复核 → 4 次写入申请 → 主模型批准 → 应用 4 个发现全部 `fix-applied` 最终文件同时保留 4 个修复（见下文"真实端点验证"）

## 安装验证（人工执行 不在 `node --test` 内）

`npm pack` → 临时目录 `npm install <tarball>` → 验证：

- `nu0vo-audit-mcp` bin 可执行（.cmd shim） `initialize` 握手返回正确 serverInfo
- `tools/list` 返回 15 个工具 含 `revalidate` / `export_report` / `cancel_audit` / `list_decisions` / `decide_fix` / `escalate_fix`
- `get_skill` 从安装目录读取 `SKILL.md`（与仓库 SKILL.md 同长 `isError: false`）
- `import { startAudit, FakeProvider, fileHash } from 'nu0vo-audit'` 可导入
- 用安装后的包跑完整假模型审计：批准写入后文件被修改 报告 `completed`

> 注意：Node 的类型剥离不作用于 `node_modules` 直接发布 `.ts` 源码安装后会报 `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING` 因此 npm 包入口指向 `dist/*.js` `prepack` 自动构建

## 真实端点验证（人工执行 不在 `node --test` 内）

```powershell
$env:NU0VO_BASE = '<openai-compatible-base-url>'
$env:NU0VO_KEY  = '<key>'
node examples/real-audit.ts
```

- 第一次真实运行暴露了一个并发缺陷：同一文件上的多个 fixer 各自基于旧内容生成整文件内容 后应用的写入覆盖了前面的修复
- 已修复：同一文件的 fixer 串行化（按文件加锁） 并且 `request_write_file` 校验"fixer 读到的文件哈希"是否仍是当前哈希 变了就拒绝并要求重读
- 修复后重跑：diff 呈增量叠加 最终 `app.ts` 同时包含 SQL 参数化、eval 移除、XSS 转义三处修复 `util.ts` 的硬编码密钥改为读环境变量
- 该次运行 token 用量：input 36224 / output 4911 / cachedInput 16228

### 实库运行：Nu0vo1212/Rust-Frp

- 范围 `**/*.rs`（排除 `**/tests/**`、`fuzz/**`、`target/**`），枚举 115 个文件 审到 82 个
- 模型 `deepseek-v4.1-flash`（openai-compat 聚合端点），并发 14，`maxStepsPerAgent=30`，`userDecisionLines=40`，`tokenBudget=0`
- 结果：177 条发现（high 12 / medium 58 / low 92 / info 15），4 次审批写入 2 个文件 4 行，8 条超阈值提案进决策队列，40 个文件因步数上限（33）与 `fetch failed`（9）记 skipped
- 真实触发到的路径：`resume` 复用 68 个文件、`file_chunked` 4 次、`fixer_window` 1 次、`patch_proposed` 4 次、`user_decision_requested` 8 次、`redaction` 357 次
- 该次运行抓到并修掉一个脱敏还原 bug（同一 token 类型多规则入队顺序与文本顺序不一致）和 Rust 类型注解误报（`pub token: String,`） 修复见 commit `3fa3a92`
- token 用量：input 54,074,425 / output 1,987,158 / cachedInput 49,375,232（约 17 分钟）

### A/B：scan 模式 vs full 模式（Rust-Frp 干净副本 aud_pine5y4k）

- full（默认）：82 个文件 / 17.3 分钟 / 23.7 次模型调用每文件 / 177 条发现
- scan（auditMode: 'scan'）：126 个文件 / 4.4 分钟 / 1.06 次调用每文件 / 219 条发现（仅 scout 级 未经复核）
- 结论：scan 约 6 倍文件吞吐 1 次调用每文件 适合先覆盖全仓 再由 full 对命中模块深审
- 该轮唯一一次失败是端点配额用尽（502 包着上游 429 提示 2027-01-02 22:11 重置）不是工具问题

### 实库数据：OWASP BenchmarkJava（精准率与效率）

对照 `expectedresults-1.2.csv`（2740 用例 1415 真漏洞 / 1325 安全样本） v5 基线（scan 无判据无复核） vs v6（严重级别与置信度判据 + 并发复核）：

| 指标 | v5 基线 | v6 scan | v6 复核后 confirmed |
|---|---|---|---|
| high+critical 精确率 | 83.4% | 84.8% | **94.4%** |
| high+critical 召回 | 52.7% | **80.8%** | 74.4% |
| high+critical 误报率 | 16.7% | 15.5% | **4.8%** |
| 全量精确率 | 75.7% | 70.5% | 78.8% |
| 全量召回 | 94.4% | **98.5%** | 89.7% |

效率：

- 全仓 scan：2767 个 `.java` 文件 12.4 分钟（glm-5.3-flash 并发 16） 1.06 次调用每文件 约 223 文件每分
- 复核并发化：1792 文件约 8 分钟（并发 32） 对比原先串行 2-3 小时 约 15-20 倍提速
- Rust-Frp 上 scan 对比 full：4.7 → 28.6 文件每分 约 6 倍文件吞吐 1.06 次调用每文件（full 为 23.7）

## 测试文件与覆盖点

| 文件 | 覆盖内容 |
|---|---|
| `tests/path-escape.test.ts` | `../` 越界、绝对路径越界、符号链接越界；`read_file` / `search` / `request_write_file` / `request_run_command` 的越界拒绝且不入队；`.env` 受保护文件拒绝；`search` 不泄露受保护文件 |
| `tests/approval.test.ts` | 内容哈希不符拒绝且保持 pending；哈希匹配后应用写入；目标文件被改后批准作废（stale）且不覆盖；超时按拒绝处理（expired）；reject；run_command 仅在批准后以原文执行；批准后执行时间超过审批超时（50ms）仍记为 applied、不出现 approval_expired；日志包含申请/决定/写入事件 |
| `tests/audit-stale-timeout.test.ts` | 审计级别的过期批准与超时：批准作废、finding 标记 `fix-rejected`、文件不变、审计正常完成 |
| `tests/redaction.test.ts` | `.env`/私钥/`id_rsa`/`.ssh`/`.npmrc` 被拦截；OpenAI/Anthropic/AWS/GitHub/Slack token、PEM 私钥、Bearer、密码赋值被遮盖；审计时模型请求与日志均不含原始密钥 |
| `tests/budget-cache.test.ts` | token 预算耗尽后剩余文件进入 `skipped(budget)` 并在报告列出；二次审计命中缓存（0 次模型调用）；改动 `b.ts` 后仅重查 `b.ts` 及其反向依赖 `a.ts` |
| `tests/revert.test.ts` | 撤销已应用修改恢复原内容；应用后文件再被改则 `revert` 返回 `conflict`；未知审批返回 `not_applied` |
| `tests/e2e-fake.test.ts` | 完整流程：扫描 → 复核 → 申请写入 → 主模型批准 → 应用 → 报告；子模型工具列表不含 approve/reject；一个子模型等待审批时另一个继续（两个 fixer 同时挂起 批准一个另一个仍 pending） |
| `tests/fixer-serialization.test.ts` | 同一文件多个 fixer 串行：同一时刻只有一个 pending；第二个 fixer 基于第一个修复后的内容；文件在 fixer 读取后被改则拒绝提交 |
| `tests/lifecycle.test.ts` | 计时器未触发时过期批准也被拒绝（`expired` 不应用）；`cancel()` 拒绝待审批、审计以 `cancelled` 结束、文件不被修改；`revert` 后 finding 状态回到 `open` |
| `tests/mcp-flow.test.ts` | MCP `initialize`、`tools/list`；`start_audit` → `list_pending` → `approve` → `get_status` → `get_findings` → `get_report` → `revert` → `get_skill`；MCP `reject` 流程 |
| `tests/stdio-mcp.test.ts` | 真实子进程 + stdio JSON-RPC：初始化、工具列表、`get_skill`、未知方法返回 -32601 |
| `tests/backoff.test.ts` | 限流 429 指数退避重试后成功；超过重试次数抛错；非限流错误不重试；信号量并发上限 |
| `tests/providers.test.ts` | 本地 HTTP mock 验证 OpenAI 兼容与 Anthropic 适配器的请求映射（messages/tools/tool_result/cache_control）与响应解析（tool_calls/tool_use/usage）；429 → RateLimitError（含 retry-after）；400 → ProviderError |
| `tests/command.test.ts` | 真实 pwsh 7 执行：非零退出码与 stderr、多行输出顺序、输出超 64KB 时保头 32KB + 保尾 32KB 并插入 `… N bytes omitted …`、长输出尾部（失败标记行）仍保留、小输出不误标、超时杀进程、超时后子进程仍持有管道时不挂起（1.5s 宽限兜底）、cwd 生效、`scrubEnv` 剔除密钥环境变量且保留普通变量、`scrubEnv=false` 保留、退出码记录到日志 | 完整输出落盘 `<root>/.nu0vo/commands/<id>.stdout.log` 与 `.stderr.log`、省略标记带上路径、`maxCommandOutputBytes` 可调、`Applier` 把日志路径带进 outcome；未安装 `pwsh` 的 POSIX 主机回退 `/bin/sh -c`：`commandShell()` 判定与 `NU0VO_COMMAND_SHELL` 强制、退出码与 stderr、头部 + 尾部截断并整份落盘、超时杀进程组、cwd、`Applier` 全链路（PowerShell 语法用例在只有 `sh` 的主机自动跳过） |
| `tests/self-audit-fixes.test.ts` | 自审修复的回归：悬空符号链接逃逸被拒、仓内符号链接不能绕过 `isDenied`、未加引号的 assignment 脱敏、`*.env`/`.aws/credentials` 等拒绝项、`readAll` 跳过损坏行、`Backoff` 已 abort 立即停止、`Applier` 不写入经符号链接指向的受保护文件 |
| `tests/low-fixes.test.ts` | low 修复回归：日志保留字段不可被调用方覆盖、退避等待不超过 `maxMs`、无 END 标记的 PEM 块被遮盖、Stripe/JWT/npm/GCP/GitLab token 被遮盖、provider 配置校验（baseUrl/apiKeyEnv/header 换行）、`relativeInRoot` 拒绝符号链接逃逸 |
| `tests/finding-id.test.ts` | 稳定 finding ID：与行号/严重级别/状态/路径写法无关；同标题稳定去重；不同文件、不同标题、不同 projectId 得到不同 ID |
| `tests/state-resume.test.ts` | 每文件记录与只追加历史（二次运行 history 增长）、运行记录；`resume` 复用 reviewed 记录（0 次模型调用、同 ID、无 cached skip）；文件改动后重新扫描；中断后续跑只补未完成文件 |
| `tests/diff-scope.test.ts` | `working` 范围（已改 + 未跟踪）、`ref` 范围（相对 `HEAD~1`）；非 git 目录与坏 ref 抛 `ScopeError` 审计以 `failed` 结束并带原因 |
| `tests/revalidate.test.ts` | 复核三态：`confirmed` / `fixed`（文件已变且不再报）/ `false-positive`；结论写入 finding 与文件记录；按 finding id 对齐（改标题但回传 id 仍确认；同类同行号不同标题不再误配）；重复复核读缓存（`cached` 计数、0 次模型调用） 文件改动后缓存失效；审计进行中拒绝复核 |
| `tests/report-export.test.ts` | Markdown/JSON 导出到 `.nu0vo/reports`；`contextFile` 以带 nonce 的围栏进 user 消息、不进 system 提示词；内容伪造围栏被拆；项目外路径照读；缺失或超限直接报错；模型伪造的越界 `file` 回落到被扫文件 |
| `tests/mcp-v2.test.ts` | MCP 暴露 `revalidate` / `export_report`；`scope` 参数校验报错；`get_report(format=markdown)`、`export_report`、`revalidate` 全链路 |
| `tests/user-decision.test.ts` | 大改动门禁：超过 `userDecisionLines` 的提案变成决策（问题 / 改动大小 / 改动内容 / 改动原因）而不是审批 文件不动、finding 记 `needs-user`；`apply` 经正常审批路径写入、`skip` 不动文件、`custom` 带用户原话重跑 fixer 并直接写入小改动、空 note 被拒；`escalateApproval` 把待审批转成决策；阈值内小改动仍走审批队列；MCP `list_decisions` / `decide_fix` / `escalate_fix` 全链路 |
| `tests/fixes-2027.test.ts` | 实库运行暴露的 5 个修复：同一 finding 重复提案只生成一条决策；fixer 在普通模式下也拿到 `request_patch_file` 并被要求优先用；已覆盖文件不再同时记 skipped；步数上限时再要一次最终答复（`loop_finalize`）；`NetworkError` 进 `Backoff` 重试（`fetch failed` 不再直接丢文件） |
| `tests/scan-mode.test.ts` | `auditMode: 'scan'` 只跑 scout 一遍（无 reviewer、无 fixer、无审批）；默认仍是 full；scan 的 scout 拿到空工具表且提示词声明无工具；工具预算耗尽后模型调用不再带工具；同一 agent 内重复工具调用被短路（`tool_repeat`） |
| `tests/quality-2027.test.ts` | 上游参数拒绝的识别（`isUpstreamRejection`）；主模型被拒后同请求换 `fallback` 模型并记 `model_fallback`；scout / reviewer 提示词带严重级别与置信度判据（v6）；Markdown 报告输出 Confidence tiers 表 |
| `tests/large-file.test.ts` | 180k 字符文件按行分段审计：多段请求、`part i/n, lines A-B` 标签、finding 行号换算回绝对行号、日志记 `file_chunked`、不再出现截断提示；超过提示窗口的文件走窗口补丁修复（窗口提示含绝对行号与 `FILE WINDOW`、只提供 `request_patch_file`、补丁拼回整文件且 diff 只覆盖改动行、日志记 `fixer_window`）；`get_findings` 分页；`openVerified` 读取并拒绝越界链接；`fake` provider 关闭 / 限制请求保留；默认预算 1,000,000 | 512KB–4MiB 之间的文件不再被跳过、120k 字符单行被切片且行号仍指向同一行 |
| `tests/atomic-write.test.ts` | `writeVerifiedSync` 原子替换且不留临时文件；哈希不符 / 文件凭空出现即 `StaleWriteError`；根内符号链接写穿、越界链接拒绝；`removeVerifiedSync` 哈希不符不删；`Applier` 的 apply 与 revert 走原子路径；5000 行文件单行改动仍是一行 diff |
| `tests/context-redaction.test.ts` | 高熵串被遮盖（24+ 字符 / 4.4 bit / 三类字符）、普通代码与十六进制摘要保持可读；跨文件上下文列出导出符号、依赖及其导出名、导入者调用点；scout 提示带 `CROSS-FILE CONTEXT`；`request_patch_file` 校验行号范围 / 无变化 / 受保护文件 补丁拼回整文件（含插入语义） |
| `tests/http-mcp.test.ts` | HTTP 传输：`POST /mcp` JSON-RPC、批量数组、通知 202、Bearer 鉴权 401、坏 JSON 400、`/health` 免鉴权；`GET /mcp` SSE 流首帧；请求体超限 413、在途超限 429 + `-32000`、未知路由 404 |
| `tests/continuity.test.ts` | 换模型后 `resume` 仍复用（0 次模型调用、历史带 `resumed` 备注、原模型保留）；history 写 120 条读回仍 120 条；无 git 时 `working` 对比最新快照、`ref` 接受快照 id、无快照覆盖全部、未知 ref 明确失败 |

## 自审记录（人工执行 不在 `node --test` 内）

用工具审查自身（`node examples/self-audit.ts` 真实端点 `deepseek-v4.1-flash` 范围 `packages/**/*.ts` 写文件自动批准、命令拒绝）：

- 结果：**23 个发现 11 次写入申请全部应用 0 skipped**；token input 2,048,621 / output 268,508 / cached 1,508,736
- 修复的高危/中危：
  - 悬空符号链接绕过 `resolveInRoot`（`path.ts`）
  - 仓内符号链接绕过 `isDenied` 保护列表（`redact.ts` + `registry.ts` 传 `root`）
  - `safeRealpath` 失败时降级为词法检查（fail-open）
  - glob `**/` 生成嵌套可空量词（ReDoS）
  - 脱敏只匹配带引号的赋值 漏掉 `.env`/YAML 未加引号写法
  - `DEFAULT_DENY` 缺 `*.env`、`.aws/credentials`、`*.p8`、`service-account*.json`
  - 日志写入失败与损坏行被静默吞掉
  - `Backoff` 不感知 abort 退避期间占着并发信号量
- 其余 low 已人工修复：MCP stdin 行缓冲 4MB 上限与 in-flight 64 上限、内部错误改为通用消息（详情写 stderr）、日志字段不可被调用方覆盖与 0700/0600 权限、`Retry-After` jitter 计入 `maxMs`、无 END 标记的 PEM 仍遮盖、`GLOB_CACHE` 500 条上限、补齐 Stripe/JWT/npm/GCP/GitLab/Azure 规则、`relativeInRoot` 加 realpath 校验、provider 配置校验（baseUrl/apiKeyEnv/header 换行）
- 取舍后未修（保留说明）：`fake` provider 在内存中保留全部请求（测试断言依赖 属测试专用）；`resolveInRoot` 返回词法路径后再做 fs 操作的 TOCTOU 窗口（彻底修复需改 API 返回 realpath 或 fd-based 操作 影响所有调用方）
- 修复已应用到仓库并补了 7 项回归测试（`tests/self-audit-fixes.test.ts`）；另补了 `apply.ts` 中 `isDenied` 未传 `root` 的遗漏
