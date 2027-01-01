# 测试说明与覆盖情况

运行方式（运行时零依赖；类型检查与构建需要 `npm install` 安装 typescript / @types/node）：

```powershell
npm run typecheck   # tsc --noEmit
npm test            # node --test
npm run build       # 编译到 dist/
```

本次结果：**类型检查 0 错误，89 项测试通过，0 失败**（Windows 11 + Node 24.19.0）。

另用真实 OpenAI 兼容端点（`deepseek-v4.1-flash`）跑过一次完整流程：扫描 → 复核 → 4 次写入申请 → 主模型批准 → 应用，4 个发现全部 `fix-applied`，最终文件同时保留 4 个修复（见下文"真实端点验证"）。

## 安装验证（人工执行，不在 `node --test` 内）

`npm pack` → 临时目录 `npm install <tarball>` → 验证：

- `nu0vo-audit-mcp` bin 可执行（.cmd shim），`initialize` 握手返回正确 serverInfo
- `tools/list` 返回 12 个工具，含 `revalidate` / `export_report` / `cancel_audit`
- `get_skill` 从安装目录读取 `SKILL.md`（2408 字符，`isError: false`）
- `import { startAudit, FakeProvider, fileHash } from 'nu0vo-audit'` 可导入
- 用安装后的包跑完整假模型审计：批准写入后文件被修改，报告 `completed`

> 注意：Node 的类型剥离不作用于 `node_modules`，直接发布 `.ts` 源码安装后会报 `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`。因此 npm 包入口指向 `dist/*.js`，`prepack` 自动构建。

## 真实端点验证（人工执行，不在 `node --test` 内）

```powershell
$env:NU0VO_BASE = '<openai-compatible-base-url>'
$env:NU0VO_KEY  = '<key>'
node examples/real-audit.ts
```

- 第一次真实运行暴露了一个并发缺陷：同一文件上的多个 fixer 各自基于旧内容生成整文件内容，后应用的写入覆盖了前面的修复。
- 已修复：同一文件的 fixer 串行化（按文件加锁），并且 `request_write_file` 校验"fixer 读到的文件哈希"是否仍是当前哈希，变了就拒绝并要求重读。
- 修复后重跑：diff 呈增量叠加，最终 `app.ts` 同时包含 SQL 参数化、eval 移除、XSS 转义三处修复，`util.ts` 的硬编码密钥改为读环境变量。
- 该次运行 token 用量：input 36224 / output 4911 / cachedInput 16128。

## 测试文件与覆盖点

| 文件 | 覆盖内容 |
|---|---|
| `tests/path-escape.test.ts` | `../` 越界、绝对路径越界、符号链接越界；`read_file` / `search` / `request_write_file` / `request_run_command` 的越界拒绝且不入队；`.env` 受保护文件拒绝；`search` 不泄露受保护文件 |
| `tests/approval.test.ts` | 内容哈希不符拒绝且保持 pending；哈希匹配后应用写入；目标文件被改后批准作废（stale）且不覆盖；超时按拒绝处理（expired）；reject；run_command 仅在批准后以原文执行；日志包含申请/决定/写入事件 |
| `tests/audit-stale-timeout.test.ts` | 审计级别的过期批准与超时：批准作废、finding 标记 `fix-rejected`、文件不变、审计正常完成 |
| `tests/redaction.test.ts` | `.env`/私钥/`id_rsa`/`.ssh`/`.npmrc` 被拦截；OpenAI/Anthropic/AWS/GitHub/Slack token、PEM 私钥、Bearer、密码赋值被遮盖；审计时模型请求与日志均不含原始密钥 |
| `tests/budget-cache.test.ts` | token 预算耗尽后剩余文件进入 `skipped(budget)` 并在报告列出；二次审计命中缓存（0 次模型调用）；改动 `b.ts` 后仅重查 `b.ts` 及其反向依赖 `a.ts` |
| `tests/revert.test.ts` | 撤销已应用修改恢复原内容；应用后文件再被改则 `revert` 返回 `conflict`；未知审批返回 `not_applied` |
| `tests/e2e-fake.test.ts` | 完整流程：扫描 → 复核 → 申请写入 → 主模型批准 → 应用 → 报告；子模型工具列表不含 approve/reject；一个子模型等待审批时另一个继续（两个 fixer 同时挂起，批准一个另一个仍 pending） |
| `tests/fixer-serialization.test.ts` | 同一文件多个 fixer 串行：同一时刻只有一个 pending；第二个 fixer 基于第一个修复后的内容；文件在 fixer 读取后被改则拒绝提交 |
| `tests/lifecycle.test.ts` | 计时器未触发时过期批准也被拒绝（`expired`，不应用）；`cancel()` 拒绝待审批、审计以 `cancelled` 结束、文件不被修改；`revert` 后 finding 状态回到 `open` |
| `tests/mcp-flow.test.ts` | MCP `initialize`、`tools/list`；`start_audit` → `list_pending` → `approve` → `get_status` → `get_findings` → `get_report` → `revert` → `get_skill`；MCP `reject` 流程 |
| `tests/stdio-mcp.test.ts` | 真实子进程 + stdio JSON-RPC：初始化、工具列表、`get_skill`、未知方法返回 -32601 |
| `tests/backoff.test.ts` | 限流 429 指数退避重试后成功；超过重试次数抛错；非限流错误不重试；信号量并发上限 |
| `tests/providers.test.ts` | 本地 HTTP mock 验证 OpenAI 兼容与 Anthropic 适配器的请求映射（messages/tools/tool_result/cache_control）与响应解析（tool_calls/tool_use/usage）；429 → RateLimitError（含 retry-after）；400 → ProviderError |
| `tests/command.test.ts` | 真实 pwsh 7 执行：非零退出码与 stderr、多行输出顺序、输出 64KB 精确截断并标记 `truncated`、小输出不误标、超时杀进程、超时后子进程仍持有管道时不挂起（1.5s 宽限兜底）、cwd 生效、`scrubEnv` 剔除密钥环境变量且保留普通变量、`scrubEnv=false` 保留、退出码记录到日志 |
| `tests/self-audit-fixes.test.ts` | 自审修复的回归：悬空符号链接逃逸被拒、仓内符号链接不能绕过 `isDenied`、未加引号的 assignment 脱敏、`*.env`/`.aws/credentials` 等拒绝项、`readAll` 跳过损坏行、`Backoff` 已 abort 立即停止、`Applier` 不写入经符号链接指向的受保护文件 |
| `tests/low-fixes.test.ts` | low 修复回归：日志保留字段不可被调用方覆盖、退避等待不超过 `maxMs`、无 END 标记的 PEM 块被遮盖、Stripe/JWT/npm/GCP/GitLab token 被遮盖、provider 配置校验（baseUrl/apiKeyEnv/header 换行）、`relativeInRoot` 拒绝符号链接逃逸 |
| `tests/finding-id.test.ts` | 稳定 finding ID：与行号/严重级别/状态/路径写法无关；同标题稳定去重；不同文件、不同标题、不同 projectId 得到不同 ID |
| `tests/state-resume.test.ts` | 每文件记录与只追加历史（二次运行 history 增长）、运行记录；`resume` 复用 reviewed 记录（0 次模型调用、同 ID、无 cached skip）；文件改动后重新扫描；中断后续跑只补未完成文件 |
| `tests/diff-scope.test.ts` | `working` 范围（已改 + 未跟踪）、`ref` 范围（相对 `HEAD~1`）；非 git 目录与坏 ref 抛 `ScopeError`，审计以 `failed` 结束并带原因 |
| `tests/revalidate.test.ts` | 复核三态：`confirmed` / `fixed`（文件已变且不再报）/ `false-positive`；结论写入 finding 与文件记录；审计进行中拒绝复核 |
| `tests/report-export.test.ts` | Markdown/JSON 导出到 `.nu0vo/reports`；`contextFile` 以 DATA 注入系统提示；项目外 `contextFile` 被忽略；模型伪造的越界 `file` 回落到被扫文件 |
| `tests/mcp-v2.test.ts` | MCP 暴露 `revalidate` / `export_report`；`scope` 参数校验报错；`get_report(format=markdown)`、`export_report`、`revalidate` 全链路 |

## 自审记录（人工执行，不在 `node --test` 内）

用工具审查自身（`node examples/self-audit.ts`，真实端点 `deepseek-v4.1-flash`，范围 `packages/**/*.ts`，写文件自动批准、命令拒绝）：

- 结果：**23 个发现，11 次写入申请全部应用，0 skipped**；token input 2,048,621 / output 268,508 / cached 1,508,736
- 修复的高危/中危：
  - 悬空符号链接绕过 `resolveInRoot`（`path.ts`）
  - 仓内符号链接绕过 `isDenied` 保护列表（`redact.ts` + `registry.ts` 传 `root`）
  - `safeRealpath` 失败时降级为词法检查（fail-open）
  - glob `**/` 生成嵌套可空量词（ReDoS）
  - 脱敏只匹配带引号的赋值，漏掉 `.env`/YAML 未加引号写法
  - `DEFAULT_DENY` 缺 `*.env`、`.aws/credentials`、`*.p8`、`service-account*.json`
  - 日志写入失败与损坏行被静默吞掉
  - `Backoff` 不感知 abort，退避期间占着并发信号量
- 其余 low 已人工修复：MCP stdin 行缓冲 4MB 上限与 in-flight 64 上限、内部错误改为通用消息（详情写 stderr）、日志字段不可被调用方覆盖与 0700/0600 权限、`Retry-After` jitter 计入 `maxMs`、无 END 标记的 PEM 仍遮盖、`GLOB_CACHE` 500 条上限、补齐 Stripe/JWT/npm/GCP/GitLab/Azure 规则、`relativeInRoot` 加 realpath 校验、provider 配置校验（baseUrl/apiKeyEnv/header 换行）
- 取舍后未修（保留说明）：`fake` provider 在内存中保留全部请求（测试断言依赖，属测试专用）；`resolveInRoot` 返回词法路径后再做 fs 操作的 TOCTOU 窗口（彻底修复需改 API 返回 realpath 或 fd-based 操作，影响所有调用方）
- 修复已应用到仓库并补了 7 项回归测试（`tests/self-audit-fixes.test.ts`）；另补了 `apply.ts` 中 `isDenied` 未传 `root` 的遗漏

## 未测 / 未覆盖（如实说明）

- **官方 OpenAI / Anthropic 服务**：未用官方密钥调用；只验证了 OpenAI 兼容第三方端点（`deepseek-v4.1-flash`）与本地 HTTP mock。Anthropic 真实服务、流式响应、真实限流头差异未验证。
- **真实 harness 集成**：未在 Claude Code、Cursor 等真实 MCP 客户端里做端到端接入；只做了 MCP 协议级测试与真实 stdio 子进程测试。
- **命令执行**：已在 Windows + pwsh 7 上覆盖非零退出码、stderr、多行输出、64KB 截断、超时、子进程持有管道时不挂起、cwd、环境变量剔除。**POSIX 的进程组强杀分支（`detached` + `kill(-pid)`）未在 Linux/macOS 上实跑验证**；需要交互式输入的命令（如 `Read-Host`）、超长命令文本、并发大量命令未测；真实端点运行中模型没有提交命令申请。
- **性能**：万级文件的大仓库未做压测；并发调度只在假模型下验证了逻辑。
- **限流退避端到端**：`Backoff` 有单元测试，但没有在真实 429 响应下跑完整审计。
- **脱敏**：只覆盖常见已知格式；高熵随机字符串检测未实现、未测；脱敏可能产生的误报/漏报未评估。
- **符号链接测试**：在无法创建符号链接的环境（权限不足）会提前返回跳过。
- **跨平台**：全部测试只在 Windows 11 + Node 24.19.0 上实跑；Linux/macOS 与 Node 22 只写进了 CI 矩阵，未在本地验证。
- **命令撤销**：`revert` 只支持文件写入撤销，已执行的命令无法撤销。
- **传输方式**：MCP 只实现了 stdio，HTTP/SSE 未实现。
- **预算估算**：每个文件固定按 500 token 预估（加预留机制），不是按真实 token 精确计算。
- **取消的即时性**：`cancel()` 会 abort 信号并拒绝待审批，但正在进行的单次 HTTP 请求要等 provider 返回后才真正停止。
