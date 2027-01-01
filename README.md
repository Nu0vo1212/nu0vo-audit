<div align="center">
  <img src="icon-512.png" alt="Nu0vo Security Audit" width="120">
  <h1>Nu0vo Security Audit</h1>
  <p><b>Sub-agents audit. Your main agent approves.</b></p>
</div>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-blue" alt="Version">
  <img src="https://img.shields.io/badge/node-%3E%3D22.18-brightgreen" alt="Node">
  <img src="https://img.shields.io/badge/protocol-MCP%20stdio-orange" alt="Protocol">
  <img src="https://img.shields.io/badge/tests-74%20passing-success" alt="Tests">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License">
</p>

---

Nu0vo Security Audit 是一个**调度子模型做代码安全审计和修复**的库。

子模型负责读文件、搜索、找问题、提交修复申请；**主模型掌握唯一审批权**——写文件和运行命令只能提交申请，由主模型依据完整 diff 或完整命令原文决定是否批准。子模型没有任何途径批准自己或其他子模型的申请。

核心是一个 TypeScript 库（`packages/core`），外加一个基于它的 MCP 服务（`packages/mcp`）：任意支持 MCP 的 harness 都可以直接调用。仓库名与包名均为 `nu0vo-audit`。

📖 在线文档：<https://nu0vo1212.github.io/nu0vo-audit/>

**零运行时依赖**：只用 Node.js 内置模块，Node ≥ 22.18 可直接运行 TypeScript，不需要安装任何依赖。

## 核心特性

### 角色与权限分离

子模型只有四个工具，且**不存在任何审批能力**：

| 工具 | 行为 | 约束 |
|---|---|---|
| `read_file` | 直接执行 | 路径限定项目目录内；`.env`、私钥、`.ssh` 等拒绝读取 |
| `search` | 直接执行 | 搜索根限定项目目录内；结果同样过滤受保护文件 |
| `request_write_file` | 生成 diff、入队、挂起等待 | 只能申请，不能直接写 |
| `request_run_command` | 入队、挂起等待 | 只能申请，不能直接执行 |

审批队列只在 core 内部与 MCP 层持有。子模型工具列表里没有 `approve` / `reject` / `start_audit` / `get_status`，也没有任何文件或网络途径写入队列。

### 模型接入（可插拔 provider）

| Provider | 说明 |
|---|---|
| `openai-compat` | 任意 OpenAI 兼容的 `/chat/completions` 接口，支持工具调用与 `usage` 解析 |
| `anthropic` | Anthropic `/v1/messages` 接口，system 块带 `cache_control` 以命中提示缓存 |
| `fake` | 测试用脚本化假模型，不联网，可回放多轮工具调用 |

查找（`scout`）、复核（`reviewer`）、修复（`fixer`）三种角色可分别指定模型：

```ts
models: {
  scout:    { provider: 'openai',    model: 'gpt-4o-mini' },
  reviewer: { provider: 'anthropic', model: 'claude-sonnet-4-20250514' },
  fixer:    { provider: 'anthropic', model: 'claude-sonnet-4-20250514' },
}
```

### 审批机制

- 申请必须带**完整 unified diff** 或**完整命令原文**；主模型依据原文判断，子模型写的 `reason` 只作参考。
- 批准绑定**内容哈希**（`sha256` 规范化 payload）；`approve` 必须原样回传 `contentHash`，不符直接拒绝。
- 目标文件在申请后被改过，批准自动作废（`stale`），不覆盖文件。
- 等待审批时只挂起该子模型，其他子模型继续跑；超时按拒绝处理（`expired`）。
- 同一文件上的多个修复申请串行化：同一时刻只有一个待审批申请，后一个 fixer 基于前一次修复后的内容工作。
- fixer 读取文件后若文件又被改动，`request_write_file` 直接拒绝并要求重读。
- 所有申请和结果写入 JSONL 日志；支持撤销已应用的文件修改（文件在应用后又被改动则返回 `conflict`）。

状态流转：

```
                 ┌────────── approve(id, contentHash) ──────────┐
                 │                                               ▼
pending ──reject──► rejected                              approved
   │                    ▲                                       │
   ├─ timeout ─► expired│                                       │ apply 前校验:
   │                    │                                       │  baseFileHash == 当前文件哈希?
   └─ approve(哈希不符) ─► 保持 pending，返回错误                 │  否 → stale（作废，不写）
                                                                ▼
                                                             applied ── revert ──► reverted
```

### 效率

- 全异步并发，可设并发数（默认 4）；遇限流（429/503）指数退避并尊重 `Retry-After`。
- 先用本地规则和依赖关系（import/require 入度）给文件排风险优先级，再按序派模型。
- 便宜模型粗查，强模型只复核有发现的部分；复核确认后由 fixer 处理 critical/high/medium 发现。
- 按文件哈希 + 依赖哈希 + 反向依赖哈希缓存结果，二次审计只重查受影响部分。
- 固定提示前缀（带 `PROMPT_VERSION`），`promptCacheKey` 传给 provider 以命中缓存。
- 设 token 预算上限（含预留机制，避免并发超支）；因预算或缓存没查的文件必须在报告的 `skipped` 中列出。

### 安全

- 被审代码一律当数据：提示词里明确声明，模型输出仅按 JSON 解析，不执行。
- `.env`、`*.pem`、`*.key`、`*.p12`、`id_rsa*`、`.ssh/**`、`.npmrc`、`.netrc` 等默认不发送给模型。
- 发送前用正则遮盖密钥：OpenAI/Anthropic/AWS/GitHub/Slack token、PEM 私钥、Bearer、密码赋值；日志同样不记录原值。
- 所有路径经 `resolveInRoot` 校验（词法 + `realpath` 双重），符号链接越界同样拒绝。
- 命令固定通过 `pwsh -NoProfile -NonInteractive -Command` 执行，cwd 限定项目内，子进程默认剔除 provider 密钥环境变量，输出截断 64KB。
- 命令原文即执行内容，core 不做任何改写或拼接。

### 可审计与撤销

- 日志：`<root>/.nu0vo/logs/<auditId>.jsonl`，记录 `approval_requested` / `approval_decided` / `approval_expired` / `approval_stale` / `file_read` / `search` / `command_run` / `file_written` / `reverted` 等事件。
- 撤销：`revert` 仅支持已应用的文件写入；执行后的命令不可撤销。

## 安装

要求 Node.js ≥ 22.18（推荐 24）。运行时零依赖。

### 方式一：npm 包

```powershell
npm pack                            # 自动执行 prepack 构建 dist/
npm install -g .\nu0vo-audit-0.1.0.tgz
nu0vo-audit-mcp                     # 启动 MCP 服务（stdio）
```

发布到 npm 后可直接 `npm install -g nu0vo-audit`；作为库使用 `npm install nu0vo-audit`，然后 `import { startAudit } from 'nu0vo-audit'`。

> npm 包发布的是编译后的 `dist/*.js`。Node 的类型剥离不会作用于 `node_modules`，所以直接发布 `.ts` 源码在安装后无法运行。

### 方式二：源码

```powershell
git clone https://github.com/Nu0vo1212/nu0vo-audit.git
cd nu0vo-audit
npm install                          # 只安装 typescript / @types/node，用于类型检查与构建

npm run build                        # 编译到 dist/
npm run typecheck                    # tsc --noEmit
node --test                          # 运行测试（假模型，不联网）

node packages/mcp/src/index.ts       # 直接以 TS 源码启动 MCP 服务
```

## 快速开始

### 1. 接入 MCP harness

在支持 MCP 的 harness 里配置：

```json
{
  "mcpServers": {
    "nu0vo-audit": {
      "command": "node",
      "args": ["<path-to>/nu0vo-audit/packages/mcp/src/index.ts"]
    }
  }
}
```

### 2. 主模型工作流

```
start_audit({ root, providers, models, tokenBudget, concurrency })
→ 轮询 get_status 直到 running / awaiting_approval / completed
→ list_pending({ auditId })
→ 逐条读 payload 原文（完整 diff 或完整命令原文）→ approve({ requestId, contentHash }) 或 reject({ requestId, reason })
→ 重复直到 state === 'completed'
→ get_findings({ auditId }) 查看发现与未覆盖清单
```

完整的使用说明与 10 条审批准则见 [SKILL.md](SKILL.md)（该文件只写给主模型看）。

### 3. 编程用法

```ts
import { startAudit } from './packages/core/src/index.ts';

const audit = await startAudit({
  projectRoot: 'E:/path/to/project',
  providers: {
    openai: { type: 'openai-compat', baseUrl: 'https://api.openai.com/v1', apiKeyEnv: 'OPENAI_API_KEY' },
    anthropic: { type: 'anthropic', apiKeyEnv: 'ANTHROPIC_API_KEY' },
  },
  models: {
    scout: { provider: 'openai', model: 'gpt-4o-mini' },
    reviewer: { provider: 'anthropic', model: 'claude-sonnet-4-20250514' },
    fixer: { provider: 'anthropic', model: 'claude-sonnet-4-20250514' },
  },
  tokenBudget: 200_000,
  concurrency: 4,
  approvalTimeoutMs: 300_000,
});

// 主模型侧：轮询待审批
for (const req of audit.listPending()) {
  // 依据 req.payload 原文判断
  await audit.approve(req.id, req.contentHash, 'main-agent');
  // 或 audit.reject(req.id, 'reason');
}

const report = await audit.done;
console.log(report.findings, report.skipped);
```

### 4. 用真实端点跑一遍

```powershell
$env:NU0VO_BASE  = '<openai-compatible-base-url>'
$env:NU0VO_KEY   = '<key>'
$env:NU0VO_MODEL = 'deepseek-v4.1-flash'   # 可选
node examples/real-audit.ts
```

该脚本会在 `examples/demo-project` 的临时副本上跑完整流程（扫描 → 复核 → 申请 → 演示脚本自动批准 → 应用），并打印 diff、发现与 token 用量。演示脚本替主模型自动批准只是为了观察流程，真实使用请遵循 [SKILL.md](SKILL.md) 的审批准则。

## MCP 工具

| 工具 | 说明 |
|---|---|
| `start_audit` | 启动审计，返回 `auditId`；可传 `waitMs` 阻塞等待 |
| `get_status` | 状态、进度、token 用量、预算、待审批数量 |
| `get_findings` | 发现列表 + 未覆盖（预算/缓存/忽略/二进制/过大/错误）文件清单 |
| `list_pending` | 待审批申请，含完整 diff 或完整命令原文 |
| `approve` | 批准申请，必须原样回传 `contentHash` |
| `reject` | 拒绝申请，可附理由 |
| `get_report` | 完整报告（扩展） |
| `revert` | 撤销已应用的文件修改（扩展） |
| `get_skill` | 返回 `SKILL.md` 原文（扩展） |

## 配置项（`AuditConfig`）

| 字段 | 默认 | 说明 |
|---|---|---|
| `projectRoot` | 必填 | 审计根目录，所有路径限定于此 |
| `providers` | — | provider 配置表（`openai-compat` / `anthropic` / `fake`） |
| `models` | — | `scout` / `reviewer` / `fixer` 的模型引用 |
| `concurrency` | `4` | 并发模型调用上限 |
| `maxStepsPerAgent` | `12` | 单个子模型循环步数上限 |
| `tokenBudget` | `200000` | token 预算上限；`0` 表示不限 |
| `approvalTimeoutMs` | `300000` | 审批超时，超时按拒绝处理 |
| `maxFixFindings` | `10` | 最多修复多少个发现 |
| `maxFileBytes` | `512 * 1024` | 超过则跳过并标记 `too-large` |
| `commandTimeoutMs` | `120000` | 命令执行超时 |
| `scrubEnv` | `true` | 子进程剔除 `*_KEY/*_TOKEN/*_SECRET/*_PASSWORD` 等环境变量 |
| `include` / `exclude` | `['**/*']` / 默认排除 `node_modules`、`.git`、`.nu0vo`、`dist`、`build`、`coverage` | 文件筛选 glob |
| `cacheDir` | `<root>/.nu0vo/cache` | 结果缓存目录 |
| `logDir` | `<root>/.nu0vo/logs` | JSONL 日志目录 |

## 目录结构

```
nu0vo-audit/
├── package.json          # 包名 nu0vo-audit，bin: nu0vo-audit-mcp
├── SKILL.md              # 只给主模型：使用说明 + 审批准则
├── README.md
├── LICENSE               # MIT
├── icon-512.png
├── docs/
│   └── TESTING.md        # 测试清单与未测部分
├── examples/
│   ├── demo-project/     # 含故意漏洞的演示项目
│   └── real-audit.ts     # 真实端点完整流程脚本
├── packages/
│   ├── core/src/         # provider、沙盒、审批、调度、风险排序、缓存、agent loop、编排
│   └── mcp/src/          # stdio JSON-RPC MCP 服务
├── dist/                 # npm run build 产物（发布包入口）
└── tests/                # 74 项测试
```

## 测试与质量

```powershell
npm run typecheck   # tsc --noEmit
npm test            # node --test
```

本次结果：**类型检查 0 错误，74 项测试通过，0 失败**（Windows 11 + Node 24.19.0）。CI（`.github/workflows/ci.yml`）在 Ubuntu / Windows × Node 22 / 24 上跑同样的命令。

覆盖：

- 越界路径（`../`、绝对路径、符号链接、`.env`、写入与命令 cwd 越界）
- 过期批准（申请后文件被改 → 批准作废，文件不被覆盖；队列级与审计级各一组）
- 审批超时（自动 `expired`，按拒绝处理，审计正常完成）
- 密钥脱敏（模型请求与日志均不含原始密钥）
- token 预算（并发预留，剩余文件进入 `skipped(budget)`）
- 缓存与反向依赖失效（二次审计 0 次模型调用；改动 `b.ts` 只重查 `b.ts` 及其导入者 `a.ts`）
- 撤销与冲突、同文件 fixer 串行化、完整假模型流程、挂起不阻塞
- 过期批准在计时器未触发时也被拒绝、取消审计、撤销后 finding 状态回滚
- 命令执行：非零退出码与 stderr、多行输出、64KB 精确截断、超时杀进程、超时后子进程持有管道不挂起、cwd、环境变量剔除
- MCP 协议与真实 stdio 子进程、provider 适配器（本地 HTTP mock）、限流退避

另用真实 OpenAI 兼容端点（`deepseek-v4.1-flash`）跑通完整流程：4 个发现全部 `fix-applied`，最终文件同时保留 4 个修复。第一次真实运行暴露的并发覆盖问题已修复并加了回归测试。

打包产物也做过安装验证：`npm pack` 后在临时目录安装 tarball，bin 握手、`tools/list`、`get_skill`、库导入和完整假模型审计都正常。

完整测试清单与**未测部分**见 [docs/TESTING.md](docs/TESTING.md)。

## 当前限制

- **真实服务覆盖有限**：官方 OpenAI / Anthropic 服务未用官方密钥调用；只验证了 OpenAI 兼容第三方端点与本地 HTTP mock。Anthropic 真实服务、流式响应、真实限流头差异未验证。
- **真实 harness 集成**：未在 Claude Code、Cursor 等真实 MCP 客户端里做端到端接入；只做了 MCP 协议级测试与真实 stdio 子进程测试。
- **命令执行**：Windows + pwsh 7 已覆盖退出码、stderr、多行输出、64KB 截断、超时、子进程持有管道不挂起、cwd、环境变量剔除。POSIX 进程组强杀分支未在 Linux/macOS 实跑；需要交互输入的命令（如 `Read-Host`）未测；真实端点运行中模型没有提交命令申请。
- **性能**：万级文件的大仓库未做压测。
- **限流退避端到端**：`Backoff` 有单元测试，但未在真实 429 响应下跑完整审计。
- **脱敏**：只覆盖常见已知格式；高熵随机字符串检测未实现；脱敏的误报/漏报未评估。
- **命令撤销**：`revert` 只支持文件写入撤销，已执行的命令无法撤销。
- **传输方式**：MCP 只实现了 stdio，HTTP/SSE 未实现。
- **预算估算**：每个文件固定按 500 token 预估（含预留机制），不是按真实 token 精确计算。

## License

本项目采用 [MIT License](LICENSE)。

```
Copyright 2026 Nu0vo
```

---

<p align="center">
  Made by Nu0vo ·
  <a href="https://nu0vo.xyz">nu0vo.xyz</a>
</p>
