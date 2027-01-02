<div align="center">
  <img src="icon-512.png" alt="Nu0vo Security Audit" width="120">
  <h1>Nu0vo Security Audit</h1>
  <p><b>Sub-agents audit. Your main agent approves.</b></p>
</div>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.4-blue" alt="Version">
  <img src="https://img.shields.io/badge/node-%3E%3D22.18-brightgreen" alt="Node">
  <img src="https://img.shields.io/badge/protocol-MCP%20stdio%20%2B%20HTTP-orange" alt="Protocol">
  <img src="https://img.shields.io/badge/tests-168%20passing-success" alt="Tests">
  <img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="License">
</p>

---

Nu0vo Security Audit 是一个**调度子模型做代码安全审计和修复**的库

子模型负责读文件、搜索、找问题、提交修复申请；**主模型掌握唯一审批权**——写文件和运行命令只能提交申请 由主模型依据完整 diff 或完整命令原文决定是否批准 子模型没有任何途径批准自己或其他子模型的申请

核心是一个 TypeScript 库（`packages/core`） 外加一个基于它的 MCP 服务（`packages/mcp`）：任意支持 MCP 的 harness 都可以直接调用 仓库名与包名均为 `nu0vo-audit`

📖 在线文档：<https://nu0vo1212.github.io/nu0vo-audit/>

**零运行时依赖**：只用 Node.js 内置模块 Node ≥ 22.18 可直接运行 TypeScript 不需要安装任何依赖

## 核心特性

### 角色与权限分离

子模型只有四个常驻工具（超大文件修复时额外多一个按行补丁工具） 且**不存在任何审批能力**：

| 工具 | 行为 | 约束 |
|---|---|---|
| `read_file` | 直接执行 | 路径限定项目目录内；`.env`、私钥、`.ssh` 等拒绝读取 |
| `search` | 直接执行 | 搜索根限定项目目录内；结果同样过滤受保护文件 |
| `request_write_file` | 生成 diff、入队、挂起等待 | 只能申请 不能直接写 |
| `request_run_command` | 入队、挂起等待 | 只能申请 不能直接执行 |
| `request_patch_file` | 生成 diff、入队、挂起等待 | 仅在超大文件的窗口模式下提供 替换行区间 不允许整文件重写 |

审批队列只在 core 内部与 MCP 层持有 子模型工具列表里没有 `approve` / `reject` / `start_audit` / `get_status` 也没有任何文件或网络途径写入队列

### 模型接入（可插拔 provider）

| Provider | 说明 |
|---|---|
| `openai-compat` | 任意 OpenAI 兼容的 `/chat/completions` 接口 支持工具调用与 `usage` 解析 |
| `anthropic` | Anthropic `/v1/messages` 接口 system 块带 `cache_control` 以命中提示缓存 |
| `fake` | 测试用脚本化假模型 不联网 可回放多轮工具调用 |

查找（`scout`）、复核（`reviewer`）、修复（`fixer`）三种角色可分别指定模型：

```ts
models: {
  scout:    { provider: 'openai',    model: 'gpt-4o-mini' },
  reviewer: { provider: 'anthropic', model: 'claude-sonnet-4-20250514' },
  fixer:    { provider: 'anthropic', model: 'claude-sonnet-4-20250514' },
}
```

任一角色都可以再挂一个 `fallback` 模型 主模型被上游确定性拒绝（`400/502` 且报文是 `Invalid request parameters`）时 同一个请求换 `fallback` 重发一次 日志记 `model_fallback`

```ts
scout: { provider: 'openai', model: 'glm-5.3-flash', fallback: { provider: 'openai', model: 'hy4flash' } }
```

### 审批机制

- 申请必须带**完整 unified diff** 或**完整命令原文**；主模型依据原文判断 子模型写的 `reason` 只作参考
- 批准绑定**内容哈希**（`sha256` 规范化 payload）；`approve` 必须原样回传 `contentHash` 不符直接拒绝
- 目标文件在申请后被改过 批准自动作废（`stale`） 不覆盖文件
- 等待审批时只挂起该子模型 其他子模型继续跑；超时按拒绝处理（`expired`）
- 同一文件上的多个修复申请串行化：同一时刻只有一个待审批申请 后一个 fixer 基于前一次修复后的内容工作
- fixer 读取文件后若文件又被改动 `request_write_file` 直接拒绝并要求重读
- 所有申请和结果写入 JSONL 日志；支持撤销已应用的文件修改（文件在应用后又被改动则返回 `conflict`）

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

- 全异步并发 可设并发数（默认 4）；遇限流（429/503）指数退避并尊重 `Retry-After`
- 先用本地规则和依赖关系（import/require 入度）给文件排风险优先级 再按序派模型
- 便宜模型粗查 强模型只复核有发现的部分；复核确认后由 fixer 处理 critical/high/medium 发现
- 按文件哈希 + 依赖哈希 + 反向依赖哈希缓存结果 二次审计只重查受影响部分
- 固定提示前缀（带 `PROMPT_VERSION`） `promptCacheKey` 传给 provider 以命中缓存
- 设 token 预算上限（含预留机制 避免并发超支）；因预算或缓存没查的文件必须在报告的 `skipped` 中列出

### 状态、范围与复核

- **稳定 finding ID**：`finding_<16 hex>` = `sha256(projectId, 归一化路径, 标题)` 不依赖行号、严重级别或状态 同一个问题跨运行、跨复核都是同一个 ID
- **每文件一份记录** `<root>/.nu0vo/files/<path>.json`：findings、`history`（只追加、不截断 每次 scout/review/复用记一条）、阶段（`scouted`/`reviewed`）、模型与文件哈希
- **运行记录** `<root>/.nu0vo/runs/<auditId>.json`：范围、覆盖、跳过、token、finding ID
- **恢复（resume）**：`resume: true` 时 只要文件内容（哈希）没变就复用记录——`reviewed` 跳过 scout 与 review `scouted` 只跳过 scout；换模型不影响复用（原模型记在记录里 历史里追加一条 `resumed` 说明）
- **范围（scope）**：`all`（默认）、`working`（未提交改动 + untracked）、`ref`（相对某个 git ref 的 diff 如 `origin/main`） 没有 git 时自动回退：每次完成的审计都会写一份文件哈希快照 `<root>/.nu0vo/snapshots/snap_*.json` `working` 对比最新快照 `ref` 可以直接写快照 id 或产出它的 auditId
- **严重级别与置信度**：提示词带一份判据表——注入类必须追到「攻击者可控来源 + 危险汇点 + 未净化」三件事 参数化查询、白名单分支、整数解析不算注入 弱随机 / 弱哈希 / 不安全 Cookie 用于令牌、密码、会话时至少 `high` confidence 0 到 1 分三档（`>= 0.8` 高、`0.6 - 0.8` 中、`< 0.6` 待复核）Markdown 报告开头单列一张 Confidence tiers 表
- **复核（revalidate）**：按文件并发跑（受 `concurrency` 约束） 用 reviewer 重判已有 findings 按 finding ID 对齐（reviewer 回传 id；没回传时要求类别、行号、标题完全一致 不做模糊匹配） 给出 `confirmed` / `false-positive` / `fixed`（文件已变且不再报）三种结论 写回 finding 与记录 同样的输入（文件内容、findings、模型、提示版本）重复复核直接读缓存 `<root>/.nu0vo/revalidations/` 不调用模型
- **导出（export_report）**：Markdown 或 JSON 报告写到 `<root>/.nu0vo/reports/<auditId>.md|.json`
- **项目上下文**：`contextFile` 可以是相对路径或绝对路径（项目外也读） 内容完整传入不截断（上限 `maxContextBytes` 默认 1 MiB 超出直接报错）；文件缺失或不可读同样报错 不静默忽略 内容以带随机 nonce 的 `--- BEGIN PROJECT CONTEXT [nonce] ---` 围栏放进 **user 消息**（不进 system 提示词） 注入前脱敏、剥离控制字符、拆掉伪造的围栏标记 并计入缓存键

### 大改动交给用户决定

分工是固定的：**子模型找问题、提修复 → 主模型判断问题大小与改动大小 → 改动大时把决定权交给用户**。改动大小由 core 用 diff 实测 不靠模型自报。

**什么时候交给你**

| 触发 | 说明 | `gate.trigger` |
|---|---|---|
| 改动超过阈值 | 修复提案的改动行数超过 `userDecisionLines`（默认 40 行 `0` 关闭） 不进审批队列 记为决策 `dec_…` finding 状态 `needs-user` 审计照常结束 | `size` |
| 主模型升级 | 阈值以内的待审批写入 主模型觉得太大或太冒险 用 `escalate_fix({ requestId, note? })` 升级成决策 | `escalated` |
| 用户意见后仍然过大 | 用户选了 `custom` 并给了意见 fixer 重做后改动仍超阈值 生成新决策回到用户手里 | `revised` |

**每条决策里有什么**（`list_decisions({ auditId, status: 'pending' })`）

- **问题**：`problem.title` / `problem.severity` / `problem.category` / `problem.line` / `problem.evidence` / `problem.explanation`
- **改动大小**：`changeSize.lines`（`+added / -removed`）、`changeSize.files`、`changeSize.bytes` 以及触发它的阈值 `gate.limitLines`
- **改动内容**：`changeContent`（完整 unified diff 不是节选）
- **改动原因**：`reason`（fixer 为什么这样改）
- **可选回答**：`options: ['apply','skip','custom']`

**主模型怎么问用户**（照这个格式原样呈现 不要替用户决定）

```
问题：<severity> <title>（<file>:<line> <category>）
说明：<explanation>
改动大小：<lines> 行（+<added> / -<removed>） 超过 <limitLines> 行阈值
改动内容：
<changeContent>
改动原因：<reason>
请选择：1 修改  2 不改  3 其他（写下你的意见）
```

**用户回答后**（`decide_fix({ decisionId, choice, note })`）

- **修改** → `choice: 'apply'` 写入文件 走同样的过期校验与原子写 留下审批记录 可用 `revert` 撤销 决策状态 `applied`
- **不改** → `choice: 'skip'`（可附 `note`） 文件不动 finding 记 `fix-rejected` 决策状态 `skipped`
- **其他** → `choice: 'custom'` + `note: '<用户原话>'` fixer 带着这句话重跑：改小了直接写入 仍然过大就再生成一条 `revised` 决策回到第 1 步

阈值以内的改动仍走主模型审批（`list_pending` → `approve` / `reject`） JSON / Markdown 报告都有 `decisions` 段 `get_status` 的 `progress.pendingDecisions` 给出待决策数量 审计被取消后不再接受新的决策回答
### 安全

- 被审代码一律当数据：提示词里明确声明 模型输出仅按 JSON 解析 不执行
- `.env`、`*.pem`、`*.key`、`*.p12`、`id_rsa*`、`.ssh/**`、`.npmrc`、`.netrc` 等默认不发送给模型
- 发送前用正则遮盖密钥：OpenAI/Anthropic/AWS/GitHub/Slack token、PEM 私钥、Bearer、密码赋值；日志同样不记录原值
- 所有路径经 `resolveInRoot` 校验（词法 + `realpath` 双重） 符号链接越界同样拒绝
- 命令通过 `pwsh -NoProfile -NonInteractive -Command` 执行（Windows 必需 PowerShell 7；未安装 `pwsh` 的 Linux/macOS 主机自动回退到 `/bin/sh -c` 申请的 `shell` 字段写明实际 shell `NU0VO_COMMAND_SHELL=pwsh|sh` 可强制） cwd 限定项目内 子进程默认剔除 provider 密钥环境变量 输出截断到 64KB（保头 32KB + 保尾 32KB）
- 命令原文即执行内容 core 不做任何改写或拼接
- 项目上下文走 user 消息里的随机 nonce 围栏 不进 system 提示词；注入前脱敏、剥离控制字符 并拆掉内容里伪造的围栏标记
- 读文件先打开句柄再比对 `dev`/`ino`（`openVerified`）；写文件走 `writeVerifiedSync`：句柄内哈希校验 → 同目录临时文件 → `fsync` → `rename` 前再核 `dev`/`ino` 中途被换即 `StaleWriteError`（批准作废） 读和写都不再有"先校验后打开/落盘"的窗口

### 可审计与撤销

- 日志：`<root>/.nu0vo/logs/<auditId>.jsonl` 记录 `approval_requested` / `approval_decided` / `approval_expired` / `approval_stale` / `file_read` / `search` / `command_run` / `file_written` / `reverted` 等事件
- 撤销：`revert` 仅支持已应用的文件写入；执行后的命令不可撤销

## 安装

要求 Node.js ≥ 22.18（推荐 24） 运行时零依赖

### 方式一：npm 包

已发布到 npm 版本 `0.1.4`：

```powershell
npm install -g nu0vo-audit          # 全局安装 提供 nu0vo-audit-mcp 命令
nu0vo-audit-mcp                     # 启动 MCP 服务（stdio）
```

作为库使用：

```ts
import { startAudit } from 'nu0vo-audit';
```

离线环境或自建产物时先 `npm pack`（自动执行 `prepack` 构建 `dist/`）再 `npm install -g .\nu0vo-audit-0.1.4.tgz`

> npm 包发布的是编译后的 `dist/*.js` Node 的类型剥离不会作用于 `node_modules` 所以直接发布 `.ts` 源码在安装后无法运行

### 方式二：源码

```powershell
git clone https://github.com/Nu0vo1212/nu0vo-audit.git
cd nu0vo-audit
npm install                          # 只安装 typescript / @types/node，用于类型检查与构建

npm run build                        # 编译到 dist/
npm run typecheck                    # tsc --noEmit
node --test                          # 运行测试（假模型，不联网）

node dist/mcp/src/index.js        # 启动 MCP 服务（先 npm run build；开发期可用 node packages/mcp/src/index.ts）
```

## 快速开始

### 1. 接入 MCP harness

在支持 MCP 的 harness 里配置：

```json
{
  "mcpServers": {
    "nu0vo-audit": {
      "command": "node",
      "args": ["<path-to>/nu0vo-audit/dist/mcp/src/index.js"]
    }
  }
}
```

### 2. 主模型工作流

```
start_audit({ root, providers, models, tokenBudget, concurrency })
→ 轮询 get_status 直到 state 为 completed / failed / cancelled；state 为 awaiting_approval 时先处理审批
→ list_pending({ auditId })
→ 逐条读 payload 原文（完整 diff 或完整命令原文）→ approve({ requestId, contentHash }) 或 reject({ requestId, reason })
→ 重复直到 state === 'completed'
→ get_findings({ auditId }) 查看发现与未覆盖清单
→ 可选：revalidate({ auditId }) 复核已有发现，export_report({ auditId, format: 'markdown' }) 导出报告
```

`scope` 可限定为未提交改动（`{ mode: 'working' }`）或相对某个 git ref 的 diff（`{ mode: 'ref', ref: 'origin/main' }`）；`resume: true` 会复用未变文件的记录 从中断处继续

完整的使用说明与 10 条审批准则见 [SKILL.md](SKILL.md)（该文件只写给主模型看）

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
node dist/mcp/src/index.js           # 起 MCP 服务后由主模型按上文工作流驱动
```

`examples/real-audit.ts` 与 `examples/demo-project` 随包发布（演示项目里的漏洞是故意写的 只用于本地演示） 在包目录里 `node examples/real-audit.ts` 就会在演示项目的临时副本上跑完整流程（扫描 → 复核 → 申请 → 演示脚本自动批准 → 应用） 演示脚本替主模型自动批准只是为了观察流程 真实使用请遵循 [SKILL.md](SKILL.md) 的审批准则

最近一次实库运行（Nu0vo1212/Rust-Frp，deepseek-v4.1-flash，并发 14）：枚举 115 个 .rs 审到 82 个 177 条发现（high 12 / medium 58 / low 92 / info 15） 4 次审批写入 8 条超阈值提案进决策队列 40 个文件因步数上限与 fetch failed 记 skipped 这次运行还抓到并修掉一个脱敏还原顺序 bug 与 Rust 类型注解误报（3fa3a92） 详见 [docs/TESTING.md](docs/TESTING.md)

OWASP BenchmarkJava 实库数据（2740 用例 1415 真漏洞 / 1325 安全样本 提示词 v6 + 并发复核）：high+critical 精确率 83.4% → **94.4%**（复核后） 误报率 16.7% → **4.8%** 召回 52.7% → **80.8%**；全量精确率 75.7% → 78.8%（复核后） 召回 94.4% → 98.5% 效率：2767 文件 scan 全仓 12.4 分钟（1.06 次调用每文件 约 223 文件每分） 复核 1792 文件约 8 分钟 相比串行约 15-20 倍提速 详见 [docs/TESTING.md](docs/TESTING.md)

## MCP 工具

| 工具 | 说明 |
|---|---|
| `start_audit` | 启动审计 返回 `auditId`；可传 `waitMs`、`scope`、`resume`、`contextFile`、`userDecisionLines` |
| `get_status` | 状态、进度、token 用量、预算、待审批数量、复核结论计数 |
| `get_findings` | 发现列表 + 未覆盖（预算/缓存/忽略/二进制/过大/错误）文件清单；`limit`/`offset` 分页 |
| `list_pending` | 待审批申请 含完整 diff 或完整命令原文 |
| `approve` | 批准申请 必须原样回传 `contentHash` |
| `reject` | 拒绝申请 可附理由 |
| `get_report` | 完整报告；`format: "markdown"` 渲染并写入报告目录 |
| `list_decisions` | 需要项目所有者决定的改动（超过阈值的修改）列表 可按 `status` 过滤 |
| `decide_fix` | 对决定项下结论：`apply` / `skip` / `custom`（附 `note` 让 fixer 重做） |
| `escalate_fix` | 把一条待审批申请升级为项目所有者决定 |
| `revalidate` | 复核已有发现 给出 `confirmed` / `false-positive` / `fixed` 结论 |
| `export_report` | 把报告写成 Markdown 或 JSON 返回路径与内容 |
| `revert` | 撤销已应用的文件修改 |
| `cancel_audit` | 取消审计：中止模型调用、拒绝待审批、标记 `cancelled` |
| `get_skill` | 返回 `SKILL.md` 原文 |

## 配置项（`AuditConfig`）

| 字段 | 默认 | 说明 |
|---|---|---|
| `projectRoot` | 必填 | 审计根目录 所有路径限定于此 |
| `providers` | — | provider 配置表（`openai-compat` / `anthropic` / `fake`） |
| `models` | — | `scout` / `reviewer` / `fixer` 的模型引用 每项可带 `fallback` |
| `concurrency` | `4` | 并发模型调用上限 |
| `maxStepsPerAgent` | `20` | 单个子模型循环步数上限 |
| `maxToolCallsPerAgent` | `12` | 单个子代理的工具调用上限 用完后模型被要求直接作答 |
| `auditMode` | `'full'` | `full` = scout → reviewer → fixer；`scan` = 每个文件一次无工具 scout 调用 不跑 reviewer 与 fixer |
| `tokenBudget` | `1000000` | token 预算上限；`0` 表示不限 |
| `approvalTimeoutMs` | `300000` | 审批超时 超时按拒绝处理 |
| `maxFixFindings` | `10` | 最多修复多少个发现 |
| `maxFileBytes` | `4 * 1024 * 1024` | 超过则跳过并标记 `too-large`；低于上限但超过提示窗口（60k 字符）的文件按行分段审计 超长单行会被切片 行号自动换算 |
| `maxCommandOutputBytes` | `64 * 1024` | 单个命令流留在内存里的预算 完整输出总是落到 `<root>/.nu0vo/commands/<id>.stdout.log` 与 `.stderr.log` |
| `commandTimeoutMs` | `120000` | 命令执行超时 |
| `maxContextBytes` | `1 MiB` | `contextFile` 的大小上限 超出直接报错 |
| `projectId` | 项目根路径哈希 | 缓存键里的项目标识 |
| `scrubEnv` | `true` | 子进程剔除 `*_KEY/*_TOKEN/*_SECRET/*_PASSWORD` 等环境变量 |
| `include` / `exclude` | `['**/*']` / 默认排除 `node_modules`、`.git`、`.nu0vo`、`dist`、`build`、`coverage` | 文件筛选 glob |
| `cacheDir` | `<root>/.nu0vo/cache` | 结果缓存目录 |
| `logDir` | `<root>/.nu0vo/logs` | JSONL 日志目录 |
| `stateDir` | `<root>/.nu0vo` | 每文件记录与运行记录目录 |
| `reportDir` | `<root>/.nu0vo/reports` | 导出报告目录 |
| `scope` | `{ mode: 'all' }` | `all` / `working`（未提交改动）/ `ref`（相对某 git ref 的 diff） |
| `resume` | `false` | 复用未变文件（哈希一致）的记录 从断点继续；换模型不影响 |
| `contextFile` | — | 上下文文件（相对项目根或绝对路径） 以带 nonce 的 DATA 围栏放进 user 消息 |
| `maxContextBytes` | `1048576` | `contextFile` 大小上限 超出报错 |
| `projectId` | `.nu0vo/project.json` 中的 id | 稳定 finding ID 的命名空间 |

## 传输方式

MCP 服务支持两种传输 共用同一个 `McpServer` 实现：

- **stdio**（默认）：`node packages/mcp/src/index.ts` 一行一条 JSON-RPC `bin: nu0vo-audit-mcp`
- **HTTP / SSE**：`npm run mcp:http`（等价于 `node packages/mcp/src/index.ts --http` 或 `NU0VO_MCP_TRANSPORT=http`）
  - `POST /mcp`：JSON-RPC 请求与通知（通知返回 202） 支持批量数组；响应 `Content-Type: application/json`
  - `GET /mcp`：Server-Sent Events 流（`text/event-stream` 首帧 `: connected` 随后 `event: endpoint` 与定期 `event: ping` 心跳）
  - `GET /health`：`{ ok, name, tools, inflight }` 不需要鉴权
  - 鉴权：设置 `NU0VO_HTTP_TOKEN` 后 除 `/health` 外每个请求都要带 `Authorization: Bearer <token>` 常量时间比较；留空则不做鉴权
  - 上限：请求体 `NU0VO_MCP_MAX_LINE_BYTES`（默认 4 MiB 超出 413）、在途请求 `NU0VO_MCP_MAX_INFLIGHT`（默认 64 超出 429 + `-32000`）、响应 `NU0VO_MCP_MAX_RESPONSE`（默认 400,000 字符）、心跳 `NU0VO_HTTP_KEEPALIVE_MS`（默认 15000）
  - 监听地址 `NU0VO_HTTP_HOST`（默认 `127.0.0.1`）、端口 `NU0VO_HTTP_PORT`（默认 3333）
## 目录结构

```
nu0vo-audit/
├── package.json          # 包名 nu0vo-audit，bin: nu0vo-audit-mcp
├── SKILL.md              # 只给主模型：使用说明 + 审批准则
├── README.md
├── LICENSE               # Apache-2.0
├── NOTICE                # 版权声明
├── icon-512.png
├── docs/
│   ├── index.html        # GitHub Pages 文档站
│   └── TESTING.md        # 测试清单
├── examples/
│   ├── demo-project/     # 含故意漏洞的演示项目
│   └── real-audit.ts     # 真实端点完整流程脚本
├── packages/
│   ├── core/src/         # provider、沙盒、审批、调度、风险排序、缓存、agent loop、编排（audit.ts + audit/ 子模块）
│   └── mcp/src/          # MCP 服务：stdio JSON-RPC 与 HTTP/SSE 两种传输
├── dist/                 # npm run build 产物（发布包入口）
└── tests/                # 168 项测试
```

## 测试与质量

```powershell
npm run typecheck   # tsc --noEmit
npm test            # node --test
```

本次结果：**类型检查 0 错误 168 项测试 0 失败**（Windows 11 + Node 22.23.2：163 通过 5 项 POSIX 专属跳过；Linux 无 `pwsh` 时回退 `/bin/sh` 由 CI 用 `NU0VO_COMMAND_SHELL=sh` 再跑一遍） CI（`.github/workflows/ci.yml`）在 Ubuntu / Windows × Node 22 / 24 上跑同样的命令

覆盖：

- 越界路径（`../`、绝对路径、符号链接、`.env`、写入与命令 cwd 越界）
- 过期批准（申请后文件被改 → 批准作废 文件不被覆盖；队列级与审计级各一组）
- 审批超时（自动 `expired` 按拒绝处理 审计正常完成）
- 密钥脱敏（模型请求与日志均不含原始密钥）
- token 预算（并发预留 剩余文件进入 `skipped(budget)`）
- 缓存与反向依赖失效（二次审计 0 次模型调用；改动 `b.ts` 只重查 `b.ts` 及其导入者 `a.ts`）
- 撤销与冲突、同文件 fixer 串行化、完整假模型流程、挂起不阻塞
- 过期批准在计时器未触发时也被拒绝、取消审计、撤销后 finding 状态回滚
- 命令执行：非零退出码与 stderr、多行输出、64KB 精确截断、超时杀进程、超时后子进程持有管道不挂起、cwd、环境变量剔除
- POSIX sh 回退（无 `pwsh` 的 Linux/macOS）：退出码与 stderr、头部 + 尾部截断并整份落盘、超时杀进程组、cwd、`Applier` 全链路；PowerShell 语法用例在只有 `sh` 的主机上自动跳过
- MCP 协议与真实 stdio 子进程、provider 适配器（本地 HTTP mock）、限流退避
- 稳定 finding ID（与行号/严重级别/路径写法无关、同标题稳定去重）
- 每文件记录与只追加不截断的历史（120 条写入读回仍是 120 条）、运行记录、resume（未变文件 0 次模型调用；换模型照样复用并留 `resumed` 记录；文件改动后重扫；中断后续跑只补未完成文件）
- 范围（`working` / `ref` 临时 git 仓库实跑；无 git 时 `working` 对比最新快照、`ref` 接受快照 id / auditId；无快照覆盖全部；坏 ref 给出明确失败）
- 复核三态（`confirmed` / `fixed` / `false-positive`）与结论落盘；按 finding ID 对齐（改标题但回传 id 仍确认；同类同行号但不同标题不再误配）；重复复核走缓存 0 次模型调用；审计进行中拒绝复核
- Markdown / JSON 导出（含 `decisions` 段）；`contextFile` 走 user 消息的 nonce 围栏（不进 system 提示词、伪造围栏被拆、项目外路径可读、缺失或超限直接报错）；模型伪造 `file` 路径回落
- 大改动门禁：超过 `userDecisionLines` 的提案变成决策（问题 / 改动大小 / 改动内容 / 改动原因） `apply` 写入并留审批记录 `skip` 不动文件 `custom` 带用户原话重跑 fixer `escalate_fix` 把待审批升级给用户 小改动仍直走审批队列；MCP 三个新工具全链路
- 大文件分段：180k 字符的文件按行切块审计、finding 行号换算回绝对行号、日志记 `file_chunked`；超过提示窗口的文件改用窗口补丁修复（窗口提示含绝对行号、只提供 `request_patch_file`、补丁拼回整文件且 diff 只覆盖改动行、越界/无变化/受保护文件被拒）
- 跨文件上下文：import 图摘要（导出符号、依赖及其导出名、导入者调用点）进入 scout / reviewer 的 DATA 块
- 脱敏高熵检测：24 字符以上、4.4 bit/字符、混合字母数字的随机串被遮盖 普通代码与十六进制摘要保持可读
- 原子写：`writeVerifiedSync` 句柄校验 + 临时文件 + `fsync` + inode 复核 + `rename` 不留临时文件 符号链接只写根内目标；`removeVerifiedSync` 哈希不符不删；`Applier` 的 apply 与 revert 都走这套
- HTTP / SSE 传输：`POST /mcp` JSON-RPC（含批量与通知 202）、`GET /mcp` SSE 流与心跳、`/health`、Bearer 鉴权（常量时间比较）、只接受 `application/json`（415）且拒绝非本机 `Origin`（403）、请求体 413、在途 429、未知路由 404
- 命令输出：头尾保留 + 省略标记 + 完整流落盘与路径回传 上限可配；4 MiB 以内的文件都按行分段审计（含 120k 字符单行切片）`maxStepsPerAgent` 默认 20
- 其他：`get_findings` 分页；`fake` provider 可关闭 / 限制请求保留；默认预算 1,000,000；`openVerified` 读路径校验

另用真实 OpenAI 兼容端点（`deepseek-v4.1-flash`）跑通完整流程：4 个发现全部 `fix-applied` 最终文件同时保留 4 个修复 第一次真实运行暴露的并发覆盖问题已修复并加了回归测试

打包产物也做过安装验证：`npm pack` 后在临时目录安装 tarball bin 握手、`tools/list`、`get_skill`、库导入和完整假模型审计都正常

完整测试清单见 [docs/TESTING.md](docs/TESTING.md)

## 当前限制

### 硬性上限与已知取舍

- **单文件上限**：超过 `maxFileBytes`（默认 4 MiB）的文件跳过并标记 `too-large` 低于上限但超过提示窗口（60,000 字符）的文件：扫描按行分段（每段标 `part i/n, lines A-B` finding 行号自动换算回绝对行号 超长单行会切成多段并都记作同一行）；修复走**窗口补丁模式**——只把 finding 前后能装进 30,000 字符的行（带绝对行号）交给 fixer 模型用 `request_patch_file(startLine, endLine, replacement)` 回补丁 core 拼回完整文件再生成 diff 窗口模式下不再提供整文件写入工具
- **跨文件上下文**：scout / reviewer 的提示词里附带 import 图摘要（本文件导出符号、它 import 了谁及其导出名、谁 import 了它以及调用点行） 放在同一个 nonce 围栏的 DATA 块里 单个文件最多 6,000 字符
- **命令输出**：留在内存里的上限是 `maxCommandOutputBytes`（默认 64 KiB 头一半尾一半）超出时中间一行 `… N bytes omitted; full output: <相对路径> …` 并标记 `truncated` 完整字节流始终写入 `<root>/.nu0vo/commands/<requestId>.stdout.log` 与 `.stderr.log` 子模型可以用 `read_file` 读回来 命令结果里也会带上这两个路径
- **MCP 上限全部可调**：请求体 `NU0VO_MCP_MAX_LINE_BYTES`（默认 4 MiB 超出 413）、在途请求 `NU0VO_MCP_MAX_INFLIGHT`（默认 64 超出 429 + `-32000`）、响应 `NU0VO_MCP_MAX_RESPONSE`（默认 400,000 字符 超出换成提示：用 `get_findings` 的 `limit`/`offset` 分页或 `export_report` 落盘）
- **单 agent 步数**：`maxStepsPerAgent` 默认 20 `maxToolCallsPerAgent` 默认 12 `maxFixFindings` 默认 10 `tokenBudget` 默认 1000000（`0` 为不限）——都可调 超限即停止；`userDecisionLines` 默认 40（`0` 关闭大改动门禁）
- **写路径已原子化**：`writeVerifiedSync` 从已打开的句柄读内容并核对哈希 新内容写到同目录临时文件并 `fsync` `rename` 前再核对一次 `dev`/`ino`；文件在中途被换 → `StaleWriteError` → 批准作废（`stale`） 读路径用 `openVerified` 做同样的句柄校验 `revert` 走同一套路径 `fake` provider 默认保留请求供测试断言 可用 `fakeOptions: { keepRequests: false }` 或 `maxRetained` 限制

## License

本项目采用 [Apache License 2.0](LICENSE) 版权声明见 [NOTICE](NOTICE)

```
Copyright 2027 Nu0vo
```

---

<p align="center">
  Made by Nu0vo ·
  <a href="https://nu0vo.xyz">nu0vo.xyz</a>
</p>
