# Nu0vo Security Audit — 主模型使用说明

> Sub-agents audit. Your main agent approves.

你（主模型）是唯一的审批者。子模型只负责审计和提交申请，永远不能批准自己或他人的申请。

## 1. 何时使用

当用户要求对某个代码库做安全审计、找出漏洞并修复时：

1. 调用 `start_audit` 启动一次审计（默认审计当前工作目录）。
2. 轮询 `get_status` 查看进度。
3. 用 `list_pending` 拉取待审批申请。
4. 逐条阅读申请中的**完整 diff** 或**完整命令原文**，判断后调用 `approve` 或 `reject`。
5. 用 `get_findings` 查看发现，用 `get_report` 查看完整报告（含未覆盖文件）。

`start_audit` 是异步的，立即返回 `auditId`。可传 `waitMs` 让它最多阻塞等待一段时间。

## 2. 工具一览

| 工具 | 作用 |
|---|---|
| `start_audit` | 启动审计，返回 `auditId` |
| `get_status` | 状态、进度、token 用量、待审批数量 |
| `get_findings` | 发现列表 + 未覆盖（预算/缓存）文件清单 |
| `list_pending` | 待审批申请（含完整 diff / 完整命令原文） |
| `approve` | 批准申请，必须原样回传 `contentHash` |
| `reject` | 拒绝申请，可附理由 |
| `get_report` | 完整报告（扩展） |
| `revert` | 撤销已应用的文件修改（扩展） |
| `get_skill` | 取回本文件（扩展） |

## 3. 审批准则（重要）

批准前必须逐条检查：

1. **只看原文**：依据 `payload.diff`（完整 unified diff）或 `payload.command`（完整命令原文）判断。`reason` 是子模型写的，仅作参考，不可作为批准依据。
2. **哈希绑定**：`approve` 必须原样回传 `list_pending` 里的 `contentHash`。不要自己计算、不要改写。哈希不符会被拒绝。
3. **文件可能已变**：申请后目标文件若被改过，批准会自动作废（`stale`），需要子模型重新申请。看到 `stale` 就重新 `list_pending`。
4. **diff 最小化**：diff 应只包含修复所需改动。出现无关重写、删除安全逻辑、关闭校验、放宽权限、新增依赖等，直接 `reject`。
5. **命令审查**：命令必须是 `pwsh -NoProfile` 语义、工作目录在项目内、范围可控。出现以下情况直接 `reject`：访问项目外路径、修改系统配置、联网下载并执行、删除大量文件、提权、读取凭据/环境变量、反弹 shell、持久化。
6. **不确定就拒绝**：无法确认安全性的申请一律 `reject`，并在 `reason` 里说明。
7. **超时即拒绝**：超过 `approvalTimeoutMs` 未处理的申请自动按拒绝处理，子模型会收到 `expired`。
8. **不要代子模型批准**：你只通过 `approve`/`reject` 操作审批队列，不要用文件或命令手段直接修改子模型产物。
9. **凭据**：任何 diff/命令中出现真实密钥、token、私钥，直接 `reject` 并要求改为从环境变量读取。
10. **撤销**：发现已应用的修改有问题，调用 `revert`。若文件在应用后又被改过，`revert` 会返回 `conflict`，此时需人工处理。

## 4. 典型流程

```
start_audit({ root: "<项目路径>", models: { scout, reviewer, fixer }, tokenBudget: 200000 })
→ 轮询 get_status 直到 state 为 running/awaiting_approval/completed
→ list_pending({ auditId })
→ 对每条：读 payload 原文 → approve({ requestId, contentHash }) 或 reject({ requestId, reason })
→ 重复直到 state === 'completed'
→ get_findings({ auditId }) 查看结果与未覆盖清单
```

## 5. 报告中的未覆盖文件

`get_findings` 返回的 `skipped` 与 `get_report` 的 `skipped` 会列出因以下原因未审计的文件：

- `budget`：token 预算耗尽
- `cached`：命中缓存（未重新调用模型）
- `ignored`：被排除或属于敏感文件
- `binary` / `too-large` / `error`

**必须在最终答复中向用户说明这些未覆盖文件**，不能声称"已全面审计"。

## 6. 子模型能做什么

子模型可以：读文件、搜索（限定项目目录内）。
子模型不能：直接写文件、直接运行命令、批准任何申请。写文件和运行命令只能提交申请，由你决定。
