---
description: "risk-monitor-host Cordis Host 插件：校验运行时配置、编排带权威 SQLite 持久化的生命周期、提供配置快照与重载处理器、本地管理员命令通道、SQLite 审计、PII 脱敏与 vault、结构化 JSONL 日志、保留服务，并注册十一个 risk-monitor 业务工具。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-plugin

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-plugin` 是 profile 级的 `risk-monitor-host` Cordis 函数插件。它校验运行时配置，通过应用层执行生命周期（业务配置快照、目录锁、SQLite 持久化与恢复、确定性调度器、工具注册、管理员 watcher、就绪），暴露配置服务、管理员命令处理器与 watcher、PII vault 与保留服务，并通过 `ctx.tools.register` 注册十一个业务工具。其默认组合把审计记录持久化到 SQLite、写入脱敏后的结构化 JSONL 日志，并对工具输出与报告脱敏。其清理 effect 在卸载或 HMR 时停止运行时并释放全部句柄。它不创建 MCP Server、私有工具注册表或管理员 Agent 工具。

## 目录

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## 使用本包

### 配置

插件导出 `name = 'risk-monitor-host'`、`inject = ['tools']`、`Config` 与 `apply`。配置只包含 Host 运行时字段：`enabled`、`dataDir`、`sqlitePath`、`businessConfigPath`、`scheduler.enabled`、`admin.{authMode, commandDir, acl, allowedCommands, signingKeyRef, clockSkewSeconds, nonceTtlSeconds}`、`notification.agentTarget.sessionId`、`logLevel` 与 `logging.{maxFileBytes, maxFiles}`。它不携带规则、阈值、指标公式、数据源 SQL 或业务调度窗口；`RuntimeConfigAdapter` 会用严格的 `dshRuntimeConfigSchema` 重新校验原始对象，因此任何这类字段都会导致启动失败。保留周期与其他业务策略留在业务 YAML 中；Host 配置不增加业务阈值。`config/samples/cordis.patch.yml` 是带仅测试用数据目录的 profile patch 样例，并引用示例业务配置。凭证引用字段只接受 DSH POSIX 名称（如 `RISK_MONITOR_MYSQL_RO`）；不符合 POSIX 引用名的值（包括 URL、路径、带斜杠的名称与 PEM 文本）会被拒绝。形态符合 POSIX 的明文密钥无法仅凭语法与引用名区分，因此密钥只能存放在凭证服务中。

### 生命周期

`apply` 从 `runtime.ts` 创建运行时，启动它，并注册一个等待 `runtime.stop()` 的 `ctx.effect` 清理。启动遵循固定端口顺序：`config.resolve`、`businessConfig.loadAndValidate`、`lock.acquire`、`storage.openAndMigrate`、`storage.restore`、`storage.rebuildIndexes`、`storage.coordinateRecovery`、`scheduler.start`、`tools.registerAll`、`admin.start`、`readiness.markReady`。关闭时先标记运行时未就绪，再遵循 `scheduler.stopAcceptingSchedules`、`scheduler.stopClaimingTasks`、`scheduler.drainInFlightOrReleaseLeases`、`storage.flushOutbox`、`tools.unregisterAll`、`admin.stop`、`storage.close`、`lock.release`。默认存储是权威 `SqlitePersistenceAdapter`：`openAndMigrate` 校验并迁移模式且保留迁移前备份，`restore` 读取未完成工作，`rebuildIndexes` 重建索引，`coordinateRecovery` 在注册工具之前协调 RUNNING/UNKNOWN 任务、待处理 Outbox 行、RECEIVED Inbox 行与 RUNNING 巡检周期。存储初始化后，`runtime.persistence` 暴露当前 `PersistencePort`，`runtime.transactions` 暴露绑定到它的 `PersistenceTransactionCoordinator`。同一数据目录上的第二个实例会写入 `SYSTEM` 审计记录并启动失败；工具只在恢复完成后注册，因此就绪前不存在可见业务工具。默认调度器端口是应用层 `InspectionScheduler`：它在 `storage.coordinateRecovery` 之后启动，从已持久化周期恢复错过窗口后再启动单个定时器，在停止或卸载时取消该定时器，并在 `scheduler.enabled` 为 `false` 时不执行任何操作。`runtime.inspectionScheduler` 暴露调度器实例；注入其他调度器覆盖时该值为 `null`。

### 配置快照与管理员命令

`runtime.configService` 加载并校验业务 YAML，在存储打开后激活初始不可变快照，通过对活动版本的比较并交换处理原子 `reload` 与 `rollback`，并通过 `bindNewWork` 与 `resolveBinding` 为新工作固定快照。启动期间校验失败会停止插件；重载期间校验失败会记录警告、写入 `REJECTED` 审计记录并保留活动快照。默认 Host 组合把快照旁路内容保存在 `dataDir/config-snapshots`，并把快照、审计与管理员命令行写入 SQLite。`runtime.adminCommands` 分派全部九个命令：`CONFIG_RELOAD` 与 `CONFIG_ROLLBACK` 委托给 `runtime.configService`；`RISK_CYCLE_CLOSE`、`RISK_CYCLE_REOPEN`、`RISK_CYCLE_OBSERVE_START`、`UNKNOWN_RESOLVE` 与 `PROPOSAL_REVIEW_RECORD` 针对已打开的持久化句柄解析 `ProposalService` 与 `RiskLifecycleService`，自动攻击关联通过 `AttackEventService` 接入，句柄关闭时失败关闭；`CYCLE_CATCHUP` 使用 `runtime.cycleCatchUp`；`TASK_CANCEL` 在单个 SQLite 事务中运行应用用例。`runtime.scheduler` 在 `scheduler.enabled` 为真时启动确定性巡检调度器，并始终启动提案过期扫描，按配置的 `proposalExpiry.sweepInterval` 调用 `ProposalService.expireDueProposals`。`runtime.admin` 默认为 `AdminCommandAdapter`：监视 `admin.commandDir`，在其下创建 `outbox`、`processed` 与 `rejected`，校验目录 ACL（POSIX 仅所有者，Windows 无宽泛写权限主体），`SIGNATURE` 命令通过 `runtime.credentialAdapter` 校验 Ed25519/RFC 8785 签名，`OS_ACL` 命令把 `operator` 与命令文件的 OS 所有者匹配，并要求为不同于 Host 进程账户的独立账户，校验 `issuedAt`、nonce、载荷哈希与命令幂等，把完成结果与非冲突拒绝结果原子写入 `<commandDir>/outbox/<commandId>.json`，把幂等冲突结果写入 `rejected/<commandId>-conflict-<auditRef>.json` 且不覆盖已有结果，按结果归档输入文件，对授予组或其他用户 POSIX 权限的目录直接拒绝而不修改权限，并在启动时把持久化的 `RECEIVED` 或 `PROCESSING` 命令恢复为 `UNKNOWN` 而不重新执行，恢复审计与命令最终化在同一事务中完成。该通道不注册为 Agent 工具，也不暴露网络接口。工具信封及其审计记录携带来自 `runtime.configService` 的当前 `configSnapshotId`。快照内容读取会校验保存的哈希，回滚会重新校验凭证引用。`runtime.credentialAdapter` 每次访问都通过 `ctx.get('credentials')` 获取可选的 DSH `credentials` 服务来解析凭证引用，永不持久化或记录密钥值；服务或引用的凭证不可用时失败关闭。适配器在快照激活或重载时建立管理员签名密钥基线，在重载间累积已跟踪引用，拒绝签名密钥环中的私钥 PEM 条目，并支持提供者返回的可选 `expiresAt` 时间戳（以 `CREDENTIAL_EXPIRED` 拒绝）；DSH 凭证服务不提供过期或撤销信号，已撤销的引用解析不到值时失败关闭。`credentials/reference-updated` 通知的轮换审计只包含引用名、签名密钥 id 与变更类型。

### 审计、PII 与结构化日志

`runtime.audit` 默认为 `SqliteAuditAdapter`，它记录每条审计并把审计记录幂等追加到 `audit_log`；工具调用、配置变更、管理员命令、凭证解析失败与保留操作都通过该端口写入，并区分 `AGENT`、`ADMIN` 与 `SYSTEM` 角色。`runtime.logger` 默认为 `StructuredJsonlLoggerAdapter`，向 `<dataDir>/logs/risk-monitor.jsonl` 写入 `traceId`、`correlationId`、`taskId`、`cycleId`、`configSnapshotId` 与来自 DSH `logLevel` 的 `level`，按 `logging.maxFileBytes` 与 `logging.maxFiles` 轮转，并把脱敏后的行镜像到 Cordis 日志器。`runtime.vault` 是默认 `PiiVaultAdapter`；工具输出、警告、错误消息与日志字段都通过它脱敏，仍含明文 PII 或凭证的输出会以 `RISK_MONITOR_PII_PLAINTEXT` 失败。`runtime.retention.run()` 归档到期 Evidence 并在 `SYSTEM` 审计记录下删除它，同时列出到期 PII vault 令牌，先写入 `SYSTEM` 清理审计记录再删除每个令牌；它需显式调用，不注册周期性触发。

### 工具注册

`ToolRegistrar` 对十一个 `TOOL_NAMES` 逐个调用 `ctx.tools.register`，保存每个注销函数，并在 `unregisterAll` 中全部释放。工具处理通过冻结的工具输入模式校验参数，通过 PII vault 脱敏输出与警告，记录关联的结构化事件，返回统一信封，并为每次调用记录审计；就绪前工具服务返回 `PLUGIN_NOT_READY` 并写入 `REJECTED` 审计记录。管理员通道不注册为 Agent 工具。

默认工具用例适配器把 `query_task_status` 路由到无副作用的 `QueryTaskStatusService`，把 `query_risks` 路由到 `RiskQueryService`，把 `collect_application_logs` 与 `query_application_logs` 路由到应用日志用例；其余七个工具在业务工作流票替换该适配器之前返回 `INTERNAL_ERROR`。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/index.ts` | 函数插件入口：`name`、`inject`、`Config`、`apply` |
| `src/config.ts` | DSH 运行时字段的 Schemastery `Config` 模式 |
| `src/runtime.ts` | 默认适配器组合（SQLite 审计、PII vault、结构化 JSONL 日志器、保留服务、本地管理员命令 watcher）、配置服务与管理员命令处理器、权威持久化句柄、确定性巡检调度器与提案过期调度器，以及生命周期运行时 |
| `src/tool-registrar.ts` | 基于 `ctx.tools.register` 的 `ToolRegistrar` |
| `src/tool-definitions.ts` | 映射到 contracts 输入模式的十一个 `ToolDefinition` |
| `src/readiness.ts` | 工具服务使用的 `ReadinessGate` |
| `src/logger.ts` | 基于 `ctx.logger` 的 `CordisLoggerAdapter`，用作结构化日志镜像 |
| `config/samples/cordis.patch.yml` | 带仅测试用路径的 profile patch 样例 |

入口只导出 Cordis 插件协议符号；内部辅助函数保留在 `./src/*` 后面供测试使用。运行时接受端口覆盖，使 P2–P6 可以在不改变插件入口的情况下注入权威持久化、配置、审计与管理员适配器。

</details>

-----

<a id="further-exploration"></a>
## 进一步阅读

- [Application 包](../application/README.zh.md) — 生命周期编排器、端口与工具服务。
- [Infrastructure 包](../infrastructure/README.zh.md) — 默认适配器。
- [Agent Profile 包](../agent-profile/README.zh.md) — 限制 agent 工具可见性的 `risk-monitor-session-policy`。
- [Contracts 包](../contracts/README.zh.md) — 工具模式、信封与配置模式。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

`tests/composition.host.spec.ts` 通过真实 Cordis Loader 与 Include 插件以及真实 tools 栈加载本插件，验证注册、通过 `entry.update` 停用并重新启用，以及单实例行为。`tests/runtime.spec.ts`、`tests/tool-registrar.spec.ts` 与 `tests/config.spec.ts` 覆盖生命周期顺序、工具注册与清理、配置边界与 P2 持久化句柄。`tests/config-runtime.integration.spec.ts` 覆盖启动非法配置、保留活动快照的重载拒绝、管理员重载与回滚命令、固定快照的周期与任务、并发切换原子性，以及不含密钥的审计记录。`tests/admin-risk-runtime.integration.spec.ts` 覆盖通过 `runtime.adminCommands` 执行的周期关闭、重开、观察启动、UNKNOWN 协调与提案审查，包含 SQLite 持久化、审计、重复重放、重启恢复、提案过期扫描，以及通过运行时工具服务执行的 `query_risks`。`tests/p5-runtime.integration.spec.ts` 组合真实的默认 SQLite 审计适配器、PII vault、结构化 JSONL 日志器与保留服务，覆盖关联的工具与管理员审计、凭证失败审计、输出脱敏、JSONL 日志字段，以及带 PII 令牌清理的 Evidence 归档删除。`tests/p6-admin.integration.spec.ts` 覆盖全部九个管理员命令在真实 SQLite 持久化、命令与结果文件、真实 Loader 签名命令、工具可见性、目录 ACL 失败与崩溃恢复下的端到端执行。持久化行为与崩溃恢复由基础设施包测试覆盖。

</details>

-----

<a id="model-experience"></a>
## Model Experience

Indirectly, through the eleven risk-monitor business tools registered on the Host `tools` service; the tool definitions and contracts package own the model-visible schemas, rendered results, and logged outcomes, and this package adds no prompt section or Session event. Tool results pass through the PII redactor before they reach the model, masking, hashing, or tokenizing configured fields and removing credential patterns.

#### KV Cache effect

None; this package neither assembles nor sends model requests.

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 插件交付生命周期、P2 权威持久化、C1 任务管理器与状态查询、带显式补跑与提案过期扫描的 C9 确定性巡检调度器、P3 配置快照与管理员命令处理器、带自动攻击关联的 L4 管理员风险生命周期与提案审查处理器、P4 凭证适配器、P5 的 SQLite 审计、PII vault 与脱敏、结构化 JSONL 日志与保留服务，以及 P6 本地管理员命令 watcher。默认工具用例适配器路由 `query_task_status`、`query_risks`、`collect_application_logs` 与 `query_application_logs`；其余七个工具在业务工作流票替换默认用例适配器之前返回结构化 `INTERNAL_ERROR`。
- 凭证解析已接入可选的 DSH `credentials` 服务；该服务缺失时，已配置的凭证引用会让启动与重载失败关闭。`credentials/reference-updated` 事件的轮换审计已包含在 P4 中；SQLite 审计、PII 脱敏与 vault、结构化日志已包含在 P5 中；P6 管理员命令 watcher 的签名校验与目录 ACL 执行通过 `AdminCommandAdapter` 接入。V1 持久化提供迁移前备份与恢复演练，不提供全量备份、高可用或时间点恢复。
- 保留只在调用 `runtime.retention.run()` 时执行；周期性保留调度、外部日志投递与完整的 TBD-012 PII 字段分类仍暂缓。
- 样例 `config/samples/cordis.patch.yml` 使用仅测试用路径，不是生产配置；真实业务配置在启动时从 `businessConfigPath` 校验。
