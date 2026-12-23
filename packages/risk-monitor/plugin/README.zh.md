---
description: "risk-monitor-host Cordis Host 插件：校验运行时配置、编排带权威 SQLite 持久化的生命周期、提供配置快照与重载处理器，并注册十一个 risk-monitor 业务工具。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-plugin

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-plugin` 是 profile 级的 `risk-monitor-host` Cordis 函数插件。它校验 DSH 运行时配置，通过应用层执行生命周期（校验业务配置并激活快照、获取单实例目录锁、权威 SQLite 持久化与恢复、启动确定性调度器、注册工具、启动管理员 watcher、就绪），暴露配置服务与管理员命令处理器，并通过 `ctx.tools.register` 注册十一个 risk-monitor 业务工具。其清理 effect 在卸载或 HMR 时停止运行时，并释放工具、锁、watcher、调度器与存储句柄。它不创建 MCP Server、私有工具注册表或管理员 Agent 工具。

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

插件导出 `name = 'risk-monitor-host'`、`inject = ['tools']`、`Config` 与 `apply`。配置只包含 Host 运行时字段：`enabled`、`dataDir`、`sqlitePath`、`businessConfigPath`、`scheduler.enabled`、`admin.{authMode, commandDir, acl, allowedCommands, signingKeyRef, clockSkewSeconds, nonceTtlSeconds}`、`notification.agentTarget.sessionId` 与 `logLevel`。它不携带规则、阈值、指标公式、数据源 SQL 或业务调度窗口；`RuntimeConfigAdapter` 会用严格的 `dshRuntimeConfigSchema` 重新校验原始对象，因此任何这类字段都会导致启动失败。保留周期与其他业务策略留在业务 YAML 中；Host 配置不增加业务阈值。`config/samples/cordis.patch.yml` 是带仅测试用数据目录的 profile patch 样例，并引用示例业务配置。凭证引用字段只接受 DSH POSIX 名称（如 `RISK_MONITOR_MYSQL_RO`）；不符合 POSIX 引用名的值（包括 URL、路径、带斜杠的名称与 PEM 文本）会被拒绝。形态符合 POSIX 的明文密钥无法仅凭语法与引用名区分，因此密钥只能存放在凭证服务中。

### 生命周期

`apply` 从 `runtime.ts` 创建运行时，启动它，并注册一个等待 `runtime.stop()` 的 `ctx.effect` 清理。启动遵循固定端口顺序：`config.resolve`、`businessConfig.loadAndValidate`、`lock.acquire`、`storage.openAndMigrate`、`storage.restore`、`storage.rebuildIndexes`、`storage.coordinateRecovery`、`scheduler.start`、`tools.registerAll`、`admin.start`、`readiness.markReady`。关闭时先标记运行时未就绪，再遵循 `scheduler.stopAcceptingSchedules`、`scheduler.stopClaimingTasks`、`scheduler.drainInFlightOrReleaseLeases`、`storage.flushOutbox`、`tools.unregisterAll`、`admin.stop`、`storage.close`、`lock.release`。默认存储是权威 `SqlitePersistenceAdapter`：`openAndMigrate` 校验并迁移模式且保留迁移前备份，`restore` 读取未完成工作，`rebuildIndexes` 重建索引，`coordinateRecovery` 在注册工具之前协调 RUNNING/UNKNOWN 任务、待处理 Outbox 行、RECEIVED Inbox 行与 RUNNING 巡检周期。存储初始化后，`runtime.persistence` 暴露当前 `PersistencePort`，`runtime.transactions` 暴露绑定到它的 `PersistenceTransactionCoordinator`。同一数据目录上的第二个实例会写入 `SYSTEM` 审计记录并启动失败；工具只在恢复完成后注册，因此就绪前不存在可见业务工具。默认调度器端口是应用层 `InspectionScheduler`：它在 `storage.coordinateRecovery` 之后启动，从已持久化周期恢复错过窗口后再启动单个定时器，在停止或卸载时取消该定时器，并在 `scheduler.enabled` 为 `false` 时不执行任何操作。`runtime.inspectionScheduler` 暴露调度器实例；注入其他调度器覆盖时该值为 `null`。

### 配置快照与管理员命令

`runtime.configService` 加载并校验业务 YAML，在存储打开后激活初始不可变快照，通过对活动版本的比较并交换处理原子 `reload` 与 `rollback`，并通过 `bindNewWork` 与 `resolveBinding` 为新工作固定快照。启动期间校验失败会停止插件；重载期间校验失败会记录警告、写入 `REJECTED` 审计记录并保留活动快照。默认 Host 组合把快照旁路内容保存在 `dataDir/config-snapshots`，并把快照、审计与管理员命令行写入 SQLite。`runtime.adminCommands` 通过冻结的 `admin_command` 契约处理 `CONFIG_RELOAD`、`CONFIG_ROLLBACK`、`CYCLE_CATCHUP`、`RISK_CYCLE_CLOSE`、`RISK_CYCLE_REOPEN`、`RISK_CYCLE_OBSERVE_START`、`UNKNOWN_RESOLVE` 与 `PROPOSAL_REVIEW_RECORD`；对风险与提案操作，它针对已打开的持久化句柄解析 `ProposalService` 与 `RiskLifecycleService`，句柄关闭时失败关闭。管理员运行时配置不可用时，它以带审计的 `AUTHORIZATION_ERROR` 失败关闭。签名校验、ACL 执行、结果文件交付与目录 watcher 传输属于 P6。`runtime.cycleCatchUp` 暴露接入 `CYCLE_CATCHUP` 处理器的应用层补跑服务。工具信封及其审计记录携带来自 `runtime.configService` 的当前 `configSnapshotId`。快照内容读取会校验保存的哈希，回滚会重新校验凭证引用。`runtime.credentialAdapter` 每次访问都通过 `ctx.get('credentials')` 获取可选的 DSH `credentials` 服务来解析凭证引用，永不持久化或记录密钥值；服务或引用的凭证不可用时失败关闭。适配器在快照激活或重载时建立管理员签名密钥基线，在重载间累积已跟踪引用，拒绝签名密钥环中的私钥 PEM 条目，并支持提供者返回的可选 `expiresAt` 时间戳（以 `CREDENTIAL_EXPIRED` 拒绝）；DSH 凭证服务不提供过期或撤销信号，已撤销的引用解析不到值时失败关闭。`credentials/reference-updated` 通知的轮换审计只包含引用名、签名密钥 id 与变更类型。

### 工具注册

`ToolRegistrar` 对十一个 `TOOL_NAMES` 逐个调用 `ctx.tools.register`，保存每个注销函数，并在 `unregisterAll` 中全部释放。工具处理通过冻结的工具输入模式校验参数，返回统一信封，并为每次调用记录审计；就绪前工具服务返回 `PLUGIN_NOT_READY` 并写入 `REJECTED` 审计记录。管理员通道不注册为 Agent 工具。

默认工具用例适配器通过无副作用的 `QueryTaskStatusService` 读取实时持久化句柄来回答 `query_task_status`；其余十个工具在业务工作流票替换该适配器之前返回 `INTERNAL_ERROR`。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/index.ts` | 函数插件入口：`name`、`inject`、`Config`、`apply` |
| `src/config.ts` | DSH 运行时字段的 Schemastery `Config` 模式 |
| `src/runtime.ts` | 默认适配器组合、配置服务、管理员命令处理器、确定性巡检调度器与补跑接线、权威持久化句柄与生命周期运行时 |
| `src/tool-registrar.ts` | 基于 `ctx.tools.register` 的 `ToolRegistrar` |
| `src/tool-definitions.ts` | 映射到 contracts 输入模式的十一个 `ToolDefinition` |
| `src/readiness.ts` | 工具服务使用的 `ReadinessGate` |
| `src/logger.ts` | 基于 `ctx.logger` 的 `CordisLoggerAdapter` |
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

`tests/composition.host.spec.ts` 通过真实 Cordis Loader 与 Include 插件以及真实 tools 栈加载本插件，验证注册、通过 `entry.update` 停用并重新启用，以及单实例行为。`tests/runtime.spec.ts`、`tests/tool-registrar.spec.ts` 与 `tests/config.spec.ts` 覆盖生命周期顺序、工具注册与清理、配置边界与 P2 持久化句柄。`tests/config-runtime.integration.spec.ts` 覆盖启动非法配置、保留活动快照的重载拒绝、管理员重载与回滚命令、固定快照的周期与任务、并发切换原子性，以及不含密钥的审计记录。`tests/admin-risk-runtime.integration.spec.ts` 覆盖通过 `runtime.adminCommands` 执行的周期关闭、重开、观察启动、UNKNOWN 协调与提案审查，包含 SQLite 持久化、审计、重复重放与重启恢复。持久化行为与崩溃恢复由基础设施包测试覆盖。

</details>

-----

<a id="model-experience"></a>
## Model Experience

Indirectly, through the eleven risk-monitor business tools registered on the Host `tools` service; the tool definitions and contracts package own the model-visible schemas, rendered results, and logged outcomes, and this package adds no prompt section or Session event.

#### KV Cache effect

None; this package neither assembles nor sends model requests.

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 插件交付生命周期、P2 权威持久化、C1 任务管理器与状态查询、P3 配置快照与管理员命令处理器、L4 管理员风险生命周期与提案审查处理器、P4 凭证适配器，以及 C9 确定性巡检调度器与显式补跑；其余十个业务工具在业务工作流票替换默认用例适配器之前返回结构化 `INTERNAL_ERROR`。
- 配置快照与热更新（P3）和凭证解析（P4）通过应用端口接入。凭证解析使用可选的 DSH `credentials` 服务；该服务缺失时，已配置的凭证引用会让启动与重载失败关闭。`credentials/reference-updated` 事件的轮换审计已包含在 P4 中；审计与 PII 处理（P5），以及带签名校验、ACL 执行与结果文件交付的管理员命令 watcher 传输（P6）会在后续票中通过应用端口注入。V1 持久化提供迁移前备份与恢复演练，不提供全量备份、高可用或时间点恢复。
- 样例 `config/samples/cordis.patch.yml` 使用仅测试用路径，不是生产配置；真实业务配置在启动时从 `businessConfigPath` 校验。
