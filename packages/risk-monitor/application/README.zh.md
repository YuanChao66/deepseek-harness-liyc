---
description: "risk-monitor Host 生命周期编排、服务与持久化端口、风险聚合事务协调器、工具调用服务、审计记录构造器与结构化生命周期错误。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-application

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-application` 保存 risk-monitor Host 应用层：通过显式端口执行既定启动与关闭顺序的生命周期编排器、由 Host 插件与基础设施适配器实现的端口接口、把单个风险聚合与逻辑 Journal 记录一起提交的持久化事务协调器、按冻结契约校验输入输出并写审计记录的工具调用服务、把任务持久化为异步任务并处理幂等、租约、取消、截止时间与并发预算的任务管理器、无副作用的查询任务状态服务、把采集事件标准化并持久化、版本化与处置的事件标准化辅助函数与事件生命周期服务，以及结构化生命周期错误。它不做 I/O，也不注册任何 Cordis 服务、工具或事件。

## 目录

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## 使用本包

### 生命周期编排

`LifecycleOrchestrator` 按顺序执行 `LIFECYCLE_START_STEPS`：`config.resolve`、`businessConfig.loadAndValidate`、`lock.acquire`、`storage.openAndMigrate`、`storage.restore`、`storage.rebuildIndexes`、`storage.coordinateRecovery`、`scheduler.start`、`tools.registerAll`、`admin.start`、`readiness.markReady`。关闭时先标记运行时未就绪，再按顺序执行 `LIFECYCLE_STOP_STEPS`：`scheduler.stopAcceptingSchedules`、`scheduler.stopClaimingTasks`、`scheduler.drainInFlightOrReleaseLeases`、`storage.flushOutbox`、`tools.unregisterAll`、`admin.stop`、`storage.close`、`lock.release`。启动失败会停止接收工作并按逆序释放资源；锁冲突在抛出 `RiskMonitorLockConflictError` 之前写入一条 `SYSTEM` 审计记录。

### 端口

`LifecyclePorts` 汇集 `RuntimeConfigPort`、`BusinessConfigPort`、`DirectoryLockPort`、`StoragePort`、`SchedulerPort`、`ToolRegistrarPort`、`AdminWatcherPort`、`ReadinessPort`、`AuditPort`、`ClockPort`、`IdGeneratorPort` 与 `LoggerPort`。`StoragePort.restore` 返回 `RecoverySummary`，列出待处理任务、Outbox 与 Inbox 行、周期以及过期租约，但不改变数据库状态；`StoragePort.rebuildIndexes` 重建索引，`StoragePort.coordinateRecovery` 根据该摘要协调被中断的工作。`PersistencePort` 扩展 `StoragePort`，提供串行写事务、固定快照读、风险事件与风险周期读取、任务与巡检周期写入、Journal 重放、任务租约与取消操作、Outbox 与 Inbox 转换、索引重建与导出。`releaseTaskLease` 只在调用方给出当前持有者时释放租约。每个端口都是后续里程碑注入权威适配器的接缝。

### 持久化事务协调器

`PersistenceTransactionCoordinator.commitRiskAggregate` 在单个 SQLite 事务中写入一个 `RiskEvent`、其 `RiskCycle`、状态转换、Evidence 版本、攻击事件与关联、Outbox 行，以及存储为保留 `audit_log` 行的 Journal 逻辑记录。协调器在写入前校验聚合归属，并把此前已提交的相同聚合作为重放返回而不重复写行；`verifyJournal` 检查 Journal 版本唯一、连续且有持久化风险事件支撑。

### 工具服务

`ToolService.invoke` 返回统一工具信封。运行时未就绪时返回 `PLUGIN_NOT_READY` 错误信封并写入 `REJECTED` 审计记录；就绪后通过 contracts 包校验输入与输出，并把单个用例委托给 `ToolUseCasePort`。`buildAuditRecord` 填充冻结的 `AuditRecord` 字段，`RiskMonitorConfigError`、`RiskMonitorBusinessConfigError`、`RiskMonitorLockConflictError` 与 `RiskMonitorLifecycleError` 均继承 `HarnessError`。

### 任务管理与状态查询

`TaskManager` 在写事务中把每个任务持久化为 `QUEUED`，推导周期与非周期任务的幂等键，并对键相同且输入哈希相同的请求返回已有任务；周期任务键相同但输入哈希不同时抛出 `IDEMPOTENCY_CONFLICT`。`claimTask` 只在业务配置的全局与分类型并发预算内接纳任务，把过期租约标记为 `UNKNOWN`，并记录租约、尝试次数与审计；`heartbeatTask`、`updateProgress`、`completeTask` 与 `releaseTask` 要求当前租约持有者。`requestCancel` 记录协作取消，`checkpointCancellation` 完成取消任务，超过 `deadlineAt` 的完成请求得到 `TIMED_OUT`。`QueryTaskStatusService` 无副作用地读取任务或巡检周期，返回分离的 `taskStatus` 与 `collectionStatus`（含 `PARTIAL` 覆盖原因）；`QueryTaskStatusUseCase` 路由 `query_task_status` 并委托其他工具名。

### 事件标准化与生命周期

`events.ts` 把墙钟与带偏移时间戳规范化为 UTC，按半开窗口计算业务时段，构造五类事件 DTO 载荷，在不改写原始时间戳的前提下标记时间顺序偏差，按数据源、表、主键与源版本生成幂等键，并把映射后的源数据行与系统指标样本标准化为 `Event` 记录，其 `DataQuality` 独立于采集状态与事件状态。`EventLifecycleService` 在单个持久化事务内接收 Event：拒绝原地修改，把完全相同的重放作为 `DUPLICATE` 返回且不新增行，在源版本变化时创建新 Event 版本并把此前已接受的版本标记为 `SUPERSEDED`，保留 `QUARANTINED` 事件等待 `ACCEPT` 或 `REJECT` 处置，并执行迟到数据策略：阈值内记录递增的重算版本并保留配置的历史数量，超过阈值则丢弃事件、写审计记录并调用告警接收器。`PersistencePort`、`PersistenceWriteTransaction` 与 `PersistenceSnapshotReader` 提供 Event、EventLifecycle 与审计记录的读写；`RiskMonitorEventError` 携带事件错误码。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/ports.ts` | 生命周期步骤常量与全部 Host 端口接口 |
| `src/persistence.ts` | `PersistencePort`、Journal 与租约类型，以及 `PersistenceTransactionCoordinator` |
| `src/lifecycle.ts` | `LifecycleOrchestrator` 启动、关闭、回滚与状态机 |
| `src/tool-service.ts` | 工具信封构造、就绪门禁、输入输出校验、审计与用例委托 |
| `src/task-manager.ts` | `TaskManager`：异步入队、幂等、租约、预算、进度、截止时间与取消 |
| `src/query-task-status.ts` | 无副作用状态查询的 `QueryTaskStatusService` 与 `QueryTaskStatusUseCase` |
| `src/audit.ts` | 为工具与生命周期事件构造 `AuditRecord` |
| `src/errors.ts` | 结构化 `HarnessError` 子类与锁持有者元数据 |
| `src/events.ts` | 时间戳规范化、事件 DTO 构造、映射行与指标标准化、幂等、状态与生命周期转换、迟到数据判定 |
| `src/event-lifecycle.ts` | `EventLifecycleService` 接收、版本化、替代、隔离处置、迟到重算与丢弃告警以及审计记录 |
| `src/index.ts` | 公共再导出 |

编排器只认识端口，从不导入基础设施代码。协调器负责原子的风险聚合写入与 Journal 记录，但把 SQLite 细节留给持久化端口。工具处理只做参数校验、就绪判断、幂等哈希记录、审计与单个用例调用；业务规则留在领域层。

</details>

-----

<a id="further-exploration"></a>
## 进一步阅读

- [Contracts 包](../contracts/README.zh.md) — 工具模式、信封、错误码、审计对象与配置模式。
- [Infrastructure 包](../infrastructure/README.zh.md) — 端口的默认适配器。
- [Host 插件包](../plugin/README.zh.md) — 组合本层的 `risk-monitor-host` 入口。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

启动与关闭步骤列表遵循需求 02 §2.5 与工单 #9；02 §6.1 在注册工具之前启动管理员 watcher，与 §2.5 和工单 #9 冲突，因此编排器先注册工具再启动 watcher。`tests/lifecycle.spec.ts` 用记录顺序的端口替身断言精确步骤顺序；改动顺序需要同时更新测试与规格。P2 在不改变生命周期顺序的前提下加入持久化端口与协调器；基础设施包提供 SQLite 实现。

C1 在现有持久化事务面上加入 `TaskManager` 与任务状态查询；并发预算来自业务配置，并在每次领取时重新读取。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 默认用例适配器把 `query_task_status` 路由到 `QueryTaskStatusService`；其余十个业务工具在业务工作流票实现之前仍返回结构化 `INTERNAL_ERROR`。
- 权威持久化由基础设施包实现；配置快照与热更新、凭证解析、审计与 PII 处理、保留任务以及管理员命令通道属于后续票，通过端口注入。
- 冻结的 schema v1 `event` 与 `event_lifecycle` 表不保存 `piiLevel`、`auditRef`、`configSnapshotId` 与 `sourceVersions`；读回时把 `piiLevel` 推导为 `NONE`、把 `auditRef` 取为生命周期引用，并从 `ingestedAt` 推导 `createdAt`/`updatedAt`。令牌化载荷值及其 `TOKENIZED` 分类只存在于内存。迟到重算记录为带版本的审计请求；实际指标重算版本属于 R1。
