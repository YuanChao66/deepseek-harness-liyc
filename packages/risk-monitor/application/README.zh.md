---
description: "risk-monitor Host 生命周期编排、服务与持久化端口、配置快照与重载服务、管理员命令服务与用例、风险聚合事务协调器、工具调用服务、审计记录构造器与结构化生命周期错误。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-application

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-application` 保存 risk-monitor Host 应用层：通过显式端口执行生命周期编排、由 Host 插件与基础设施适配器实现的端口、配置快照、重载、回滚与管理员命令服务及其分派的用例、把单个风险聚合与逻辑 Journal 记录一起提交的持久化协调器、校验输入输出、脱敏 PII 并写审计记录的工具调用服务、归档并删除到期 Evidence 且记录审计并清理到期 PII 令牌的保留服务，以及结构化生命周期错误。它不做 I/O，也不注册任何 Cordis 服务、工具或事件。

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

`LifecyclePorts` 汇集 `RuntimeConfigPort`、`BusinessConfigPort`、`DirectoryLockPort`、`StoragePort`、`SchedulerPort`、`ToolRegistrarPort`、`AdminWatcherPort`、`ReadinessPort`、`AuditPort`、`ClockPort`、`IdGeneratorPort` 与 `LoggerPort`。`StoragePort.restore` 返回 `RecoverySummary`，列出待处理任务、Outbox 与 Inbox 行、周期以及过期租约，但不改变数据库状态；`StoragePort.rebuildIndexes` 重建索引，`StoragePort.coordinateRecovery` 根据该摘要协调被中断的工作。`PersistencePort` 扩展 `StoragePort`，提供串行写事务、固定快照读、风险事件、风险周期、提案与提案评审读写、风险周期版本读取、任务与巡检周期写入、Journal 重放、任务租约与取消操作、Outbox 与 Inbox 转换、索引重建、导出、仅追加审计写入与查询，以及保留清理所需的 Evidence 列举与带审计删除。`PiiRedactorPort` 定义字段策略、掩码、加盐哈希、令牌化、递归值与文本脱敏及明文拒绝；`PiiVaultPort` 增加令牌解析、删除与到期令牌列举；`EvidenceArchivePort` 与 `RetentionPort` 定义先归档后删除及保留运行。`releaseTaskLease` 只在调用方给出当前持有者时释放租约。每个端口都是后续里程碑注入权威适配器的接缝。

### 持久化事务协调器

`PersistenceTransactionCoordinator.commitRiskAggregate` 在单个 SQLite 事务中写入一个 `RiskEvent`、其 `RiskCycle`、状态转换、Evidence 版本、攻击事件与关联、Outbox 行，以及存储为保留 `audit_log` 行的 Journal 逻辑记录。协调器在写入前校验聚合归属，并把此前已提交的相同聚合作为重放返回而不重复写行；`verifyJournal` 检查 Journal 版本唯一、连续且有持久化风险事件支撑。

### 配置快照与热更新

`ConfigService` 通过 `BusinessConfigPort` 加载业务配置，用冻结模式与交叉引用检查校验，为 DSH 运行时配置、业务配置与调度计算规范化 SHA-256 哈希，并通过 `ConfigSnapshotContentPort` 保存不可变的 `ConfigSnapshot` 行及旁路内容。`activateInitialSnapshot` 在存储打开后复用完全相同的活动快照，或创建版本 1。`reload` 校验新配置；校验失败时保留活动快照、记录警告与 `REJECTED` 审计；成功时在配置存储中原子比较 `expectedVersion`，把旧活动快照标为 `SUPERSEDED`，并在同一事务中插入新活动快照与审计记录。`rollback` 校验目标快照保存的内容与凭证引用，然后创建新活动版本并把 `rolledBackFrom` 设为旧活动快照；目标行保持不变，旧活动行变为 `ROLLED_BACK`。`bindNewWork` 与 `resolveBinding` 为新创建的任务和周期固定当前活动快照。每次读取内容都会重新读取旁路文件并把规范化哈希与快照行比较，因此缺失或被篡改的内容会以 `CONFIG_SNAPSHOT_CONTENT_INVALID` 失败，而不是返回缓存数据。可选的 `CredentialReferencePort` 校验会报告缺失的凭证引用。`CredentialAdapter` 在 `CredentialProviderPort` 之上实现该端口：每次访问都解析当前值，通过 `describe` 校验已配置引用而不解析值；当提供者缺失或引用缺失、未配置、为空或无效时，以结构化错误和 `REJECTED` 审计记录失败关闭。DSH 凭证服务不提供过期或撤销信号；适配器支持提供者返回的可选 `expiresAt` 时间戳，对已过期凭证以 `CREDENTIAL_EXPIRED` 拒绝；已撤销或不可用的引用解析不到值，并在下一次访问时失败关闭。轮换审计只记录引用名、签名密钥 id 与变更类型；管理员签名密钥基线在快照激活或重载时建立，已跟踪引用在重载间累积，基线建立失败会在下一个更新事件重试。适配器拒绝签名密钥环中的私钥 PEM 材料。`ConfigService` 从 `sources[].credentialRef`、`targets[].credentialRef`、`notification.webhook.credentialRef` 与 `admin.signingKeyRef` 收集引用；Host 组合提供该适配器。

### 管理员命令

`AdminCommandService.handle` 校验 `admin_command` 信封与载荷哈希，对相同 `commandId` 与载荷返回已存结果，对冲突载荷以 `IDEMPOTENCY_CONFLICT` 拒绝，检查 `allowedCommands` 与 `authMode`，拒绝重放 nonce，原子领取命令与 nonce，并通过 `src/admin-use-cases.ts` 中的 `ADMIN_COMMAND_HANDLERS` 注册表分派操作。`CONFIG_RELOAD` 与 `CONFIG_ROLLBACK` 委托给 `ConfigService`；其余七个操作（`PROPOSAL_REVIEW_RECORD`、`RISK_CYCLE_CLOSE`、`RISK_CYCLE_REOPEN`、`RISK_CYCLE_OBSERVE_START`、`UNKNOWN_RESOLVE`、`CYCLE_CATCHUP` 与 `TASK_CANCEL`）在单个 `PersistencePort.runWriteTransaction` 中作为应用用例运行：校验 `expectedVersion`、应用领域状态机转换、写入聚合，并追加 `ADMIN` 审计记录。被拒绝的命令行与其 `REJECTED` 审计记录以原子方式持久化，结果为 `NOT_FOUND`、`CONFLICT` 或 `VALIDATION_ERROR`；已存在 `commandId` 的冲突载荷会写入 `admin.command.idempotency_conflict`，但不替换已存命令或其结果。`TASK_CANCEL` 对 `QUEUED` 或 `RUNNING` 任务写入协作取消请求（`cancelRequestedAt`、`cancelReason` 与递增版本），把最终 `CANCELLED` 转换留给 Worker 检查点。意外失败会回滚事务、只记录失败码，并以 `admin.command.failed` 审计记录把命令最终置为 `UNKNOWN`。管理员运行时配置或持久化不可用时，处理器以 `AUTHORIZATION_ERROR` 失败关闭并写入 `REJECTED` 审计记录；非法信封在抛出错误前也会写入审计。签名校验与目录 ACL 执行由基础设施 `AdminCommandAdapter` 实现。

### 巡检周期快照绑定

`InspectionCycleBindingService.bindWindow` 用 `scheduleId`、`windowStart` 与 `windowEnd` 计算 `inspection_cycle` 幂等键。该键已有周期时原样返回原周期及原快照；新窗口绑定当前活动快照，并创建带快照 ID 与调度哈希的 `PENDING` 周期。C9 调度器调用本服务；服务本身不启动定时器。

### 工具服务

`ToolService.invoke` 返回统一工具信封。运行时未就绪时返回 `PLUGIN_NOT_READY` 错误信封并写入 `REJECTED` 审计记录；就绪后通过 contracts 包校验输入与输出，并把单个用例委托给 `ToolUseCasePort`。可选的 `redactor` 在工具输出、警告、错误消息与日志字段返回或写入前进行保护；仍含明文 PII 或凭证的值会以 `RISK_MONITOR_PII_PLAINTEXT` 被拒绝。每次调用都会记录结构化关联字段（`traceId`、`correlationId`、`taskId`、`cycleId` 与 `configSnapshotId`），并写入带 `paramsHash`、`AGENT` 角色、以会话 ID 为 `actorId`、以工具名为 `action` 的审计记录。`buildAuditRecord` 填充冻结的 `AuditRecord` 字段，包括可选的变更前后状态与 PII 级别，`RiskMonitorConfigError`、`RiskMonitorBusinessConfigError`、`RiskMonitorLockConflictError` 与 `RiskMonitorLifecycleError` 均继承 `HarnessError`。可选的 `configSnapshotIdProvider` 会在工具信封与审计记录中记录当前活动快照 ID。

### 保留与 PII

`RetentionService.run` 根据活动业务配置的 `retention.evidenceDays` 计算 Evidence 截止时间，按从旧到新列出到期版本，先归档，再在事务中删除每个版本并写入带归档哈希（不含归档文件系统路径）的 `SYSTEM` 的 `retention.evidence.delete` 审计记录；随后列出到期 PII 令牌，写入 `SYSTEM` 的 `retention.pii_vault.purge` 审计记录，并仅在该审计写入成功后删除列出的每个令牌。该服务通过 `ConfigService.getActiveBusinessConfig` 读取已解析的活动业务配置，自身不启动定时调度。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/ports.ts` | 生命周期步骤常量与全部 Host 端口接口 |
| `src/config-service.ts` | `ConfigService`：业务配置校验、不可变快照、原子重载、回滚与快照绑定 |
| `src/config-store.ts` | `ConfigStorePort` 与内存配置、管理员命令及周期存储 |
| `src/admin-commands.ts` | 校验信封、领取命令与 nonce 并分派全部九个管理员操作的 `AdminCommandService` |
| `src/admin-use-cases.ts` | 九个管理员命令的应用用例，包含事务、`expectedVersion` 与审计语义 |
| `src/inspection-cycle-binding.ts` | 按周期窗口幂等键固定快照的 `InspectionCycleBindingService` |
| `src/persistence.ts` | `PersistencePort`、Journal 与租约类型，以及 `PersistenceTransactionCoordinator` |
| `src/lifecycle.ts` | `LifecycleOrchestrator` 启动、关闭、回滚与状态机 |
| `src/tool-service.ts` | 工具信封构造、就绪门禁、输入输出校验、脱敏、结构化日志、审计与用例委托 |
| `src/retention-service.ts` | `RetentionService`：归档并删除到期 Evidence 且记录审计、清理到期 PII 令牌 |
| `src/audit.ts` | 为工具与生命周期事件构造 `AuditRecord` |
| `src/errors.ts` | 结构化 `HarnessError` 子类与锁持有者元数据 |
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

启动与关闭步骤列表遵循需求 02 §2.5 与工单 #9；02 §6.1 在注册工具之前启动管理员 watcher，与 §2.5 和工单 #9 冲突，因此编排器先注册工具再启动 watcher。`tests/lifecycle.spec.ts` 用记录顺序的端口替身断言精确步骤顺序；改动顺序需要同时更新测试与规格。P2 在不改变生命周期顺序的前提下加入持久化端口与协调器；基础设施包提供 SQLite 实现。P3 加入配置快照、管理员命令与周期绑定服务，不增加生命周期步骤；Host 插件在存储打开后调用 `activateInitialSnapshot`。P5 在不增加生命周期步骤的前提下加入 PII 脱敏与 vault 端口、保留服务、带审计的 Evidence 删除与结构化工具日志。P6 在不增加生命周期步骤的前提下加入管理员命令分派注册表与七个非配置用例；基础设施 `AdminCommandAdapter` 提供签名校验、目录 ACL 检查、命令与结果文件以及崩溃恢复。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 工具服务仍把业务用例委托给 `ToolUseCasePort`，在业务工作流票实现之前默认适配器返回结构化 `INTERNAL_ERROR`。
- 凭证解析已在 `CredentialAdapter` 中实现：`ConfigService` 通过 `CredentialReferencePort` 校验凭证引用，Host 组合把它接入可选的 DSH `credentials` 服务。该服务缺失时，任何已配置引用都会让启动与重载失败关闭。密钥值永不持久化；运行时会为已跟踪引用的 `credentials/reference-updated` 事件写轮换审计。管理员签名校验与命令 watcher 传输由基础设施 `AdminCommandAdapter` 实现。
- 规则求值属于 R3，定时周期执行属于 C9；本包提供命令分派与用例，基础设施包提供本地命令文件传输、签名校验与 ACL 执行。
- 权威持久化由基础设施包实现；P5 提供 PII 脱敏与 vault 端口、SQLite 审计持久化与保留服务。保留通过 `RetentionPort.run` 显式调用；定时调度触发、外部日志投递与完整的 TBD-012 PII 字段分类仍待后续处理。
