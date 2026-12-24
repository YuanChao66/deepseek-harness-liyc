---
description: "risk-monitor Host 生命周期编排、服务与持久化端口、配置快照与重载服务、管理员命令服务与用例、风险聚合事务协调器、工具调用服务、审计记录构造器与结构化生命周期错误。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-application

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-application` 保存 risk-monitor Host 应用层：通过显式端口执行生命周期编排、配置快照与重载服务、处理配置、补跑、风险生命周期与提案审查命令的管理员命令服务、带窗口计算、周期状态机与补跑的确定性巡检调度器、风险聚合事务协调器、带 PII 脱敏与结构化日志的工具调用服务、保留服务、带租约与并发预算的任务管理器、无副作用的任务状态查询、事件标准化与生命周期服务、规则求值与风险评分、持久化求值并提交风险事实与证据的规则 profile 求值服务、MySQL 业务数据采集规划与编排、应用日志采集与只读查询、带报告触发 Outbox 规划的只读风险查询、SSH 与 HTTP 组件指标采集、八类组件指标集、测试夹具指标解析器、覆盖率评估、生产映射门禁，以及结构化生命周期错误。它不做 I/O，也不注册任何 Cordis 服务、工具或事件。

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

`PersistenceTransactionCoordinator.commitRiskAggregate` 在单个 SQLite 事务中写入一个 `RiskEvent`、其 `RiskCycle`、状态转换、Evidence 版本、`RiskEventHistory` 行、攻击事件与关联、Outbox 行，以及存储为保留 `audit_log` 行的 Journal 逻辑记录。协调器在写入前校验聚合归属，并把此前已提交的相同聚合作为重放返回而不重复写行；它还接受已有写事务，按 Journal 记录数校验 `expectedVersion`，以 `RISK_MONITOR_ACTIVE_CYCLE_EXISTS` 拒绝第二个活动周期，并记录评估幂等标记，使相同评估重放时不重复追加转换、历史或 Evidence。`verifyJournal` 检查 Journal 版本唯一、连续且有持久化风险事件支撑。

### 风险生命周期

`RiskLifecycleService.applyEvaluation` 只接受由契约模式校验的评估事实，目标状态与实体关系字段会被拒绝。它按固定配置快照读取 `risk` 设置；首次 `HIT` 时在同一个聚合事务中创建 `RiskEvent`、`TRIGGERED` `RiskCycle`、Evidence 与历史记录；无事件时的 `NO_HIT` 或 `INSUFFICIENT_DATA` 不创建任何实体；已有事件时按冻结的周期转换表处理：`HIT` 使 `NORMAL` 转 `TRIGGERED`、持续 `HIT` 使 `TRIGGERED` 转 `ONGOING`，在 `NORMAL` 数据质量下连续 `requiredNoHitWindows` 个 `NO_HIT` 窗口后恢复，`INSUFFICIENT_DATA` 转入 `UNKNOWN`，恢复后再次命中创建新 `TRIGGERED` 周期并用 `previousCycleId` 与 `reopenSource` 指向原周期。无论分数高低，`HIT` 都重置连续无命中计数；`PENDING` 与 `NORMAL` 周期不会自动恢复；每次状态变化同时写入转换行与带规则引用、操作者、时间和审计引用的 `RiskEventHistory`。完全相同的评估重放返回已存储的 `RiskEvent` 与 `RiskCycle`，`replayed: true`，且转换、历史与 Evidence 为 `null`，不会返回未持久化的记录。管理员方法 `closeRiskCycle`、`reopenRiskCycle`、`observeRiskEvent`、`resolveUnknown`、`confirmPendingAbnormal` 与 `markUnknown` 执行状态机、乐观并发 `expectedVersion`、单活动周期与历史周期不重开规则；接受与拒绝的操作都写审计，且从不删除 `RiskEvent`、Evidence 或 Proposal。这些方法属于应用服务，在 Host 组合后经 `AdminCommandService` 可达，不暴露给 Agent。

### 攻击事件关联

`AttackEventService` 维护 AttackEvent 聚合，但不单独执行状态转换。`planRuleHitAssociation` 在固定 `attackAssociation` 配置生效时于评估事务内运行：复用已有效关联到触发 RiskEvent 的 AttackEvent，或窗口内同类型的最新未关闭事件，否则新建事件；风险事件尚未关联时追加 `AUTO` 关联，合并 Evidence 引用与最新 `lastSeenAt`，并根据关联的 RiskEvent 与 RiskCycle 推导状态与严重度。`linkRiskEvent` 追加带依据、置信度、操作者与原因的 `MANUAL` 关联，拒绝重复的有效人工关联，且不改动已有自动关联；`invalidateLink` 用 `validTo` 标记关联失效，并根据剩余有效关联重新推导事件，不改变关联的 RiskEvent 或 RiskCycle。`RiskLifecycleService` 在风险聚合事务中提交计划好的攻击事件变更，并审计 `attack.association`、`attack.link`、`attack.link.invalidate` 与 `attack.derivation` 记录，被拒绝的操作标记为 `REJECTED`；已配置关联但缺少 `AttackEventService` 时以 `RISK_MONITOR_ATTACK_ASSOCIATION_UNAVAILABLE` 失败。

### Proposal 生命周期

`ProposalService` 根据规则命中评估创建 Proposal，并管理其人工审查生命周期。`planRuleHitProposal` 在评估事务内运行：选择带 `proposalType` 的最高优先级命中规则，按固定 `proposalCatalog` 校验类别、类型与主体目标类型，并按风险周期、主体与提案类型去重。`manageProposal` 处理 `CREATE_DRAFT`、`APPEND_VERSION`、`SUBMIT` 与 `WITHDRAW`：`ruleRefs` 由服务端从固定快照的命中规则或配置规则中选出，拒绝 Agent 传入规则引用；`APPEND_VERSION` 仅对同意图替换先前版本，不同意图创建版本 1 的新 Proposal；`SUBMIT` 写入 `submittedAt` 并按 `proposalExpiry.submittedTtl` 计算确定性 `expiresAt`；已提交 Proposal 不得原地覆盖，版本冲突以 `RISK_MONITOR_VERSION_CONFLICT` 失败。`expireDueProposals` 是确定性且幂等的扫描，用 `EXPIRE` 转换使到期的 `SUBMITTED` Proposal 过期。`recordReview` 只追加 `ACKNOWLEDGED`、`DISMISSED` 或 `NEEDS_MORE_INFO` 审查记录，不改变 Proposal、风险周期、分数、严重度或证据；`proposalVersion` 过期时以 `RISK_MONITOR_VERSION_CONFLICT` 拒绝，不存在 `APPROVED` 或 `REJECTED` 状态，不执行动作，`NOTIFY` 仅作为建议。接受与拒绝的操作都写审计。

### 配置快照与热更新

`ConfigService` 通过 `BusinessConfigPort` 加载业务配置，用冻结模式与交叉引用检查校验，为 DSH 运行时配置、业务配置与调度计算规范化 SHA-256 哈希，并通过 `ConfigSnapshotContentPort` 保存不可变的 `ConfigSnapshot` 行及旁路内容。`activateInitialSnapshot` 在存储打开后复用完全相同的活动快照，或创建版本 1。`reload` 校验新配置；校验失败时保留活动快照、记录警告与 `REJECTED` 审计；成功时在配置存储中原子比较 `expectedVersion`，把旧活动快照标为 `SUPERSEDED`，并在同一事务中插入新活动快照与审计记录。`rollback` 校验目标快照保存的内容与凭证引用，然后创建新活动版本并把 `rolledBackFrom` 设为旧活动快照；目标行保持不变，旧活动行变为 `ROLLED_BACK`。`bindNewWork` 与 `resolveBinding` 为新创建的任务和周期固定当前活动快照。每次读取内容都会重新读取旁路文件并把规范化哈希与快照行比较，因此缺失或被篡改的内容会以 `CONFIG_SNAPSHOT_CONTENT_INVALID` 失败，而不是返回缓存数据。可选的 `CredentialReferencePort` 校验会报告缺失的凭证引用。`CredentialAdapter` 在 `CredentialProviderPort` 之上实现该端口：每次访问都解析当前值，通过 `describe` 校验已配置引用而不解析值；当提供者缺失或引用缺失、未配置、为空或无效时，以结构化错误和 `REJECTED` 审计记录失败关闭。DSH 凭证服务不提供过期或撤销信号；适配器支持提供者返回的可选 `expiresAt` 时间戳，对已过期凭证以 `CREDENTIAL_EXPIRED` 拒绝；已撤销或不可用的引用解析不到值，并在下一次访问时失败关闭。轮换审计只记录引用名、签名密钥 id 与变更类型；管理员签名密钥基线在快照激活或重载时建立，已跟踪引用在重载间累积，基线建立失败会在下一个更新事件重试。适配器拒绝签名密钥环中的私钥 PEM 材料。`ConfigService` 从 `sources[].credentialRef`、`targets[].credentialRef`、`notification.webhook.credentialRef` 与 `admin.signingKeyRef` 收集引用；Host 组合提供该适配器。`ConfigService` 还在激活前校验内嵌的源与组件映射，校验失败时以 `RISK_MONITOR_BUSINESS_CONFIG_INVALID` 拒绝且不写入快照，并把已提交快照 id 写到每个源与清单；读取快照时会校验这些绑定。

### 管理员命令

`AdminCommandService.handle` 校验 `admin_command` 信封与载荷哈希，对相同 `commandId` 与载荷返回已存结果，对冲突载荷以 `IDEMPOTENCY_CONFLICT` 拒绝，检查 `allowedCommands` 与 `authMode`，拒绝重放 nonce，原子领取命令与 nonce，分派操作，并最终写入命令状态、结果、错误与审计引用。`CONFIG_RELOAD` 与 `CONFIG_ROLLBACK` 委托给 `ConfigService`。Host 组合了风险生命周期与提案审查处理器时，`RISK_CYCLE_CLOSE`、`RISK_CYCLE_REOPEN`、`RISK_CYCLE_OBSERVE_START` 与 `UNKNOWN_RESOLVE` 委托给 `RiskLifecycleService`，`PROPOSAL_REVIEW_RECORD` 委托给 `ProposalService`；信封的 `reason` 与 `expectedVersion` 必须与载荷一致，风险与状态失败最终写为 `REJECTED` 工具错误，处理器缺失时作为不支持的操作失败关闭。`CYCLE_CATCHUP` 委托给可选补跑处理器，否则通过 `src/admin-use-cases.ts` 交给 `InspectionCycleCatchUpService`；`TASK_CANCEL` 以及未注入处理器的风险或提案命令通过 `src/admin-use-cases.ts` 中的 `ADMIN_COMMAND_HANDLERS` 注册表运行，在单个 `PersistencePort.runWriteTransaction` 中校验 `expectedVersion`、应用领域状态机转换、写入聚合，并追加 `ADMIN` 审计记录。被拒绝的命令行与其 `REJECTED` 审计记录以原子方式持久化，结果为 `NOT_FOUND`、`CONFLICT` 或 `VALIDATION_ERROR`；已存在 `commandId` 的冲突载荷会写入 `admin.command.idempotency_conflict`，但不替换已存命令或其结果。`TASK_CANCEL` 对 `QUEUED` 或 `RUNNING` 任务写入协作取消请求（`cancelRequestedAt`、`cancelReason` 与递增版本），把最终 `CANCELLED` 转换留给 Worker 检查点。意外失败会回滚事务、只记录失败码，并以 `admin.command.failed` 审计记录把命令最终置为 `UNKNOWN`。管理员运行时配置或持久化不可用时，处理器以 `AUTHORIZATION_ERROR` 失败关闭并写入 `REJECTED` 审计记录；非法信封在抛出错误前也会写入审计。签名校验与目录 ACL 执行由基础设施 `AdminCommandAdapter` 实现。

### 巡检周期与确定性调度

`InspectionCycleBindingService.bindWindow` 用 `scheduleId`、`windowStart` 与 `windowEnd` 计算 `inspection_cycle` 幂等键。该键已有周期时原样返回原周期及原快照；新窗口绑定当前活动快照，并创建带快照 ID 与调度哈希的 `PENDING` 或 `MISSED` 周期；同一窗口的哈希冲突会抛出 `IDEMPOTENCY_CONFLICT`。`ScheduleWindowCalculator` 按业务时区为 `every`、`daily`、`weekly`、`cron` 与 `rrule` 触发器计算半开 `[start, end)` 窗口，持久化 UTC 时刻，跳过不存在的 DST 本地时间，并对重复本地时间取较早时刻；cron 使用 `@deepseek-ai/dsh-util-time` 的五字段 Vixie 子集，rrule 接受该包的 RFC 5545 子集，缺少 `DTSTART` 时合成业务时区 1970-01-01T00:00。`InspectionScheduler` 实现 `SchedulerPort`：启动时从已持久化周期恢复，首次启用创建当前窗口，当 `missedWindowPolicy` 为 `MARK_MISSED` 时把更早的未处理窗口标记为 `MISSED` 并告警，按 `catchUpPolicy` 只创建最近一个未处理窗口，并在恢复完成后启动一个定时器；它不使用工具、LLM 调用、Agent 会话或 `ctx.schedule` 回调，进程中只允许一个调度器运行。`InspectionCycleStateMachine` 应用冻结的 `INSPECTION_CYCLE_TRANSITIONS` 表，对非法转换以 `ILLEGAL_TRANSITION` 拒绝。`InspectionCycleCatchUpService` 处理显式 `CYCLE_CATCHUP`：按活动调度校验指定窗口，把缺失窗口创建为带 `catchUp`、创建者为 `ADMIN` 的 `BACKFILL` 周期，复用 `MISSED` 周期并以 `catchUp` 转入 `RUNNING`，原样返回已有的 `PENDING` 或 `RUNNING` 周期，对其他终态以 `CYCLE_WINDOW_CONFLICT` 拒绝。

### 工具服务

`ToolService.invoke` 返回统一工具信封。运行时未就绪时返回 `PLUGIN_NOT_READY` 错误信封并写入 `REJECTED` 审计记录；就绪后通过 contracts 包校验输入与输出，并把单个用例委托给 `ToolUseCasePort`。可选的 `redactor` 在工具输出、警告、错误消息与日志字段返回或写入前进行保护；仍含明文 PII 或凭证的值会以 `RISK_MONITOR_PII_PLAINTEXT` 被拒绝。每次调用都会记录结构化关联字段（`traceId`、`correlationId`、`taskId`、`cycleId` 与 `configSnapshotId`），并写入带 `paramsHash`、`AGENT` 角色、以会话 ID 为 `actorId`、以工具名为 `action` 的审计记录。`buildAuditRecord` 填充冻结的 `AuditRecord` 字段，包括可选的变更前后状态与 PII 级别，`RiskMonitorConfigError`、`RiskMonitorBusinessConfigError`、`RiskMonitorLockConflictError` 与 `RiskMonitorLifecycleError` 均继承 `HarnessError`。可选的 `configSnapshotIdProvider` 会在工具信封与审计记录中记录当前活动快照 ID。

### 保留与 PII

`RetentionService.run` 根据活动业务配置的 `retention.evidenceDays` 计算 Evidence 截止时间，按从旧到新列出到期版本，先归档，再在事务中删除每个版本并写入带归档哈希（不含归档文件系统路径）的 `SYSTEM` 的 `retention.evidence.delete` 审计记录；随后列出到期 PII 令牌，写入 `SYSTEM` 的 `retention.pii_vault.purge` 审计记录，并仅在该审计写入成功后删除列出的每个令牌。该服务通过 `ConfigService.getActiveBusinessConfig` 读取已解析的活动业务配置，自身不启动定时调度。

### 任务管理与状态查询

`TaskManager` 在写事务中把每个任务持久化为 `QUEUED`，推导周期与非周期任务的幂等键，并对键相同且输入哈希相同的请求返回已有任务；周期任务键相同但输入哈希不同时抛出 `IDEMPOTENCY_CONFLICT`。`claimTask` 只在业务配置的全局与分类型并发预算内接纳任务，把过期租约标记为 `UNKNOWN`，并记录租约、尝试次数与审计；`heartbeatTask`、`updateProgress`、`completeTask` 与 `releaseTask` 要求当前租约持有者。`requestCancel` 记录协作取消，`checkpointCancellation` 完成取消任务，超过 `deadlineAt` 的完成请求得到 `TIMED_OUT`。`QueryTaskStatusService` 无副作用地读取任务或巡检周期，返回分离的 `taskStatus` 与 `collectionStatus`（含 `PARTIAL` 覆盖原因）；`QueryTaskStatusUseCase` 路由 `query_task_status` 并委托其他工具名。

### 事件标准化与生命周期

`events.ts` 把墙钟与带偏移时间戳规范化为 UTC，按半开窗口计算业务时段，构造五类事件 DTO 载荷，在不改写原始时间戳的前提下标记时间顺序偏差，按数据源、表、主键与源版本生成幂等键，并把映射后的源数据行与系统指标样本标准化为 `Event` 记录，其 `DataQuality` 独立于采集状态与事件状态。`EventLifecycleService` 在单个持久化事务内接收 Event：拒绝原地修改，把完全相同的重放作为 `DUPLICATE` 返回且不新增行，在源版本变化时创建新 Event 版本并把此前已接受的版本标记为 `SUPERSEDED`，保留 `QUARANTINED` 事件等待 `ACCEPT` 或 `REJECT` 处置，并执行迟到数据策略：阈值内记录递增的重算版本并保留配置的历史数量，超过阈值则丢弃事件、写审计记录并调用告警接收器。`PersistencePort`、`PersistenceWriteTransaction` 与 `PersistenceSnapshotReader` 提供 Event、EventLifecycle 与审计记录的读写；`RiskMonitorEventError` 携带事件错误码。

### 指标计算与 `calculate_metrics`

`calculateMetrics` 从半开 `[start, end)` UTC 窗口内已接受的标准化事件计算 `Metric` 行；`normalizeToUtc` 用配置的业务时区解析本地墙钟窗口边界。非派生指标匹配 `event:<EVENT_TYPE>[.<field>]` 输入引用；`COUNT` 与 `RATE` 统计匹配事件数，`RATIO` 用前两个引用的计数相除，其余聚合（`SUM`、`AVG`、`MAX`、`MIN`、`P50`、`P90`、`P95`、`P99`）以精确十进制运算读取声明的数值字段。缺失输入产生 `value: null` 与 `PARTIAL` 质量而不是零，除零产生 `INVALID` 质量，声明 `valueFormat: DECIMAL_STRING`（或读取十进制字符串字段）的指标按声明精度保存定点字符串。每个结果记录 `sampleCount`、`dataQuality`、`calculationId`、`calculationVersion` 与 `sourceVersions`；派生指标在输入指标上求值 `formulaRef`，并以 `metric:<key>` 源版本记录血缘。`lateData.threshold` 内的事件被纳入并推进计算版本，超过阈值的事件被排除并产生警告与 `LATE_DATA_DROPPED` 告警。`CalculateMetricsUseCase` 路由 `calculate_metrics`：校验窗口与引用，解析指标 profile 与依赖闭包，在单个事务中写入每个指标及审计记录，对相同计算幂等重放而不新增行，保留当前版本加 `lateData.recalcVersionRetention` 个历史版本，写入 `metric.recalculated` 与 `metric.version_pruned` 审计记录，并把其他工具名委托给回退用例。生产指标公式仍属 TBD-003。

`BaselineService` 从已持久化的 `Metric` 行计算单个指标序列的带版本简单历史均值。其配置（`window`、`minSamples`、`freezePolicy`、`exclusionPolicy`）位于指标定义的 `baseline` 块。历史窗口在当前窗口开始之前结束；质量非 `NORMAL` 的样本、缺失值，以及在 `EXCLUDE_FLAGGED_ABNORMAL` 下与 `TRIGGERED`、`ONGOING` 或 `RECOVERED` 的 `RiskCycle` 重叠的样本被排除。在 `FREEZE_ON_ACTIVE_RISK` 下，活动 `RiskCycle` 把历史窗口冻结在该周期最早的 `createdAt`，冻结点之后计算的迟到样本被忽略。纳入样本少于 `minSamples` 时返回 `UNKNOWN` 与 `value: null`，且没有版本。版本对算法、序列标识、配置、历史窗口、冻结点与纳入样本做哈希。`calculate_metrics` 把可用版本记为 `sourceVersions['baseline:<metricKey>']` 并写入 `baseline.calculated` 审计记录；规则级基线比较仍属 R3。

### 规则求值与评分

`evaluateRuleSet` 在一个窗口内基于指标结果与事件记录求值已解析规则集，返回每条规则的 `HIT`、`NO_HIT` 或 `INSUFFICIENT_DATA` 结果、规则集版本、输入指标版本与数据质量；`parseRuleEvaluationRequest` 严格拒绝 Agent 传入规则选择或结果覆盖字段（如 `score`、`severity`、`priority`）的请求。`evaluateRiskScoring` 直接使用该求值结果而不重新求值，按风险类型分组命中，并在每个风险类型内计算 `min(100, max(rule.score) + multiHitBonus * (n - 1))`，同规则去重，`multiHitBonus` 按风险类型解析（默认 10，合法范围 0–20）。`NO_HIT` 与 `INSUFFICIENT_DATA` 风险类型的 `score` 与 `severity` 为 `null`；`severity` 用配置的分段从 `score` 映射，且 `HIT` 不因低分而改变命中状态。`EvaluationService` 输出的评估级 `score`/`severity` 为命中风险类型中的最高值，不是跨类型加权聚合；03 §4.7 未定义该聚合，属实现选择。Proposal 选择把带非空 `proposalType` 的命中规则按主体与 `proposalType` 分组，每组保留最高优先级规则，优先级相同按 `ruleId` 升序，同一主体跨风险类型也只返回一个同 `proposalType` 的 Proposal；`proposalType` 为空的命中不产生 Proposal，全部命中规则保留在 `matchedRules` 中。结果记录 `ruleSetVersion`、`scoreFormulaVersion`、`configSnapshotId`、`window`、`inputMetricVersions` 与内容派生的 `evaluationVersion`，因此相同输入与版本产生一致结果，规则、阈值、公式、分段、加成或快照变化会产生新的评估版本而不覆盖历史。评分不持久化评估记录也不注册工具；评估持久化与风险提交由同包的 `EvaluationService` 完成，`evaluate_risk_rules` 的 Host 工具处理器仍属于 #38。

### 规则配置档评估服务

`EvaluationService.evaluate` 用严格契约 schema 与 `parseRuleEvaluationRequest` 校验 `evaluate_risk_rules` 输入，对格式错误的请求、`DRAFT` 或 `RETIRED` 规则配置档、超出 `effectiveFrom`/`effectiveTo` 生效区间的配置档、多个主体 id 以及请求窗口与巡检周期窗口不一致的情况以 `VALIDATION_ERROR` 拒绝；未知规则配置档以 `NOT_FOUND` 失败。服务在给定 `input.cycleId` 时从该巡检周期解析治理快照，否则使用当前生效快照，因此配置热更新只影响新建周期。它用 `validateRuleSet` 校验所选配置档的规则，为评估窗口读取已持久化指标与事件（基线、移动平均、序列与区间表达式按需扩展读取范围），用 `evaluateRuleSet` 求值配置档，并用 `evaluateRiskScoring` 为 `HIT` 结果评分；`NO_HIT` 与 `INSUFFICIENT_DATA` 不携带分数或严重程度，缺失指标产生 `INSUFFICIENT_DATA` 而不是 `NO_HIT`。`evaluationId` 由 `computeIdempotencyKeyHash('rule_evaluation', { ruleSetVersion, metricResultVersions, entityScope, window })` 确定性派生；完全相同的重放返回已存评估，不重写风险事实、证据或审计记录。评估通过 `putEvaluation` 持久化，绑定的巡检周期回写 `evaluationId`。命中时，服务创建或更新 `RiskEvent`，用 `applyTransition` 与 `updateRecoveryStreak` 打开或转换 `RiskCycle`，通过 `prepareEvidence` 与 Vault 追加一个 `Evidence` 版本，并通过 `PersistenceTransactionCoordinator.commitRiskAggregates` 在同一事务中提交所有命中与恢复聚合、评估行及 `rule_evaluation.completed` 审计记录，同时填入 `riskRefs` 与 `evidenceRefs`。新建风险周期从绑定快照的 `risk.requiredNoHitWindows`（默认 2）取得恢复阈值，并在该数量的连续数据质量 `NORMAL` 的 `NO_HIT` 窗口后自动恢复（FR-RISK-006），之后的 `HIT` 会打开由 `previousCycleId` 链接的新周期。`metricResultRef` 作为追溯引用记录在 `inputRefs` 中；指标按评估窗口从已持久化的指标序列读取。

### Evidence 聚合与只追加版本

`EvidenceService.append` 通过 `PersistenceTransactionCoordinator.commitRiskAggregate` 在单个 SQLite 事务中写入风险事件、其风险周期、状态转换、一个新的 Evidence 版本、一条追加审计记录与一条待投递通知 Outbox 行；Journal 行是逻辑提交记录。Evidence 只追加：修正会追加下一个连续版本，带 `supersedes: "<evidenceId>@<previousVersion>"` 与自己的审计引用；原地覆盖已有版本会被拒绝，完全相同的重试会重放已存行而不再写入。`prepareEvidence` 通过可注入的 `EvidenceVault` 脱敏配置的 PII 字段（`MASK` 替换为 `***`，`HASH` 替换为加盐的 `h_` 摘要，`TOKENIZE` 把值存入 Vault 并返回 `tok_` 令牌），推导 `piiLevel`，拒绝原始日志行、原始 SQL 与脱敏后仍残留的明文 PII，在脱敏后把 `summary` 限制在 512 字符以内，按受控相对引用格式与前缀白名单校验 `contentRef`，并把 `contentHash` 解析为被引用内容的 SHA-256；哈希或实质字段变化会追加新版本而不是修改旧版本。通知投递由独立的 Outbox 行跟踪，因此投递失败或缺失都不会删除 Evidence。

### SSH 组件指标采集

`SshCollectionService.collect` 只接受逻辑标识（目标 id、组件、可选固定快照 id 与已声明模板参数值），解析该工作固定的配置快照，并使用目标映射中登记的带版本命令模板。`bindSshCommand` 按类型、枚举、模式与长度校验已声明参数，拒绝 shell 元字符、路径穿越与未声明占位符，并渲染单引号 argv 词元；不安全模板在建立任何连接前被拒绝。服务每次运行通过 `CredentialAdapter` 重新解析凭证引用，用固定端点构造 `SshConnectionSpec`，取映射与模板超时和字节上限的较小值，并把传输委托给 `SshSourceClientFactory`。主机密钥不匹配任何已配置指纹时以 `HOST_KEY_MISMATCH` 失败。连接、超时、输出上限与解析失败按映射的 `failureMapping` 路由到 `TASK_ERROR` 或 `DATA_QUALITY`；`DATA_QUALITY` 的输出上限失败返回带 `BYTE_LIMIT` 的 `PARTIAL` 且不调用解析器，`DATA_QUALITY` 的解析失败或解析器缺失、版本不匹配、抛错、空结果返回带 `PARSE_FAILED` 的 `PARTIAL` 而不是空成功。成功输出按精确的 `parserId` 与 `parserVersion` 解析，并通过 `EventLifecycleService` 标准化为系统指标事件。开始、完成、失败与目标健康审计记录携带模板与解析器版本及主机密钥校验结果，但不含凭证、原始输出或主机地址。

### HTTP 组件指标采集

`HttpCollectionService.collect` 只接受逻辑标识与已声明模板参数值，解析该工作固定的配置快照，并使用目标映射中登记的带版本只读 HTTP GET 模板。`bindHttpRequest` 按类型、枚举、模式与长度校验已声明参数，拒绝不安全值、路径穿越与未声明占位符，并对参数值做百分号编码；不是 `GET` 且未声明 `readOnly: true` 的模板在任何请求前被拒绝。服务每次运行通过 `CredentialAdapter` 重新解析凭证引用，用固定端点构造 `HttpRequestSpec`，取映射、模板与端点超时、字节与速率限制的最小值，并把传输委托给 `HttpSourceClientFactory`。只有配置的 HTTPS 端点主机与地址白名单内的目标可用；基础设施适配器执行 TLS 校验，每次尝试解析并固定已校验地址，拒绝重定向，并阻止回环、私有、链路本地与元数据地址，只有 `TEST_FIXTURE` 来源放宽回环与私有地址。超时、速率限制、状态码、TLS、地址、重定向、输出上限与解析失败按映射的 `failureMapping` 路由到 `TASK_ERROR` 或 `DATA_QUALITY`；`DATA_QUALITY` 的输出上限失败返回带 `BYTE_LIMIT` 的 `PARTIAL` 且不调用解析器，`DATA_QUALITY` 的解析失败或解析器缺失、版本不匹配、抛错、空结果返回带 `PARSE_FAILED` 的 `PARTIAL` 而不是空成功。成功输出按精确的 `parserId` 与 `parserVersion` 解析，并通过 `EventLifecycleService` 标准化为系统指标事件；响应原文不离开解析器，也从不进入模型或 Agent。开始、完成、失败与目标健康审计记录携带模板与解析器版本、TLS 校验结果与计数，但不含 URL、Header、凭证或响应体。

### 八类组件指标映射

contracts 包的 `COMPONENT_REQUIRED_METRICS` 固定 `JAVA`、`TOMCAT`、`REDIS`、`MYSQL`、`NGINX`、`DOCKER`、`ZOOKEEPER` 与 `APACHE` 的最小指标集；`JAVA`、`TOMCAT`、`NGINX` 与 `APACHE` 接受 `SSH` 或 `HTTP` 采集，`REDIS`、`MYSQL`、`DOCKER` 与 `ZOOKEEPER` 只接受 `SSH`。`createTestFixtureComponentMetricParserRegistry` 为形如 `{ "metrics": { ... } }` 的 `TEST_FIXTURE` JSON 文档注册 `parser-<component>@1` SSH 与 HTTP 解析器；缺失的必需指标会被省略，因此事件标准化存储 `null` 值并标记 `PARTIAL` 质量与 `METRIC_MISSING`，而不是零。`evaluateComponentCoverage` 从已持久化的系统指标观测推导 `ComponentCoverage`，不做探测：没有映射时为 `NOT_CONFIGURED`，目标停用时为 `NOT_ENABLED`，记录了失败或必需指标缺失、非 `NORMAL` 时为 `COLLECTION_FAILED`，没有近期成功观测时为 `STALE`，只有全部必需指标存在、为 `NORMAL` 且新鲜时才为 `NORMAL`。`evaluateComponentMappingGate` 与 `validateProductionComponentMappings` 拒绝 `TEST_FIXTURE` 来源、测试夹具解析器、模板或源标识、缺失映射、停用映射与无效清单；`ConfigService` 在加载、重载、回滚与读取快照时执行生产门禁。生产端点、模板、解析器与字段映射仍属于 TBD-002/G1 工作，测试夹具不能替代生产验收。

### MySQL 业务数据采集

`planMySqlCollectionQuery` 只校验配置的查询模板而不执行模板文本，在 schema 批准的表与字段白名单上生成单条参数化 `SELECT`，绑定带 overlap 窗口与主键并列条件的 `updated_at`（或数值）水位；对非 MySQL 源、非只读源、未授权表或列以及任意 SQL 以结构化错误拒绝。`CollectionService.collect` 在运行时解析凭证引用，通过 `MySqlSourceClientFactory` 打开只读源客户端，把每个映射行标准化为 `TransactionEvent`、`LoginEvent` 或 `ApiAccessEvent`，并把接收委托给 `EventLifecycleService`，从而沿用 C3 的幂等、源版本替代与迟到数据语义。检查点只在所有已处理事件提交后的持久化事务中写入，因此持久化与检查点推进之间崩溃时会从旧水位恢复并幂等重放；增量查询使用带 overlap 的复合水位游标，`RECONCILE` 扫描授权表并在映射的删除语义允许时把缺失行标记为 tombstone。行数、字节与时间上限返回带 `ROW_LIMIT`、`BYTE_LIMIT` 或 `QUERY_TIMEOUT` 原因的 `PARTIAL`，已持久化的行保留；解析失败报告为带 `PARSE_FAILED` 的 `PARTIAL` 而不是空结果；每次开始、完成、失败、检查点、tombstone、健康状态与启停动作都写入审计记录，不含凭证或原始敏感值。`enableSource` 与 `disableSource` 把源状态持久化到审计记录，停用的源在打开连接前以 `SOURCE_DISABLED` 失败关闭。

### 应用日志采集与查询

`ApplicationLogCollectionService.collect` 只处理 `logSources` 中的 `MYSQL_LOG_TABLE` 日志源；`SSH_FILE` 源在打开任何连接前以 `SOURCE_NOT_MYSQL` 失败，因此 V1 从不调度 SSH 文件采集。服务校验配置的表映射、查询模板、字段白名单与水位列，每次运行通过 `CredentialAdapter` 解析凭证引用，执行单条参数化只读 MySQL 查询，把映射行标准化为 `ApplicationLogEvent` 记录，并把接收委托给 `EventLifecycleService`，使重复采集返回重复项而不是新事实。`errorClass` 由配置的级别、logger 前缀与消息子串规则确定性赋值；带 `errorClass` 的已存事件通过审计记录登记一个 `APP_LOG_ERROR` 风险输入，不创建风险事件。`WINDOW` 采集在提交已处理事件的同一事务中推进检查点，`BACKFILL` 从不推进；行数、字节与时间上限返回 `PARTIAL`，每次开始、完成、失败、检查点、健康状态与风险输入动作都写审计，不含凭证、SQL 或原始日志文本。

`ApplicationLogQueryService.query` 只接受逻辑 `logSourceId` 与过滤条件；主机、路径、命令与 SQL 字段被输入模式拒绝。默认范围是 `[now-1h, now)`，应用配置的单源与全局范围上限，超过 24 小时以 `LIMIT_EXCEEDED` 失败；`limit` 默认 100、上限 500。`keyword` 最多 256 字符且只拒绝换行与控制字符：在 MySQL 中绑定为位置参数，在 SSH 中绑定为单个模板参数，从不解释为路径、shell 文本或正则表达式。`levels`、`logger` 与 `traceId` 过滤返回条目；MySQL 用 keyset 游标分页，SSH 用 offset 游标分页，无效或跨源游标以 `CURSOR_INVALID` 失败。轮转、截断、非法编码、解析失败以及字节或行数上限返回 `truncated: true` 与 `PARTIAL` 数据质量，而不是看似完整的结果。消息经脱敏与截断，查询不写文件、事件、检查点或风险变更，审计记录只含逻辑引用与过滤计数，不含 keyword、凭证、路径、命令或原始消息。

`CollectApplicationLogsUseCase` 与 `QueryApplicationLogsUseCase` 路由 `collect_application_logs` 与 `query_application_logs`。采集用例创建幂等的异步任务而不打开连接，把 `SSH_FILE` 源作为仅查询源拒绝，并接受 `WINDOW` 或显式 `BACKFILL` 范围；查询用例委托 `ApplicationLogQueryService`，对其他工具名回退到采集用例。

### 风险查询与报告触发

`RiskQueryService.query` 通过固定读快照服务 `query_risks` 的 `RISK_EVENT`、`RISK_CYCLE`、`ATTACK_EVENT` 与 `EVIDENCE_REF` 查询，不改变风险、证据、周期、任务或 Outbox 状态。它用 contracts 模式校验输入与输出，应用 `status`、`severity`、作用于 `updatedAt`（证据为 `computedAt`）的半开 `timeRange`、`subjectType` 与 `subjectId` 过滤，并拒绝 `queries.sortWhitelist` 之外的任何 `sort`。`limit` 默认取 `queries.limits.risksDefault`（即工单的 `defaultLimit`，样例中为 50），上限为 `queries.limits.risksMax`（即工单的 `maxLimit`，样例中为 200）；超过上限时以 `LIMIT_EXCEEDED` 失败。结果用绑定查询类型、排序与过滤条件的键集游标分页；格式错误、来自其他查询或过期的游标以 `CURSOR_INVALID` 失败。`EVIDENCE_REF` 只返回证据摘要，绝不返回证据正文、原始事件、原始日志或 `contentRef`；每条摘要按配置的 `pii` 分类与通用敏感值模式脱敏，并截断到 512 字符。任一返回证据为 `TOKENIZED` 时 `redactionLevel` 为 `TOKENIZED`，任一为 `MASKED` 或脱敏改变了摘要时为 `PARTIAL`，否则为 `NONE`。每次查询写一条 `risk.query` 审计记录，包含查询类型、含游标哈希的参数哈希、结果数量、脱敏级别与错误码，绝不包含原始摘要、PII 或完整过滤值。

`RiskLifecycleService` 在提交生命周期变更的同一个 `RiskAggregateCommit` 事务内写入 `report-requested` Outbox 行。`reportTrigger` 配置可全局或按触发器启停：新 RiskEvent 触发 `newRisk`；自动恢复关闭周期触发 `recovery`，恢复禁用时触发 `cycleCompleted`；人工关闭触发 `manualClose`，人工关闭禁用时触发 `cycleCompleted`；把 `UNKNOWN` 解决为 `RECOVERED` 触发 `cycleCompleted`；重开与状态更新不触发。每个生命周期事件最多写入一行 Outbox，按 `manualClose`、`recovery`、`cycleCompleted`、`newRisk` 顺序取第一个已启用的候选触发器。该行携带确定性 `outboxId`、`report-request` 载荷引用与规范哈希、`configSnapshotId`，以及来自固定配置快照与证据版本的 `sourceVersions`；重复处理同一生命周期事件会复用已有行而不是重复写入。触发器不调用 LLM；报告生成属于 Q1。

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
| `src/admin-commands.ts` | 校验信封、领取命令与 nonce、分派全部九个管理员操作，并把风险生命周期与提案审查命令路由到对应服务的 `AdminCommandService` |
| `src/admin-use-cases.ts` | 九个管理员命令的应用用例，包含事务、`expectedVersion` 与审计语义 |
| `src/inspection-cycle-binding.ts` | 按周期窗口幂等键固定快照的 `InspectionCycleBindingService` |
| `src/schedule-window.ts` | 按业务时区计算 every/daily/weekly/cron/rrule 窗口的 `ScheduleWindowCalculator` |
| `src/inspection-cycle-state-machine.ts` | 应用冻结周期转换表的 `InspectionCycleStateMachine` |
| `src/inspection-cycle-catchup.ts` | 处理显式管理员补跑的 `InspectionCycleCatchUpService` |
| `src/inspection-scheduler.ts` | 负责恢复、错过窗口策略与单实例定时器的 `InspectionScheduler` |
| `src/persistence.ts` | `PersistencePort`、Journal 与租约类型，以及 `PersistenceTransactionCoordinator` |
| `src/lifecycle.ts` | `LifecycleOrchestrator` 启动、关闭、回滚与状态机 |
| `src/tool-service.ts` | 工具信封构造、就绪门禁、输入输出校验、脱敏、结构化日志、审计与用例委托 |
| `src/retention-service.ts` | `RetentionService`：归档并删除到期 Evidence 且记录审计、清理到期 PII 令牌 |
| `src/task-manager.ts` | `TaskManager`：异步入队、幂等、租约、预算、进度、截止时间与取消 |
| `src/query-task-status.ts` | 无副作用状态查询的 `QueryTaskStatusService` 与 `QueryTaskStatusUseCase` |
| `src/audit.ts` | 为工具与生命周期事件构造 `AuditRecord` |
| `src/errors.ts` | 结构化 `HarnessError` 子类、风险生命周期错误码与锁持有者元数据 |
| `src/risk-lifecycle.ts` | `RiskLifecycleService`：评估到风险映射、恢复计数、周期转换、历史、Evidence 与管理员周期操作 |
| `src/risk-query.ts` | `RiskQueryService`：只读风险、周期、攻击事件与证据引用查询，含过滤、白名单排序、键集游标、脱敏与审计 |
| `src/attack-association.ts` | `AttackEventService`：规则命中关联、人工关联、关联失效、推导状态与严重度及审计 |
| `src/proposals.ts` | `ProposalService`：规则命中创建提案、草稿与版本管理、提交、撤回、过期扫描、审查记录及审计 |
| `src/events.ts` | 时间戳规范化、事件 DTO 构造、映射行与指标标准化、幂等、状态与生命周期转换、迟到数据判定 |
| `src/event-lifecycle.ts` | `EventLifecycleService` 接收、版本化、替代、隔离处置、迟到重算与丢弃告警以及审计记录 |
| `src/metric-calculation.ts` | `resolveMetricSelection` 与 `calculateMetrics`：事件窗口指标计算、十进制聚合、派生公式、数据质量、血缘与迟到事件排除 |
| `src/metric-tools.ts` | `CalculateMetricsUseCase`：`calculate_metrics` 校验、幂等持久化、版本保留、审计记录与丢弃告警 |
| `src/baseline.ts` | `BaselineService`、历史窗口选择、异常样本排除、活动风险冻结、版本哈希与基线审计记录 |
| `src/rule-engine.ts` | `evaluateRuleSet`、请求解析、规则集版本与规则求值结果聚合 |
| `src/scoring.ts` | `evaluateRiskScoring`：按风险类型聚合分值、严重度、提案选择与评估版本 |
| `src/evaluation.ts` | `EvaluationService`：规则配置档选择、快照绑定、确定性评估标识、评估持久化，以及同事务风险/证据提交 |
| `src/evidence.ts` | `EvidenceService` 与 `prepareEvidence`：只追加 Evidence 版本、基于 Vault 的 PII 脱敏、摘要上限、内容哈希、审计与 Outbox 记录 |
| `src/collection-ports.ts` | MySQL 源客户端、连接规格、查询请求/结果与结构化源客户端错误端口 |
| `src/mysql-collection.ts` | `planMySqlCollectionQuery` 表与列授权、模板校验、参数化 SQL 生成与复合水位游标处理 |
| `src/collection-service.ts` | `CollectionService` 增量与对账采集、持久化后检查点、行上限、tombstone、源启停、健康状态与审计记录 |
| `src/ssh-collection-ports.ts` | SSH 连接规格、绑定命令、执行结果、源客户端/工厂、解析器注册表与结构化 SSH 客户端错误端口 |
| `src/ssh-collection.ts` | `bindSshCommand` 模板校验与参数绑定，以及 `SshCollectionService` 快照固定的 SSH 采集、失败路由、指标接收与审计 |
| `src/http-collection-ports.ts` | HTTP 请求规格、绑定后的 GET 请求、执行结果、源客户端/工厂、解析器注册表与结构化 HTTP 客户端错误端口 |
| `src/http-collection.ts` | `bindHttpRequest` 模板校验与参数绑定，以及 `HttpCollectionService` 快照固定的 HTTP 采集、失败路由、指标接收与审计 |
| `src/component-metric-parsers.ts` | 八类组件的 `TEST_FIXTURE` 指标解析器与合并的 SSH/HTTP 解析器注册表 |
| `src/component-coverage.ts` | `evaluateComponentCoverage` 从已持久化系统指标观测推导 `ComponentCoverage` |
| `src/component-mapping-gate.ts` | `evaluateComponentMappingGate` 与 `validateProductionComponentMappings`，拒绝测试夹具与不完整生产映射 |
| `src/application-log.ts` | 应用日志消息脱敏与截断、确定性 `errorClass` 映射、带轮转与编码检测的 SSH 日志输出解析，以及 keyword 模板绑定 |
| `src/application-log-collection.ts` | `planApplicationLogCollectionQuery` 与 `ApplicationLogCollectionService`：白名单 MySQL 日志表采集、带检查点的接收与 `APP_LOG_ERROR` 风险输入登记 |
| `src/application-log-query.ts` | `ApplicationLogQueryService`：只读 MySQL 与 SSH 日志查询，执行范围与上限、游标、部分结果、脱敏与审计 |
| `src/application-log-tools.ts` | `CollectApplicationLogsUseCase` 与 `QueryApplicationLogsUseCase` 工具路由与异步任务受理 |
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

C1 在现有持久化事务面上加入 `TaskManager` 与任务状态查询；并发预算来自业务配置，并在每次领取时重新读取。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 默认用例适配器路由 `query_task_status`、`query_risks`、`collect_application_logs`、`query_application_logs` 与 `calculate_metrics`；其余业务工具在对应工作流票实现之前仍返回结构化 `INTERNAL_ERROR`。
- `EvaluationService` 持久化规则求值，并在 `HIT` 时提交风险事件、周期、转换与证据；`evaluate_risk_rules` 的 Host 工具处理器与工具路由属于 #38。`metricResultRef` 作为可追溯引用保留在 `inputRefs` 中，指标按求值窗口从已持久化指标行解析，而不是依赖生产方特定的结果句柄。
- MySQL 采集支持 `TRANSACTION`、`LOGIN` 与 `API_ACCESS` 事件的业务表映射，以及 `MYSQL_LOG_TABLE` 应用日志源。生产表与列映射依赖 TBD-001 与 G1，`errorClass` 字典依赖 TBD-011，样例配置是 `TEST_FIXTURE` 源。真实 MySQL 集成测试由 `RISK_MONITOR_MYSQL_TEST_URL` 门控，未配置 MySQL 测试库时跳过。Host 运行时尚未从部署配置解析 MySQL 端点 profile；测试与嵌入调用方提供 `mysqlClientFactory`。
- `query_application_logs` 只支持配置的 `MYSQL_LOG_TABLE` 与 `SSH_FILE` 逻辑源；`SSH_FILE` 源仅用于查询，会被 `collect_application_logs` 与定时采集拒绝。生产 SSH 日志源依赖 TBD-001 与 G1。
- SSH 采集提供带版本命令模板绑定与服务、基础设施 `ssh2` 适配器与仅测试用命令模板；生产端点、命令模板、解析器与字段映射依赖 TBD-002 与 G1，`TEST_FIXTURE` 测试夹具不能替代生产验收。把 `collect_system_metrics` 执行接入 Host 工具用例仍属于工具工作流票。
- HTTP 采集提供带版本 GET 模板绑定与服务、基础设施 HTTPS 适配器以及仅测试用模板与 fixture；生产端点、HTTP 模板、解析器与字段映射依赖 TBD-002 与 G1，`TEST_FIXTURE` 测试夹具不能替代生产验收。把 `collect_system_metrics` 执行接入 Host 工具用例仍属于工具工作流票。
- 凭证解析已在 `CredentialAdapter` 中实现：`ConfigService` 通过 `CredentialReferencePort` 校验凭证引用，Host 组合把它接入可选的 DSH `credentials` 服务。该服务缺失时，任何已配置引用都会让启动与重载失败关闭。密钥值永不持久化；运行时会为已跟踪引用的 `credentials/reference-updated` 事件写轮换审计。管理员签名校验、目录 ACL 检查、命令与结果文件以及崩溃恢复由基础设施 `AdminCommandAdapter` 实现。
- 规则求值与评分在 `src/rule-engine.ts` 与 `src/scoring.ts` 中实现；定时周期执行属于 C9。本包提供配置、风险生命周期、提案审查、补跑、任务取消与命令处理器。
- 权威持久化由基础设施包实现；P5 提供 PII 脱敏与 vault 端口、SQLite 审计持久化与保留服务。保留通过 `RetentionPort.run` 显式调用；定时调度触发、外部日志投递与完整的 TBD-012 PII 字段分类仍待后续处理。
- `query_risks` 由 `RiskQueryService` 通过 Host 运行时工具服务提供；从 `report-requested` Outbox 行生成报告属于 Q1，通知投递属于 Q2。schema v4 的 `outbox` 表保存 `configSnapshotId` 与 `sourceVersions`，因此 `report-requested` 行的这两个字段可从 SQLite 读回。
- 冻结的 schema v1 `event` 与 `event_lifecycle` 表不保存 `piiLevel`、`auditRef`、`configSnapshotId` 与 `sourceVersions`；读回时把 `piiLevel` 推导为 `NONE`、把 `auditRef` 取为生命周期引用，并从 `ingestedAt` 推导 `createdAt`/`updatedAt`。令牌化载荷值及其 `TOKENIZED` 分类只存在于内存。迟到重算记录为带版本的审计请求；实际指标重算版本属于 R1。冻结的 schema v1 `metric` 表同样没有 `piiLevel`、`auditRef`、`configSnapshotId` 与 `sourceVersions` 列，因此指标读回把 `piiLevel` 推导为 `NONE`、把 `auditRef` 取为 `calculationId`，并从 `computedAt` 推导 `createdAt`/`updatedAt`。指标计算覆盖事件引用指标与派生指标；`BaselineService` 从已持久化指标行推导简单历史均值基线，不设专用表，而规则级基线比较、评分、证据聚合与求值编排分别由 `src/rule-engine.ts`、`src/scoring.ts`、`src/evidence.ts` 与 `src/evaluation.ts` 实现。`BaselineService` 只实现 `HISTORICAL_MEAN`；`MOVING_AVERAGE` 作为不支持项被拒绝。
