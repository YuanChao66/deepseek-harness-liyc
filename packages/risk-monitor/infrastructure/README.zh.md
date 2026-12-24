---
description: "risk-monitor 基础设施适配器：目录锁、YAML 业务配置、不可变配置快照内容、带迁移前备份与恢复演练的权威 SQLite 持久化、仅追加审计持久化、本地管理员命令 watcher、PII vault、轮转 JSONL 日志、确定性调度器与系统时钟和标识符。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-infrastructure` 提供 Host 端口适配器：带 PID 与租约陈旧锁清理的单实例目录锁、YAML 业务配置加载器与运行时配置校验器、不可变配置快照内容存储、带事务迁移/迁移前备份/回滚/单写者串行化/快照读取/风险聚合 Journal 记录/任务租约/协作取消/Outbox 与 Inbox 幂等/启动恢复协调/导出与恢复演练的权威 SQLite 持久化、仅追加审计持久化与带审计的 Evidence 保留删除、只读 MySQL、SSH 与 HTTPS 数据源适配器、确定性调度器外壳、带 ACL 检查的本地管理员命令监视器（支持 Ed25519 签名或 OS 身份认证、命令与结果文件、崩溃恢复与审计）、PII vault 与脱敏器、轮转 JSONL 日志、Evidence 归档写入器、系统时钟与标识符生成器，以及不可用用例适配器。

## 目录

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## 使用本包

### 目录锁

`DirectoryLockAdapter` 创建 `dataDir/.risk-monitor.lock`，记录持有者 PID、实例 ID、获取时间、心跳时间与租约到期时间。存活持有者或未到期租约会让第二个实例以 `RiskMonitorLockConflictError` 被拒绝；持有者 PID 已消失或租约过期的陈旧锁会被清理并重试。持有期间心跳定时器续租，`release` 只在文件中的实例 ID 仍匹配时删除文件。

### 配置

`RuntimeConfigAdapter` 通过 `dshRuntimeConfigSchema` 校验原始 Host 配置，拒绝业务规则等未知字段。`YamlBusinessConfigAdapter` 读取 `businessConfigPath` 指向的 YAML 文件，用 `js-yaml` 解析，用 `businessConfigSchema` 校验并运行 `validateBusinessConfig`；任何解析、模式或交叉引用失败都会在启动期间抛出 `RiskMonitorBusinessConfigError`。`FileConfigSnapshotContentAdapter` 把每个不可变业务配置旁路文件保存在 `dataDir/config-snapshots/<sha256(snapshotId)>.json`：首次写入以独占方式创建文件，相同内容重写是幂等的，不同内容重写抛出 `RISK_MONITOR_CONFIG_SNAPSHOT_CONFLICT`，读取时用 `businessConfigSchema` 与 `validateBusinessConfig` 重新校验保存的配置。

### SQLite 持久化

`SqlitePersistenceAdapter`（同时导出兼容别名 `SqliteBootstrapStorageAdapter`）以 WAL 模式用 `node:sqlite` 打开 SQLite 文件，并通过单一连接串行化每次写入。`openAndMigrate` 检查 `schema_migration` 版本与校验和，对已有数据库在应用待执行迁移前创建 `VACUUM INTO` 备份，在单个事务中执行待执行迁移（含索引重建 `REINDEX`、完整性与外键校验），迁移失败时回滚并保留原数据库。待执行迁移包括 v2 的审计与 Evidence 仅追加触发器、v3 的 `risk_event_history`，以及 v4 为 `outbox` 增加的 `config_snapshot_id` 与 `source_versions_json`；schema 校验从适配器配置的迁移推导预期表。`restore` 读取未完成工作摘要而不改变数据库状态。`rebuildIndexes` 执行 `REINDEX`，`coordinateRecovery` 随后在单个事务中协调报告的工作：RUNNING 任务变为 UNKNOWN 并清除租约，PROCESSING Outbox 行变为 UNKNOWN，RECEIVED Inbox 行保持可供幂等处理，RUNNING 巡检周期变为 UNKNOWN；每个协调步骤都写入审计记录。适配器还实现任务租约领取、心跳、过期与属主校验释放；协作式 `TASK_CANCEL` 请求与 Worker 检查点；Outbox 领取、重试、UNKNOWN 与 SENT 转换；Inbox 去重与处理；固定快照读取；在单个读事务中按 rowid 顺序导出 JSON/JSONL；以及 `flushOutbox` 上的 WAL checkpoint。它通过 `putEvent` 与 `putEventLifecycle` 存储 `Event` 与 `EventLifecycle` 行：事件写入拒绝就地修改不可变字段、只允许合法状态转换、检测幂等键冲突，并在读回冻结的 schema v1 行时推导 `piiLevel`、`auditRef` 等仅契约字段。它通过 `putAttackEvent`、`insertAttackEventLink` 与 `putAttackEventLink` 持久化 AttackEvent 与仅追加 AttackEventLink，并按 id、攻击事件、风险事件与攻击类型读取；更新不存在的关联行以 `RISK_MONITOR_ATTACK_LINK_NOT_FOUND` 失败，失效时保留原 `validFrom` 并记录 `validTo`。它通过 `putProposal` 与 `insertProposalReview` 持久化 Proposal 与仅追加 ProposalReviewRecord，并按 id、风险事件、风险周期、到期时间与提案读取；`expiresAt` 不晚于扫描时间的已提交提案会被列为待过期。作为 `ConfigStorePort`，它持久化不可变配置快照，在单个事务中执行带审计记录的比较并交换激活与回滚转换，拒绝 `previousActiveStatus` 与观测到的活动快照不符或版本已存在的提交，存储带幂等与重放检查的管理员命令与 nonce，列出已存管理员命令用于恢复，并按幂等键查找或插入巡检周期。它还读取风险周期版本用于乐观并发检查。

适配器还暴露 `appendAuditRecord`（按审计 id 幂等，不同记录复用已有 id 时抛 `RISK_MONITOR_AUDIT_CONFLICT`）、`queryAuditRecords`（按动作、执行者类型、执行者 id、含端点 `from`、不含端点 `to` 与 limit 过滤）、`listEvidenceOlderThan`（返回已过期的 Evidence 版本）与 `deleteEvidenceWithAudit`（在单个事务中删除一个 Evidence 版本并插入其保留审计记录）。`openAndMigrate` 应用 schema v2 触发器，使 `audit_log` 仅可追加、拒绝更新 `evidence`，并要求在删除 Evidence 行前存在成功的 `retention.evidence.delete` 审计记录。

任务写事务为应用任务管理器提供按幂等键查找任务、按状态列出任务，以及租约行的读取、写入与删除。

`PersistenceSnapshotReader` 与写事务按稳定创建顺序暴露 RiskEvent、RiskCycle、AttackEvent 与 Evidence 的全量读取器，写事务还暴露 `getOutbox` 以支持确定性报告触发复用。schema v4 的 `outbox` 表在逻辑载荷引用与哈希之外保存 `configSnapshotId` 与 `sourceVersions`，因此 `report-requested` 行可从 SQLite 读回这些字段。

指标持久化走同一条事务路径。`putMetric` 拒绝用不同内容覆盖已有的计算版本（`RISK_MONITOR_METRIC_IMMUTABLE`），并拒绝同一序列与计算版本写入第二个指标（`RISK_MONITOR_METRIC_CONFLICT`）；对已有序列重算要求审计记录的 `objectRefs` 引用该指标与计算版本，否则以 `RISK_MONITOR_METRIC_AUDIT_REQUIRED` 失败。`getMetric`、`listMetricsBySeries` 与 `listEventsInWindow` 服务指标计算读取，序列查询按维度过滤并以 `computed_at` 排序，`deleteMetric` 删除被裁剪的计算版本。对冻结的 schema v1 `metric` 表读回时，`piiLevel` 推导为 `NONE`、`auditRef` 取自 `calculationId`、`createdAt`/`updatedAt` 取自 `computedAt`。

### SSH 采集源

`Ssh2SourceClientFactory` 用 `ssh2` 实现应用 `SshSourceClientFactory` 端口。它在连接时解析 `username:password`、与端点用户名配对的裸密码，或带密码/私钥及可选口令的 JSON 对象形式的凭证。`hostVerifier` 回调将服务器主机密钥与配置的固定 SHA-256 指纹比较且永不跳过校验；不匹配以 `HOST_KEY_MISMATCH` 失败，错误中不包含凭证或主机地址。共享信号量执行 `maxConcurrentConnections`，等待空闲槽位并在 `close` 时释放。可重试的连接与命令失败（含超时）按 `maxAttempts` 与 `retryBackoffMs` 重试。命令由校验后的模板渲染为单引号 argv 令牌，通过 `exec` 执行，并受 `timeoutMs` 与 `maxBytes` 限制；超过 `maxBytes` 的输出被截断并报告 `truncated: true`，服务据此视为 `PARTIAL`，超时与非零退出映射为结构化 `TIMEOUT` 或 `EXEC_FAILED` 错误。

### HTTPS 采集源

`HttpsSourceClientFactory` 用 `node:https` 实现应用 `HttpSourceClientFactory` 端口。每次请求必须是绑定到已配置端点的只读 `GET`；适配器在打开连接前拒绝其他方法与控制字符。每次尝试都会重新解析端点主机，按 `allowedHosts` 与端点策略校验归一化主机，要求每个解析地址落在 `allowedCidrs` 与地址策略内，并把连接 lookup 固定到已校验地址，避免 DNS 在验证与连接之间重绑定。TLS 校验始终开启，可配置最低版本、可选 CA 证书与可选服务器名；不可信证书以 `TLS_VERIFICATION_FAILED` 失败。从不跟随重定向，遇到时以 `REDIRECT_BLOCKED` 失败。回环、私有、链路本地、元数据、保留、组播与未指定地址被阻止；`TEST_FIXTURE` 来源允许回环与私有地址，但绝不允许元数据或链路本地网段。响应体在 `maxBytes` 处截断并报告 `truncated: true`；超时、HTTP 状态失败、按端点与模板的速率限制及连接数限制映射为不含密钥的结构化错误。凭证仅作为 bearer `Authorization` 头发送，永不记录或持久化，可重试尝试会重新执行地址校验。共享信号量执行 `maxConcurrentRequests`。

### MySQL 采集源

`MySql2SourceClientFactory` 用 `mysql2/promise` 实现应用 `MySqlSourceClientFactory` 端口。它把配置的端点引用解析为主机、端口、数据库与可选 TLS，在连接时从 `user:password` 或 JSON 对象解析凭证值，且永不把凭证写入错误、日志或持久化状态。连接始终使用 `multipleStatements: false`、`dateStrings: true` 与以源超时为连接超时；连接后适配器发出 `SET SESSION TRANSACTION READ ONLY`，若会话无法变为只读则以 `READ_ONLY_REQUIRED` 拒绝连接。每次查询以 `QUERY_REJECTED` 拒绝多语句文本、注释、字面量与非 `SELECT` 语句，在 `START TRANSACTION READ ONLY` 中以绑定位置参数执行，即使超时也会回滚，并在请求的行数或字节上限处截断，分别报告 `ROW_LIMIT` 或 `BYTE_LIMIT`。驱动失败映射为带固定无密钥消息的 `QUERY_TIMEOUT`、`AUTHENTICATION_FAILED`、`QUERY_REJECTED` 或 `DATA_SOURCE_UNAVAILABLE`。同一工厂为 `MYSQL_LOG_TABLE` 源的 `collect_application_logs` 与 MySQL 日志源的 `query_application_logs` 服务；应用服务把每个过滤条件与时间边界绑定为位置参数，并利用适配器的行与字节截断报告 `PARTIAL` 结果。

### 导出与恢复演练

`exportRiskMonitorDatabase` 把每个模式表（包括 `risk_event_history`）写成 JSON 或 JSONL，带 `schemaVersion`、`generatedAt` 与对规范化行计算的确定性 SHA-256 哈希。`createDatabaseBackup` 使用 `VACUUM INTO`。`runRecoveryDrill` 把迁移前备份恢复到目标路径，通过适配器迁移，并校验当前模式版本、`PRAGMA integrity_check`、外键与表计数。在仓库根目录运行脚本：

```sh
pnpm exec tsx packages/risk-monitor/infrastructure/scripts/export.ts --db data/risk-monitor.sqlite --output export.json --format json
pnpm exec tsx packages/risk-monitor/infrastructure/scripts/recovery-drill.ts --backup data/risk-monitor.sqlite.backup-<stamp>.sqlite --target data/restore-drill.sqlite
```

### 调度器、管理员与系统适配器

`DeterministicSchedulerAdapter` 实现调度器生命周期方法但不启动定时器也不领取任务。`AdminCommandAdapter` 按固定 `ADMIN_POLL_INTERVAL_MS` 周期（250 ms；测试可覆盖 `adminPollIntervalMs`）监视 `admin.commandDir`：`start` 创建命令目录及其 `outbox`、`processed`、`rejected` 子目录，通过 `AdminAclPort` 校验目录 ACL（默认 `PlatformAdminAclAdapter` 在 POSIX 上要求仅所有者权限，在 Windows 上通过 `icacls` 拒绝宽泛写权限主体），把持久化的 `RECEIVED` 与 `PROCESSING` 命令恢复为 `UNKNOWN` 而不重新执行，然后轮询顶层 `*.json` 命令文件。`SIGNATURE` 模式通过配置的 `signingKeyRef` 密钥环校验 RFC 8785 规范化信封上的 Ed25519 签名；`OS_ACL` 模式把命令 `operator` 与命令文件的 OS 所有者比较，并要求 operator 不同于 Host 进程账户（`OsUserIdentityAdapter` 解析两者）。接受的命令由 `AdminCommandService` 最终写入；完成结果与非冲突拒绝结果原子写入 `<commandDir>/outbox/<commandId>.json`，幂等冲突结果写入 `rejected/<commandId>-conflict-<auditRef>.json` 且不覆盖已有 outbox 结果，输入文件按结果移入 `processed/` 或 `rejected/`。缺失的结果文件使用原始 `auditRef` 恢复，该标识从持久化的命令或其审计记录解析。watcher 拒绝非安全文件名形态的命令 ID，对 POSIX 模式授予组或其他用户访问权限的目录直接拒绝而不修改其权限，在单个事务中持久化被拒绝命令及其审计记录，并在同一事务中把恢复命令与其 `admin.command.recovered` 审计记录一起最终化。`stop` 清除定时器并等待进行中的轮询；`dispose` 永久停止 watcher。`NoopAdminWatcherAdapter` 仍可用于测试与不监视目录的组合。`LoggingAuditAdapter` 通过 `LoggerPort` 把每条审计记录写成结构化日志；`SystemClockAdapter` 返回 ISO 时间戳；`RandomIdGeneratorAdapter` 返回带前缀的随机 ID；`UnavailableToolUseCaseAdapter` 对每个业务用例抛出结构化 `INTERNAL_ERROR`。

### 结构化 JSONL 日志

`StructuredJsonlLoggerAdapter` 在 `<dataDir>/logs/risk-monitor.jsonl` 下每行写一个 JSON 对象，包含 `timestamp`、`level`、`message` 与保留关联字段 `traceId`、`correlationId`、`taskId`、`cycleId` 和 `configSnapshotId`。它按 DSH `logLevel` 过滤，在写入或镜像到可选日志器之前通过 `PiiRedactorPort` 脱敏消息与元数据，并在某行将超过 `logging.maxFileBytes` 时轮转当前文件，最多保留包含当前文件在内的 `logging.maxFiles` 个文件。写入失败会以 error 级别镜像，但绝不向调用方抛出。

### PII vault 与脱敏

`PiiVaultAdapter` 把 32 字节 HMAC 密钥保存在 `<dataDir>/pii-vault.key`，把 AES-256-GCM 加密的令牌条目保存在 `<dataDir>/pii-vault/` 下。它按字段名应用配置的 `pii.classes` 策略（`MASK`、`HASH`、`TOKENIZE` 或 `NONE`），脱敏凭证字段与自由文本模式（authorization、email、`sk-` 密钥，以及 `token=`/`client_secret=`/`secret_key=`/`cookie=`/密码式赋值），生成确定性的加盐哈希与令牌，在重新令牌化时刷新过期令牌，按分类的 `retentionDays` 处理令牌到期，并只列举到期令牌而不删除。`assertSafe` 以 `RISK_MONITOR_PII_PLAINTEXT` 拒绝明文 PII 或凭证模式（含数值型 PII 与不符合掩码格式的字符串）。令牌明文从不出现在日志或审计记录中；删除令牌会移除 vault 条目。

### Evidence 归档与审计导出

`EvidenceArchiveAdapter` 在保留删除前把到期 Evidence 版本写成 `<dataDir>/archive/` 下的 JSONL，并返回路径、SHA-256 哈希与记录数。`SqliteAuditAdapter` 记录每条审计并把审计记录幂等追加到 `audit_log`（存储打开后），传播持久化失败以便调用方失败关闭；`LoggingAuditAdapter` 保留用于测试与非权威用途。`exportAuditRecords` 生成确定性的 JSON 或 JSONL 导出文档，带 `schemaVersion`、`generatedAt` 与 SHA-256 哈希；JSON 内容内嵌头部与记录，JSONL 内容每行一条记录，头部随文档返回。模式 v2 触发器拒绝更新和删除 `audit_log`、拒绝更新 `evidence`，并要求在删除 Evidence 行前存在成功的 `retention.evidence.delete` 审计行。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/directory-lock.ts` | 带租约心跳与陈旧锁清理的 `DirectoryLockAdapter` |
| `src/runtime-config.ts` | 校验 Host 配置的 `RuntimeConfigAdapter` |
| `src/business-config.ts` | 加载并校验业务 YAML 的 `YamlBusinessConfigAdapter` |
| `src/config-snapshot-content.ts` | 保存不可变配置快照旁路文件的 `FileConfigSnapshotContentAdapter` |
| `src/persistence.ts` | `SqlitePersistenceAdapter`：迁移、备份与回滚、事务、租约、Outbox/Inbox、攻击事件、关联与 Proposal 持久化、恢复协调、导出、配置快照与管理员命令 |
| `src/mysql-source.ts` | `MySql2SourceClientFactory`：只读 MySQL 连接、参数化单语句查询、截断与脱敏错误映射 |
| `src/ssh-source.ts` | `Ssh2SourceClientFactory`：固定主机密钥校验、凭证解析、并发与重试上限、只读命令执行、输出截断与脱敏错误映射 |
| `src/http-source.ts` | `HttpsSourceClientFactory`：固定 HTTPS GET 传输、TLS 校验、主机/地址白名单与 DNS 重绑定检查、重定向拒绝、响应上限、速率限制、并发与重试上限以及脱敏错误映射 |
| `src/storage.ts` | 以 `SqliteBootstrapStorageAdapter` 兼容再导出持久化适配器 |
| `src/export.ts` | 带确定性哈希的 JSON/JSONL 导出与 `VACUUM INTO` 备份 |
| `src/recovery-drill.ts` | 备份恢复与迁移后完整性演练 |
| `src/scheduler.ts` | `DeterministicSchedulerAdapter` 生命周期外壳 |
| `src/admin-watcher.ts` | `AdminCommandAdapter` 本地命令 watcher、`PlatformAdminAclAdapter`、`OsUserIdentityAdapter` 与 `NoopAdminWatcherAdapter` |
| `src/audit.ts` | `SqliteAuditAdapter`、`LoggingAuditAdapter` 与 `exportAuditRecords` |
| `src/structured-logger.ts` | 带级别过滤、脱敏与轮转的 `StructuredJsonlLoggerAdapter` |
| `src/pii-vault.ts` | `PiiVaultAdapter`：加盐哈希、掩码、令牌化、脱敏与到期清理 |
| `src/evidence-archive.ts` | `EvidenceArchiveAdapter`：JSONL Evidence 归档写入器 |
| `src/system.ts` | `SystemClockAdapter` 与 `RandomIdGeneratorAdapter` |
| `src/tool-use-cases.ts` | `UnavailableToolUseCaseAdapter` |
| `src/index.ts` | 公共再导出 |

适配器只承担文件系统与进程工作；它们导入应用端口与冻结契约，反向不成立。单实例锁与单一 SQLite 写者保证每个数据目录只有一个所有者；租约时间常量是适配器中的协议默认值。

</details>

-----

<a id="further-exploration"></a>
## 进一步阅读

- [Application 包](../application/README.zh.md) — 端口、生命周期编排器、持久化事务协调器与工具服务。
- [Contracts 包](../contracts/README.zh.md) — 配置模式、SQLite DDL 与迁移辅助函数。
- [Host 插件包](../plugin/README.zh.md) — 默认适配器组合。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

P2 用权威持久化适配器替换引导存储，同时保持 P1 的 `StoragePort` 生命周期与插件测试不变。P3 加入不可变配置快照旁路文件与持久化适配器上的配置存储方法。P5 加入 SQLite 审计持久化、模式 v2 仅追加触发器、PII vault、结构化 JSONL 日志、Evidence 归档与带审计的保留删除。P6 实现 `AdminCommandAdapter`，并为管理员用例加入提案与提案评审持久化。`tests/` 中的测试使用临时目录验证真实锁文件、真实 YAML 文件、真实 SQLite 数据库、崩溃副本、迁移失败、租约过期、Outbox/Inbox 幂等、快照隔离、配置快照持久化、审计触发器与导出、PII 脱敏与 vault 到期、日志轮转、Evidence 归档删除、命令与结果文件、ACL 失败、签名与 nonce 重放拒绝、崩溃恢复，以及导出与恢复演练辅助函数。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- V1 持久化只提供迁移前备份与恢复演练，不提供全量备份、高可用或时间点恢复。
- 凭证解析已在应用包中实现；PII vault、脱敏与结构化日志在此实现，外部日志投递与完整的 TBD-012 PII 字段分类仍暂缓。管理员命令 watcher 传输在此由 `AdminCommandAdapter` 实现；其目录 ACL 检查依赖本机平台（POSIX 仅所有者模式与 Windows `icacls` 宽泛写权限拒绝）。配置快照持久化与配置存储在此实现；配置服务与回滚策略位于应用包。
- 调用 `RetentionPort.run` 时会删除到期 Evidence 并清理 PII vault 令牌；周期性保留调度触发仍暂缓。保留周期由业务 YAML 承载；Host 配置只增加日志轮转与配额上限。
- `DeterministicSchedulerAdapter` 不执行定时采集，`UnavailableToolUseCaseAdapter` 在业务用例实现前对每个业务工具返回结构化 `INTERNAL_ERROR`。
- `tests/mysql-source.integration.spec.ts` 中的真实 MySQL 集成测试由 `RISK_MONITOR_MYSQL_TEST_URL` 门控，未设置变量时跳过；其余单元与集成测试使用注入的假源客户端。生产表与列映射依赖 TBD-001 与 G1，仓库只附带 `TEST_FIXTURE` 样例。
- 插件运行时构造 `MySql2SourceClientFactory` 时不带部署 MySQL 端点配置（`resolveProfile` 返回 `undefined`），因为运行时配置没有 MySQL 端点块；嵌入方与测试注入工厂。应用日志集成测试用进程内 `ssh2` 服务器覆盖 `SSH_FILE` 查询、用注入的假 MySQL 源客户端覆盖日志表采集；真实 MySQL 测试仍由 `RISK_MONITOR_MYSQL_TEST_URL` 门控，生产日志源映射依赖 TBD-001 与 G1。
- `tests/ssh-source.integration.spec.ts` 中的 SSH 集成测试用临时 RSA 主机密钥启动进程内 `ssh2` 服务器；生产端点与命令模板依赖 TBD-002 与 G1，仓库只附带 `TEST_FIXTURE` 样例。C7 的测试夹具组件指标解析器由 `tests/component-mapping.integration.spec.ts` 通过真实 SSH 连接验证；这些测试夹具不替代生产验收。
- `tests/http-source.integration.spec.ts` 中的 HTTP 集成测试用临时自签证书与 `TEST_FIXTURE` 来源启动进程内 `https` 服务器；生产端点依赖 TBD-002 与 G1，仓库只附带 `TEST_FIXTURE` 样例。C7 的测试夹具组件指标解析器由 `tests/component-mapping.integration.spec.ts` 通过真实 HTTPS 连接验证；这些测试夹具不替代生产验收。
- `tests/component-mapping.integration.spec.ts` 通过真实 SSH 与 HTTPS 传输和 `TEST_FIXTURE` 解析器注册表采集八类组件的最小指标集，断言缺失的必需指标存储为 `null` 的 `PARTIAL` 观测而不是零，并把无法解析的响应按清单的失败映射处理。
