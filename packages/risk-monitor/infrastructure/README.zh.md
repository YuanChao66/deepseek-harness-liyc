---
description: "risk-monitor 基础设施适配器：目录锁、YAML 业务配置、不可变配置快照内容、带迁移前备份与恢复演练的权威 SQLite 持久化、仅追加审计持久化、本地管理员命令 watcher、PII vault、轮转 JSONL 日志、确定性调度器与系统时钟和标识符。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-infrastructure` 为 Host 端口提供适配器：单实例目录锁、YAML 业务配置加载器与运行时配置校验器、不可变配置快照存储、带迁移、备份、回滚、串行写入、快照读、风险聚合 Journal 记录、任务租约、取消、Outbox/Inbox 幂等、恢复、导出、演练、仅追加审计持久化与带审计 Evidence 保留删除的权威 SQLite 持久化、确定性调度器外壳、带 ACL 检查、Ed25519 签名或 OS 身份认证、命令与结果文件、崩溃恢复及审计的本地管理员命令 watcher、PII vault 与脱敏器、轮转 JSONL 日志器、Evidence 归档写入器、系统时钟与标识符生成器，以及未实现用例适配器。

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

`SqlitePersistenceAdapter`（同时以兼容别名 `SqliteBootstrapStorageAdapter` 导出）使用 `node:sqlite` 以 WAL 模式打开 SQLite 文件，并通过单个连接串行化所有写入。`openAndMigrate` 检查 `schema_migration` 版本与校验和，在向已有数据库应用待处理迁移前用 `VACUUM INTO` 创建备份，在单个事务中执行待处理迁移并重建索引（`REINDEX`）、校验完整性与外键；迁移失败时回滚并保留原数据库。`restore` 读取未完成工作摘要，不改变数据库状态。`rebuildIndexes` 执行 `REINDEX`，随后 `coordinateRecovery` 在单个事务中协调报告的工作：RUNNING 任务变为 UNKNOWN 并清除租约，PROCESSING Outbox 行变为 UNKNOWN，RECEIVED Inbox 行保持可幂等处理，RUNNING 巡检周期变为 UNKNOWN；每一步协调都写入审计记录。适配器还实现任务租约领取、心跳、过期与按持有者校验的释放；`TASK_CANCEL` 协作取消请求与 Worker 检查点；Outbox 领取、重试、UNKNOWN 与 SENT 转换；Inbox 去重与处理；固定快照读；在单个读事务中按 rowid 顺序导出 JSON/JSONL；以及 `flushOutbox` 时的 WAL 检查点。作为 `ConfigStorePort`，它持久化不可变配置快照，在同一事务中执行带审计记录的比较并交换激活与回滚状态转换，拒绝 `previousActiveStatus` 与观察到的活动快照不一致或版本已存在的提交，存储带幂等与重放检查的管理员命令与 nonce，为崩溃恢复列出已存管理员命令，并按幂等键查询或插入巡检周期。它还持久化提案与提案评审，并读取风险周期版本以支持乐观并发校验。

适配器还提供 `appendAuditRecord`（按审计 ID 幂等；不同记录复用已有 ID 时抛出 `RISK_MONITOR_AUDIT_CONFLICT`）、按动作、角色、执行者、含起点 `from`、不含终点 `to` 的时间窗与上限过滤的 `queryAuditRecords`、返回到期 Evidence 版本的 `listEvidenceOlderThan`，以及在单个事务中删除一个 Evidence 版本并插入保留审计记录的 `deleteEvidenceWithAudit`。`openAndMigrate` 应用模式 v2 触发器，使 `audit_log` 仅可追加、拒绝更新 `evidence`，并要求在删除 Evidence 行前存在成功的 `retention.evidence.delete` 审计记录。

### 导出与恢复演练

`exportRiskMonitorDatabase` 把每个冻结模式表写成 JSON 或 JSONL，带 `schemaVersion`、`generatedAt` 与对规范化行计算的确定性 SHA-256 哈希。`createDatabaseBackup` 使用 `VACUUM INTO`。`runRecoveryDrill` 把迁移前备份恢复到目标路径，通过适配器迁移，并校验模式版本、`PRAGMA integrity_check`、外键与表计数。在仓库根目录运行脚本：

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
| `src/persistence.ts` | `SqlitePersistenceAdapter`：迁移、备份与回滚、事务、租约、Outbox/Inbox、恢复协调、导出、配置快照与管理员命令 |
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
