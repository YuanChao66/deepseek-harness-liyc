---
description: "risk-monitor 基础设施适配器：目录锁、YAML 业务配置、不可变配置快照内容、带迁移前备份与恢复演练的权威 SQLite 持久化、确定性调度器、审计日志与系统时钟和标识符。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-infrastructure` 为 Host 端口提供基础设施适配器：带 PID 与租约陈旧锁清理的单实例目录锁、YAML 业务配置加载器与运行时配置校验器、不可变配置快照内容存储、带事务迁移、迁移前备份、回滚、单写者串行化、快照读、风险聚合 Journal 记录、任务租约、协作取消、Outbox/Inbox 幂等、启动恢复协调、导出与恢复演练的权威 SQLite 持久化适配器、只读 MySQL、SSH 与 HTTPS 数据源适配器、确定性调度器外壳、空操作管理员 watcher、日志审计输出、系统时钟与标识符生成器，以及未实现用例适配器。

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

`SqlitePersistenceAdapter`（同时以兼容别名 `SqliteBootstrapStorageAdapter` 导出）使用 `node:sqlite` 以 WAL 模式打开 SQLite 文件，并通过单个连接串行化所有写入。`openAndMigrate` 检查 `schema_migration` 版本与校验和，在向已有数据库应用待处理迁移前用 `VACUUM INTO` 创建备份，在单个事务中执行待处理迁移并重建索引（`REINDEX`）、校验完整性与外键；迁移失败时回滚并保留原数据库。待处理迁移包含创建 `risk_event_history` 的 v2，以及为 `outbox` 增加 `config_snapshot_id` 与 `source_versions_json` 的 v3；模式校验根据适配器配置的迁移推导预期表。`restore` 读取未完成工作摘要，不改变数据库状态。`rebuildIndexes` 执行 `REINDEX`，随后 `coordinateRecovery` 在单个事务中协调报告的工作：RUNNING 任务变为 UNKNOWN 并清除租约，PROCESSING Outbox 行变为 UNKNOWN，RECEIVED Inbox 行保持可幂等处理，RUNNING 巡检周期变为 UNKNOWN；每一步协调都写入审计记录。适配器还实现任务租约领取、心跳、过期与按持有者校验的释放；`TASK_CANCEL` 协作取消请求与 Worker 检查点；Outbox 领取、重试、UNKNOWN 与 SENT 转换；Inbox 去重与处理；固定快照读；在单个读事务中按 rowid 顺序导出 JSON/JSONL；以及 `flushOutbox` 时的 WAL 检查点。它通过 `putEvent` 与 `putEventLifecycle` 保存 `Event` 与 `EventLifecycle` 行：事件写入拒绝原地修改不可变字段，只允许合法状态转换，检测幂等键冲突，并在读回冻结的 schema v1 行时推导 `piiLevel` 与 `auditRef` 等仅契约字段。它通过 `putAttackEvent`、`insertAttackEventLink` 与 `putAttackEventLink` 持久化 AttackEvent 与只追加的 AttackEventLink，并按 id、攻击事件、风险事件与攻击类型读取；更新不存在的关联行会以 `RISK_MONITOR_ATTACK_LINK_NOT_FOUND` 失败，失效时保留原 `validFrom` 并记录 `validTo`。它通过 `putProposal` 与 `insertProposalReview` 持久化 Proposal 与只追加的 ProposalReviewRecord，并按 id、风险事件、风险周期、到期时间与 Proposal 读取；已提交且 `expiresAt` 不晚于扫描时间的 Proposal 会被列出以供过期处理。作为 `ConfigStorePort`，它持久化不可变配置快照，在同一事务中执行带审计记录的比较并交换激活与回滚状态转换，拒绝 `previousActiveStatus` 与观察到的活动快照不一致或版本已存在的提交，存储带幂等与重放检查的管理员命令与 nonce，并按幂等键查询或插入巡检周期。

任务写事务为应用层任务管理器提供按幂等键查找任务、按状态列出任务，以及租约行的读取、写入与删除。

`PersistenceSnapshotReader` 与写事务按稳定的创建顺序提供 RiskEvent、RiskCycle、AttackEvent 与 Evidence 的全量读取，写事务还提供 `getOutbox`，用于确定性报告触发复用。schema v3 的 `outbox` 表保存 `configSnapshotId` 与 `sourceVersions`，因此 `report-requested` 行的这两个字段可从 SQLite 读回。

### SSH 采集源

`Ssh2SourceClientFactory` 用 `ssh2` 实现应用层 `SshSourceClientFactory` 端口。它在连接时从 `username:password`、与端点用户名配对的裸密码，或包含密码或私钥及可选口令的 JSON 对象解析凭证材料。`hostVerifier` 回调把服务器主机密钥与配置的固定 SHA-256 指纹比对，从不跳过校验；不匹配时以 `HOST_KEY_MISMATCH` 失败，错误从不包含凭证或主机地址。共享信号量执行 `maxConcurrentConnections`，等待空闲槽位并在 `close` 时释放。可重试的连接与命令失败（含超时）按 `retryBackoffMs` 重试至多 `maxAttempts` 次。命令从已校验模板渲染为单引号 argv 词元，通过 `exec` 执行，并受 `timeoutMs` 与 `maxBytes` 限制；超过 `maxBytes` 的输出被截断并以 `truncated: true` 报告，使服务把它当作 `PARTIAL`，而超时与非零退出映射为结构化 `TIMEOUT` 或 `EXEC_FAILED` 错误。

### HTTPS 采集源

`HttpsSourceClientFactory` 用 `node:https` 实现应用层 `HttpSourceClientFactory` 端口。每个请求必须是指向已配置端点的只读 `GET`；适配器在建立连接前拒绝其他方法与控制字符。每次尝试都重新解析端点主机，按 `allowedHosts` 与端点策略校验规范化主机名，要求所有解析出的地址都落在 `allowedCidrs` 与地址策略内，并把连接查找固定到已校验地址，使 DNS 无法在校验与连接之间重绑定。TLS 校验始终开启，使用配置的最低版本、可选 CA 证书与可选服务器名；不受信任的证书以 `TLS_VERIFICATION_FAILED` 失败。适配器从不跟随重定向，以 `REDIRECT_BLOCKED` 失败。回环、私有、链路本地、元数据、保留、组播与未指定地址都被阻止；`TEST_FIXTURE` 来源允许回环与私有地址，但从不允许元数据或链路本地网段。响应体在 `maxBytes` 处截断并以 `truncated: true` 报告；超时、HTTP 状态失败、按端点与模板的速率限制以及连接上限映射为结构化脱敏错误。凭证只作为 Bearer `Authorization` 头发送，从不记录或持久化，可重试尝试会重新执行地址校验。共享信号量执行 `maxConcurrentRequests`。

### MySQL 数据源采集

`MySql2SourceClientFactory` 用 `mysql2/promise` 实现应用层 `MySqlSourceClientFactory` 端口。它把配置的端点引用解析为主机、端口、数据库与可选 TLS，在连接时把凭证值解析为 `user:password` 或 JSON 对象，且不把凭证写入错误、日志或持久化状态。连接固定使用 `multipleStatements: false`、`dateStrings: true` 与以源超时作为连接超时；连接后执行 `SET SESSION TRANSACTION READ ONLY`，会话无法设为只读时以 `READ_ONLY_REQUIRED` 拒绝并关闭连接。每次查询在执行前以 `QUERY_REJECTED` 拒绝多语句、注释、字面量与非 `SELECT` 文本，在 `START TRANSACTION READ ONLY` 中用绑定位置参数执行，超时也会回滚，并按请求的行数与字节上限截断结果并标记 `ROW_LIMIT` 或 `BYTE_LIMIT`。驱动失败映射为带固定脱敏消息的 `QUERY_TIMEOUT`、`AUTHENTICATION_FAILED`、`QUERY_REJECTED` 或 `DATA_SOURCE_UNAVAILABLE`。同一工厂为 `MYSQL_LOG_TABLE` 源的 `collect_application_logs` 与 MySQL 日志源的 `query_application_logs` 服务；应用服务把每个过滤条件与时间边界绑定为位置参数，并利用适配器的行数与字节截断报告 `PARTIAL` 结果。

### 导出与恢复演练

`exportRiskMonitorDatabase` 把每个模式表（包括 `risk_event_history`）写成 JSON 或 JSONL，带 `schemaVersion`、`generatedAt` 与对规范化行计算的确定性 SHA-256 哈希。`createDatabaseBackup` 使用 `VACUUM INTO`。`runRecoveryDrill` 把迁移前备份恢复到目标路径，通过适配器迁移，并校验当前模式版本、`PRAGMA integrity_check`、外键与表计数。在仓库根目录运行脚本：

```sh
pnpm exec tsx packages/risk-monitor/infrastructure/scripts/export.ts --db data/risk-monitor.sqlite --output export.json --format json
pnpm exec tsx packages/risk-monitor/infrastructure/scripts/recovery-drill.ts --backup data/risk-monitor.sqlite.backup-<stamp>.sqlite --target data/restore-drill.sqlite
```

### 调度器、管理员与系统适配器

`DeterministicSchedulerAdapter` 实现调度器生命周期方法但不启动定时器也不领取任务；`NoopAdminWatcherAdapter` 实现 watcher 启动与停止钩子但不监视目录。`LoggingAuditAdapter` 通过 `LoggerPort` 把每条审计记录写成结构化日志；`SystemClockAdapter` 返回 ISO 时间戳；`RandomIdGeneratorAdapter` 返回带前缀的随机 ID；`UnavailableToolUseCaseAdapter` 对每个业务用例抛出结构化 `INTERNAL_ERROR`。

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
| `src/admin-watcher.ts` | `NoopAdminWatcherAdapter` 生命周期外壳 |
| `src/audit.ts` | `LoggingAuditAdapter` |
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

P2 用权威持久化适配器替换引导存储，同时保持 P1 的 `StoragePort` 生命周期与插件测试不变。P3 加入不可变配置快照旁路文件与持久化适配器上的配置存储方法。`tests/` 中的测试使用临时目录验证真实锁文件、真实 YAML 文件、真实 SQLite 数据库、崩溃副本、迁移失败、租约过期、Outbox/Inbox 幂等、快照隔离、配置快照持久化，以及导出与恢复演练辅助函数。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- V1 持久化只提供迁移前备份与恢复演练，不提供全量备份、高可用或时间点恢复。
- 凭证解析已在应用包中实现；PII 感知的审计与日志属于 P5；管理员命令 watcher 传输属于 P6。配置快照持久化与配置存储在此实现；配置服务与回滚策略位于应用包。
- 归档或删除到期记录的保留任务暂缓；保留周期由业务 YAML 承载，Host 配置不引入额外阈值。
- `DeterministicSchedulerAdapter` 不执行定时采集，`UnavailableToolUseCaseAdapter` 在业务用例实现前对每个业务工具返回结构化 `INTERNAL_ERROR`。
- `tests/mysql-source.integration.spec.ts` 中的真实 MySQL 集成测试由 `RISK_MONITOR_MYSQL_TEST_URL` 门控，未设置变量时跳过；其余单元与集成测试使用注入的假源客户端。生产表与列映射依赖 TBD-001 与 G1，仓库只附带 `TEST_FIXTURE` 样例。
- 插件运行时构造 `MySql2SourceClientFactory` 时不带部署 MySQL 端点配置（`resolveProfile` 返回 `undefined`），因为运行时配置没有 MySQL 端点块；嵌入方与测试注入工厂。应用日志集成测试用进程内 `ssh2` 服务器覆盖 `SSH_FILE` 查询、用注入的假 MySQL 源客户端覆盖日志表采集；真实 MySQL 测试仍由 `RISK_MONITOR_MYSQL_TEST_URL` 门控，生产日志源映射依赖 TBD-001 与 G1。
- `tests/ssh-source.integration.spec.ts` 中的 SSH 集成测试用临时 RSA 主机密钥启动进程内 `ssh2` 服务器；生产端点与命令模板依赖 TBD-002 与 G1，仓库只附带 `TEST_FIXTURE` 样例。C7 的测试夹具组件指标解析器由 `tests/component-mapping.integration.spec.ts` 通过真实 SSH 连接验证；这些测试夹具不替代生产验收。
- `tests/http-source.integration.spec.ts` 中的 HTTP 集成测试用临时自签证书与 `TEST_FIXTURE` 来源启动进程内 `https` 服务器；生产端点依赖 TBD-002 与 G1，仓库只附带 `TEST_FIXTURE` 样例。C7 的测试夹具组件指标解析器由 `tests/component-mapping.integration.spec.ts` 通过真实 HTTPS 连接验证；这些测试夹具不替代生产验收。
- `tests/component-mapping.integration.spec.ts` 通过真实 SSH 与 HTTPS 传输和 `TEST_FIXTURE` 解析器注册表采集八类组件的最小指标集，断言缺失的必需指标存储为 `null` 的 `PARTIAL` 观测而不是零，并把无法解析的响应按清单的失败映射处理。
