---
description: "冻结的 risk-monitor 契约：工具模式与信封、事件 DTO、领域对象、错误码、幂等哈希、管理员命令、配置模式与 SQLite 模式。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-contracts

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-contracts` 保存冻结的 risk-monitor 契约基线：十一个业务工具模式、统一工具信封、五个事件 DTO、幂等键规范、管理员命令载荷与签名、DSH 运行时与业务配置模式、映射清单，以及带迁移策略的 SQLite 模式。它从 `@deepseek-ai/dsh-risk-monitor-domain` 再导出领域对象、枚举、规则 DSL 与错误码。它是一个只含 Zod 模式、校验函数与常量的纯库；不注册任何 Cordis 服务、工具或事件。

## 目录

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## 使用本包

本包只导出模式定义与校验辅助函数。每个运行时消费方（Host 插件、应用层、持久化层）都在自己的边界通过这些导出做校验。

### 工具协议

`TOOL_INPUT_SCHEMAS` 与 `TOOL_OUTPUT_SCHEMAS` 把十一个工具名映射到各自的输入与输出模式。`validateToolInput` 与 `validateToolOutput` 返回结构化问题列表（`{ path, message }[]`），不抛异常。统一信封是 `toolEnvelopeSchema`；错误码及其重试标记在 `TOOL_ERROR_CODES`，任务失败原因在 `TASK_FAILURE_REASONS`。

### 事件

`events.ts` 定义五个事件载荷 DTO 与 `Event` 联合类型。领域对象（`Task`、`InspectionCycle`、`RiskEvent`、`RiskCycle`、`RiskEventHistory`、`AttackEvent`、`AttackEventLink`、`Evidence`、`Proposal`、`ProposalReviewRecord`、`Report`、`ReportNarrative`、`Notification`、`Delivery`、`DeliveryAttempt`、`Outbox`、`Inbox`、`AdminCommand`、`AuditRecord`、`AdminNonce`、`ConfigSnapshot`，以及配套的指标、规则与评估对象）位于 `@deepseek-ai/dsh-risk-monitor-domain`，由本包再导出。

### 幂等

`computeIdempotencyKeyHash(kind, fields)` 按冻结的字段顺序构造规范前像，并用 SHA-256 哈希。`resolveIdempotency` 把已有记录归类为重放、处理中或冲突。`canonicalizeJson` 生成用于管理员签名字节的 RFC 8785 规范 JSON。

### 管理员命令

`admin.ts` 校验九个管理员操作载荷，构造签名字节（`adminSigningBytes`），签发与校验 Ed25519 签名（`signAdminCommand`、`verifyAdminCommandSignature`），并检查时钟偏移与 nonce 重放（`checkAdminReplay`）。

### 配置

`config.ts` 定义 DSH 运行时配置（`dshRuntimeConfigSchema`，含 `logLevel` 与 `logging.maxFileBytes`/`logging.maxFiles` 轮转与配额字段）、业务 YAML 配置（`businessConfigSchema`，含 `retention` 周期与支持 `NONE`、`MASK`、`HASH` 或 `TOKENIZE` 脱敏的 `pii.classes`）、冻结的八类组件最小指标集（`COMPONENT_REQUIRED_METRICS`）、源与组件映射清单，以及跨字段校验函数（`validateBusinessConfig`、`validateScoringConfig`、`validateProposalCatalog`、`validateSourceMappingManifest`、`validateSourceMappingAgainstSchema`、`validateComponentMappingManifest`、`validateComponentMappingSet`、`validateConfigSnapshotBinding`）。业务 YAML 内嵌 `sources[].mapping` 与 `sources[].sourceSchema`，用于启动时校验表、列、事件时间、主键、状态枚举、DTO 字段、PII 分类与 schema drift；内嵌 `targets[].mapping`，校验八类组件的必需指标与失败路由；并以 `provenance` 标记 `PRODUCTION` 或 `TEST_FIXTURE`；`bindConfigSnapshotId` 与 `normalizeConfigSnapshotIds` 把清单版本固定到活动快照。可选的 `lateData` 策略设置迟到 `threshold` 与 `recalcVersionRetention` 数量（默认 2）。指标定义可声明 `baseline` 块，包含 `type`、`window`、`minSamples` 以及封闭枚举策略 `freezePolicy`（`FREEZE_ON_ACTIVE_RISK` | `NONE`）与 `exclusionPolicy`（`EXCLUDE_FLAGGED_ABNORMAL` | `NONE`）；`contracts/config/samples/baseline-r2.yaml` 给出可合并的样例。数据源可携带可选的持久化 `checkpoint`（水位值、主键游标与更新时间）与 `health` 状态（状态、最近检查时间与最近错误码）；首次采集前两者缺失或为 `null`。顶层 `commandTemplates` 数组登记带版本的只读 SSH 命令模板，包含声明的参数、参数类型、超时与字节上限；`validateCommandTemplateConfig` 只允许白名单可执行文件，拒绝 shell 控制字符与路径穿越，并要求每个占位符都已声明。可选的 `ssh` 块列出固定端点（`endpointRef`、`host`、`port`、`username`、`hostKeyFingerprints`）、连接超时、并发上限与重试次数；SSH 组件映射必须引用已登记模板、模板版本与已配置端点，`validateComponentMappingManifest` 把连接、超时、输出上限与解析失败路由到 `TASK_ERROR` 或 `DATA_QUALITY`。顶层 `httpTemplates` 数组登记带版本的只读 HTTP GET 模板，包含声明的参数、查询值、超时与字节上限；`validateHttpTemplateConfig` 只接受带 `readOnly: true` 的 `GET`，拒绝路径穿越、控制字符与未声明的占位符，并要求每个参数都被使用。可选的 `http` 块列出受控 HTTPS 端点（`endpointRef`、`baseUrl`、`allowedHosts`、`allowedCidrs`、TLS 设置、超时、字节上限与速率限制）、并发上限、重试次数与退避；`validateHttpConfig` 拒绝非 HTTPS URL、内嵌凭证，以及与受禁或元数据地址段重叠的主机或 CIDR，`TEST_FIXTURE` 来源只放宽回环与私有网段。

`logSources[]` 登记应用日志源。`MYSQL_LOG_TABLE` 源要求 `APPLICATION_LOG` 映射、匹配的 `sourceSchema`，以及指向同一源的查询模板；`SSH_FILE` 源要求已登记的只读 `commandTemplateId` 声明 `keyword` 参数、已配置 SSH 端点，且不得携带采集映射。校验拒绝 `sources` 与 `logSources` 间重复的日志源 id、`fieldWhitelist` 外的列、空条件的 `errorClassMapping` 规则，以及范围、条数、字节或超时超过全局 `queries.limits` 上限的单源 `queryLimits`。`collectApplicationLogsInputSchema` 接受逻辑源 id、可选显式范围与 `WINDOW` 或 `BACKFILL` 模式；`queryApplicationLogsInputSchema` 只接受逻辑源 id 与过滤条件，默认最近一小时，拒绝超过 24 小时的范围，`limit` 默认 100、最大 500，`keyword` 最多 256 字符且只拒绝换行与控制字符。

`queries.sortWhitelist` 限制 `query_risks` 可接受的 `sort` 值；默认包含全部三个 `QUERY_SORTS` 项，并拒绝重复项。`queries.limits.risksDefault` 与 `queries.limits.risksMax` 限定风险查询的条数（样例使用 50 与 200）；默认值超过最大值或最大值超过 200 都会被校验拒绝。`reportTrigger` 可全局及按生命周期触发器启停 `report-requested` Outbox 写入（`newRisk`、`cycleCompleted`、`recovery`、`manualClose`），默认全部启用。

`businessConfigSchema` 要求 `concurrency` 块提供正整数 `global`、`collection`、`evaluation`、`notification` 与 `report` 预算；样例 YAML 与配置 fixture 使用 8/3/2/1/1。可选的 `risk` 块设置恢复所需的 `requiredNoHitWindows`（正整数，默认 2）与 `dataQualityRequired`（字面量 `NORMAL`，默认 `NORMAL`）；省略该块时按默认值解析。可选的 `attackAssociation` 块设置规则命中自动关联的 `attackType`、`basis`、[0, 1] 内的 `confidence` 与作为时长解析的复用 `window`；省略该块时禁用自动关联。`proposalCatalog` 列出每个类别及其允许的 `proposalTypes` 与非空 `allowedTargets`；`proposalExpiry.submittedTtl` 设置已提交 Proposal 的过期时长（默认 `7d`），`proposalExpiry.sweepInterval` 设置过期扫描间隔（默认 `1m`）。

### 持久化

`sqlite.ts` 导出 `SQLITE_SCHEMA_VERSION`（当前为 4）、`SCHEMA_V1_TABLES`、`SCHEMA_V2_TABLES`、`ALL_SCHEMA_TABLES`、`SCHEMA_V1_DDL`、`SCHEMA_V2_DDL`、`SCHEMA_V3_DDL`、`SCHEMA_V4_DDL`、`MIGRATIONS`、`getPendingMigrations`、`findMissingSchemaV1Tables` 与 `findMissingSchemaTables`。模式 v2 添加触发器，使 `audit_log` 仅可追加、拒绝更新 `evidence`，并要求在物理删除 `evidence` 行前存在成功的 `retention.evidence.delete` 审计记录；v3 新增 `risk_event_history` 及其事件索引；v4 为 `outbox` 增加 `config_snapshot_id` 与 `source_versions_json`。`SCHEMA_V2_TABLES` 对应 `risk_event_history` 表集，`ALL_SCHEMA_TABLES` 覆盖全部 31 张持久化表。`schema/v1.sql` 是 v1 DDL 的独立文件。

### Fixtures 与样例

`fixtures/` 保存最小契约 fixture 集合；`config/samples/` 保存模式合法的样例文件。`component-mappings.yaml` 与 `business-config.yaml` 登记全部八类组件的清单，`component-metrics.json` 与 `component-metrics-missing.json` 是供 `TEST_FIXTURE` 组件指标解析器使用的完整与缺失指标 fixture 文档。`metric-profiles-r1.yaml` 演示 R1 指标计算路径的事件引用、速率、定点小数与派生公式指标。两个目录都只是测试数据，涉及业务来源标记时均为 `TEST_FIXTURE`，不是生产配置。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策——点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/events.ts` | 五个事件载荷 DTO 与 `Event` 判别联合 |
| `src/idempotency.ts` | 规范 JSON、前像构造、SHA-256 哈希、重放与冲突判定 |
| `src/admin.ts` | 管理员载荷模式、签名字节、Ed25519 签发与校验、时钟偏移与 nonce 检查 |
| `src/attack-association.ts` | 人工攻击事件关联与关联失效输入模式 |
| `src/config.ts` | 运行时与业务配置模式、`logSources` 与日志查询上限、映射清单、跨字段校验函数 |
| `src/http-policy.ts` | 用于 HTTP 端点策略的 IP/CIDR 解析、地址分类、主机名与参数安全规则 |
| `src/sqlite.ts` | SQLite 模式 v1 表、DDL、仅追加触发器、迁移条目、待执行迁移与表检查 |
| `src/tools.ts` | 十一个工具输入/输出模式、信封与校验辅助函数 |
| `src/index.ts` | 公共再导出 |

模式都是严格的 Zod 对象：未知属性会被拒绝，因此 Agent 无法通过工具输入夹带禁用字段（`score`、`severity`、`target state`、`evidence body`、`manual review`、host、path、SQL、shell 或 URL）。契约标为可空的字段是必填可空，而非可省略。幂等字段顺序与管理员签名字节是冻结常量，不得重排。

</details>

-----

<a id="further-exploration"></a>
## 进一步探索

- [领域包](../domain/README.zh.md) — 领域对象、枚举、规则 DSL、状态机转移表、规则求值、评分与恢复连续窗口。
- [包组地图](../README.zh.md) — risk-monitor 包组及其包职责。
- [包组总览](../../README.zh.md) — 仓库的包组与发布分类。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文——点击展开</summary>

契约基线依据 risk-monitor 需求 01 V1.10、02 V1.4 与 03 V1.3 冻结。变更模式、枚举、错误码或幂等字段顺序需要提升受影响对象的 `schemaVersion`，并更新所有消费方与 fixture。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 本包只提供模式、校验函数、fixture 与样例；权限、审计、幂等持久化、仅追加触发器与管理员通道的运行时强制执行属于 Host 插件与基础设施适配器。
- 不包含生产源映射（TBD-001、TBD-002）与业务配置取值（TBD-003、TBD-011、TBD-012）；fixture 与样例都只是测试数据。
