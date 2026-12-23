---
description: "确定性的 risk-monitor 领域逻辑：状态机转移表、三值规则求值、评分、严重度映射与恢复连续窗口。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-domain

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-domain` 实现确定性的 risk-monitor 领域层：领域对象、枚举、错误码与规则 DSL 模式，状态机转移表及其查询辅助函数、基于规则 DSL AST 的三值规则求值、分值与严重度计算、提案选择，以及恢复连续窗口跟踪。它是一个由 Zod 模式、函数与常量组成的纯库；不执行 I/O，也不注册任何 Cordis 服务、工具或事件。

## 目录

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## 使用本包

每次转移与求值都是纯函数。调用方从自己的存储读取状态，调用领域函数，并在同一事务中持久化结果。

### 状态机

`applyTransition(table, from, event)` 对已列出的转移返回 `{ ok: true, to, row }`，对未列出的转移返回 `{ ok: false, code: 'ILLEGAL_TRANSITION', message }`。`allowedEvents(table, from)` 列出某状态下合法的事件。导出的转移表有 `RISK_CYCLE_TRANSITIONS`、`PROPOSAL_TRANSITIONS`、`INSPECTION_CYCLE_TRANSITIONS`、`TASK_TRANSITIONS`、`EVENT_TRANSITIONS`、`NEW_EVENT_TRANSITIONS`、`EVENT_LIFECYCLE_TRANSITIONS`、`DELIVERY_TRANSITIONS` 与 `OUTBOX_TRANSITIONS`。`taskStatusToCollectionStatus` 把终态任务状态映射到采集状态，`deriveAttackEventStatus` 与 `deriveAttackEventSeverity` 从关联周期与严重度推导 AttackEvent 视图。

### 攻击事件

`deriveLinkedAttackEventState` 根据关联及其指向的 `RiskEvent` 与 `RiskCycle` 构建 AttackEvent 视图：最高关联严重度、关联的风险事件 id，以及由 `deriveAttackEventStatus` 对全部关联周期推导的状态；没有有效关联或周期数据不足时为 `UNKNOWN`。`selectAttackAssociationCandidate` 为规则命中挑选关联的 AttackEvent：优先选择已有效关联到触发 RiskEvent 的事件，否则选择窗口内同类型的最新未关闭事件。`isActiveAttackEventLink`、`activeAttackEventLinks` 与 `linkedRiskEventIds` 提供关联过滤。

### Proposal

`proposalCategoryOf` 与 `isProposalTypeInCategory` 约束封闭的类别到提案类型映射，`proposalCatalogEntryFor` 与 `proposalCatalogAllows` 按类型与目标类型校验目录项。`isProposalTerminal` 与 `proposalNextOperations` 暴露 Proposal 状态机的终态与合法后续操作，不包含批准或拒绝路径。`sameProposalIntent` 比较风险事件、风险周期、类别与提案类型，决定新草稿替换先前版本还是开始新意图。

### 规则求值

`evaluateRuleAst(ast, context)` 按三值语义把规则 AST 节点求值为 `TRUE`、`FALSE` 或 `UNKNOWN`。调用方通过 `RuleEvaluationContext.getMetric` 提供指标观测；缺失、`NULL` 或 `INVALID` 的观测产生 `UNKNOWN`。`evaluateRuleOutcomes` 把规则结果聚合为 `HIT`、`INSUFFICIENT_DATA` 或 `NO_HIT`。

### 评分与恢复

`computeScore(hitRuleScores, multiHitBonus)` 返回 `min(100, max(score) + bonus * (count - 1))`，无命中时返回 `null`。`scoreToSeverity(score, bands)` 使用传入分段把分值映射为严重度（`DEFAULT_SEVERITY_BANDS` 保存冻结分段）。`selectProposalRule(hitRules)` 选出带提案类型的最高优先级命中规则，优先级相同按规则 id 升序打破平局。`updateRecoveryStreak` 在数据质量为 `NORMAL` 的 `NO_HIT` 时推进连续无命中计数，在 `HIT` 时重置，其他情况保持不变，并在计数达到 `requiredNoHitWindows` 时报告恢复。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策——点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/common.ts` | 共享原语：id、时刻、十进制字符串、窗口、数据质量、采集状态、源引用、实体范围 |
| `src/enums.ts` | 每个对象、状态与查询词汇的封闭枚举值列表 |
| `src/errors.ts` | 带重试标记的工具错误码与任务失败原因 |
| `src/rules.ts` | 规则 DSL AST 模式、字面量与时长原语、规则集校验 |
| `src/objects.ts` | 含 `RiskEventHistory` 的领域对象、状态枚举与类别到提案类型的映射 |
| `src/state-machines.ts` | 转移行类型、查询辅助函数、全部转移表、AttackEvent 推导、任务到采集状态映射 |
| `src/attack-events.ts` | AttackEvent 关联过滤、关联状态推导与规则命中关联候选选择 |
| `src/proposals.ts` | Proposal 类别映射、目录校验、终态、合法后续操作与意图比较 |
| `src/scoring.ts` | 三值结果类型、严重度分段、分值与严重度计算、提案选择、恢复连续窗口 |
| `src/rule-evaluation.ts` | 指标观测与求值上下文、基于规则 DSL 的 AST 求值 |
| `src/index.ts` | 公共再导出 |

转移表是数据而非分支代码，因此契约表与其实现不会漂移。非法转移返回结构化结果而不是抛异常。求值是确定性的且没有隐藏状态；调用方通过上下文对象掌握指标访问。

</details>

-----

<a id="further-exploration"></a>
## 进一步探索

- [契约包](../contracts/README.zh.md) — 工具模式、事件 DTO、管理员命令、配置模式与 SQLite 模式。
- [包组地图](../README.zh.md) — risk-monitor 包组及其包职责。
- [包组总览](../../README.zh.md) — 仓库的包组与发布分类。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文——点击展开</summary>

领域包使用 `@deepseek-ai/dsh-util-values` 的 `assertNever`；契约包依赖领域包并再导出。变更转移或求值规则需要同步更新对应契约 fixture 与领域测试。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- Task、Delivery、Outbox 与 EventLifecycle 的转移表是推导出的契约选择：需求 01 与 03 只列出 RiskCycle、Proposal、InspectionCycle 与 Event 状态的转移。
- 本包只以纯函数执行转移、规则与评分；指标采集、持久化与恢复编排属于 Host 应用层。
