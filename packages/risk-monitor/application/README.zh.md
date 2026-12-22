---
description: "risk-monitor Host 生命周期编排、服务端口、工具调用服务、审计记录构造器与结构化生命周期错误。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-application

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-application` 保存 risk-monitor Host 应用层：通过显式端口执行既定启动与关闭顺序的生命周期编排器、由 Host 插件与基础设施适配器实现的端口接口、按冻结契约校验输入输出并写审计记录的工具调用服务，以及结构化生命周期错误。它不做 I/O，也不注册任何 Cordis 服务、工具或事件。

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

`LifecycleOrchestrator` 按顺序执行 `LIFECYCLE_START_STEPS`：`config.resolve`、`businessConfig.loadAndValidate`、`lock.acquire`、`storage.openAndMigrate`、`storage.restore`、`scheduler.start`、`tools.registerAll`、`admin.start`、`readiness.markReady`。关闭时先标记运行时未就绪，再按顺序执行 `LIFECYCLE_STOP_STEPS`：`scheduler.stopAcceptingSchedules`、`scheduler.stopClaimingTasks`、`scheduler.drainInFlightOrReleaseLeases`、`storage.flushOutbox`、`tools.unregisterAll`、`admin.stop`、`storage.close`、`lock.release`。启动失败会停止接收工作并按逆序释放资源；锁冲突在抛出 `RiskMonitorLockConflictError` 之前写入一条 `SYSTEM` 审计记录。

### 端口

`LifecyclePorts` 汇集 `RuntimeConfigPort`、`BusinessConfigPort`、`DirectoryLockPort`、`StoragePort`、`SchedulerPort`、`ToolRegistrarPort`、`AdminWatcherPort`、`ReadinessPort`、`AuditPort`、`ClockPort`、`IdGeneratorPort` 与 `LoggerPort`。`StoragePort.restore` 返回 `RecoverySummary`，列出待处理任务、Outbox 与 Inbox 行、周期以及过期租约。每个端口都是后续里程碑注入权威适配器的接缝。

### 工具服务

`ToolService.invoke` 返回统一工具信封。运行时未就绪时返回 `PLUGIN_NOT_READY` 错误信封并写入 `REJECTED` 审计记录；就绪后通过 contracts 包校验输入与输出，并把单个用例委托给 `ToolUseCasePort`。`buildAuditRecord` 填充冻结的 `AuditRecord` 字段，`RiskMonitorConfigError`、`RiskMonitorBusinessConfigError`、`RiskMonitorLockConflictError` 与 `RiskMonitorLifecycleError` 均继承 `HarnessError`。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/ports.ts` | 生命周期步骤常量与全部 Host 端口接口 |
| `src/lifecycle.ts` | `LifecycleOrchestrator` 启动、关闭、回滚与状态机 |
| `src/tool-service.ts` | 工具信封构造、就绪门禁、输入输出校验、审计与用例委托 |
| `src/audit.ts` | 为工具与生命周期事件构造 `AuditRecord` |
| `src/errors.ts` | 结构化 `HarnessError` 子类与锁持有者元数据 |
| `src/index.ts` | 公共再导出 |

编排器只认识端口，从不导入基础设施代码。工具处理只做参数校验、就绪判断、幂等哈希记录、审计与单个用例调用；业务规则留在领域层。

</details>

-----

<a id="further-exploration"></a>
## 进一步阅读

- [Contracts 包](../contracts/README.zh.md) — 工具模式、信封、错误码、审计对象与配置模式。
- [Infrastructure 包](../infrastructure/README.zh.md) — 端口的 P1 基线适配器。
- [Host 插件包](../plugin/README.zh.md) — 组合本层的 `risk-monitor-host` 入口。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

启动与关闭步骤列表遵循需求 02 §2.5 与工单 #9；02 §6.1 在注册工具之前启动管理员 watcher，与 §2.5 和工单 #9 冲突，因此编排器先注册工具再启动 watcher。`tests/lifecycle.spec.ts` 用记录顺序的端口替身断言精确步骤顺序；改动顺序需要同时更新测试与规格。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 工具服务只交付 P1 基线：业务用例委托给 `ToolUseCasePort`，在 P2–P6 实现之前默认适配器返回结构化 `INTERNAL_ERROR`。
- 权威持久化、配置快照与热更新、凭证解析、审计与 PII 处理以及管理员命令通道属于后续票，通过端口注入。
