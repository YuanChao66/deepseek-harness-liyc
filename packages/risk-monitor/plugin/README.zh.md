---
description: "risk-monitor-host Cordis Host 插件：校验运行时配置、编排生命周期，并注册十一个 risk-monitor 业务工具。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-plugin

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-plugin` 是 profile 级的 `risk-monitor-host` Cordis 函数插件。它校验 DSH 运行时配置，通过应用层执行 P1 生命周期（校验业务配置、获取单实例目录锁、SQLite 引导与恢复、启动确定性调度器、注册工具、启动管理员 watcher、就绪），并通过 `ctx.tools.register` 注册十一个 risk-monitor 业务工具。其清理 effect 在卸载或 HMR 时停止运行时，并释放工具、锁、watcher、调度器与存储句柄。它不创建 MCP Server、私有工具注册表或管理员 Agent 工具。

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

插件导出 `name = 'risk-monitor-host'`、`inject = ['tools']`、`Config` 与 `apply`。配置只包含 Host 运行时字段：`enabled`、`dataDir`、`sqlitePath`、`businessConfigPath`、`scheduler.enabled`、`admin.{authMode, commandDir, acl, allowedCommands, signingKeyRef, clockSkewSeconds, nonceTtlSeconds}`、`notification.agentTarget.sessionId` 与 `logLevel`。它不携带规则、阈值、指标公式、数据源 SQL 或业务调度窗口；`RuntimeConfigAdapter` 会用严格的 `dshRuntimeConfigSchema` 重新校验原始对象，因此任何这类字段都会导致启动失败。`config/samples/cordis.patch.yml` 是带仅测试用数据目录的 profile patch 样例，并引用示例业务配置。

### 生命周期

`apply` 从 `runtime.ts` 创建运行时，启动它，并注册一个等待 `runtime.stop()` 的 `ctx.effect` 清理。启动遵循固定端口顺序：`config.resolve`、`businessConfig.loadAndValidate`、`lock.acquire`、`storage.openAndMigrate`、`storage.restore`、`scheduler.start`、`tools.registerAll`、`admin.start`、`readiness.markReady`。关闭时先标记运行时未就绪，再遵循 `scheduler.stopAcceptingSchedules`、`scheduler.stopClaimingTasks`、`scheduler.drainInFlightOrReleaseLeases`、`storage.flushOutbox`、`tools.unregisterAll`、`admin.stop`、`storage.close`、`lock.release`。同一数据目录上的第二个实例会写入 `SYSTEM` 审计记录并启动失败；工具只在恢复完成后注册，因此就绪前不存在可见业务工具。

### 工具注册

`ToolRegistrar` 对十一个 `TOOL_NAMES` 逐个调用 `ctx.tools.register`，保存每个注销函数，并在 `unregisterAll` 中全部释放。工具处理通过冻结的工具输入模式校验参数，返回统一信封，并为每次调用记录审计；就绪前工具服务返回 `PLUGIN_NOT_READY` 并写入 `REJECTED` 审计记录。管理员通道不注册为 Agent 工具。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/index.ts` | 函数插件入口：`name`、`inject`、`Config`、`apply` |
| `src/config.ts` | DSH 运行时字段的 Schemastery `Config` 模式 |
| `src/runtime.ts` | 默认适配器组合与生命周期运行时 |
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
- [Infrastructure 包](../infrastructure/README.zh.md) — 默认 P1 适配器。
- [Agent Profile 包](../agent-profile/README.zh.md) — 限制 agent 工具可见性的 `risk-monitor-session-policy`。
- [Contracts 包](../contracts/README.zh.md) — 工具模式、信封与配置模式。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

`tests/composition.host.spec.ts` 通过真实 Cordis Loader 与 Include 插件以及真实 tools 栈加载本插件，验证注册、通过 `entry.update` 停用并重新启用，以及单实例行为。`tests/runtime.spec.ts`、`tests/tool-registrar.spec.ts` 与 `tests/config.spec.ts` 覆盖生命周期顺序、工具注册与清理，以及配置边界。

</details>

-----

<a id="model-experience"></a>
## Model Experience

Indirectly, through the eleven risk-monitor business tools registered on the Host `tools` service; the tool definitions and contracts package own the model-visible schemas, rendered results, and logged outcomes, and this package adds no prompt section or Session event.

#### KV Cache effect

None; this package neither assembles nor sends model requests.

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- P1 只交付生命周期基线：十一个工具的业务用例尚未实现，在 P2–P6 替换默认用例适配器之前，工具调用返回结构化 `INTERNAL_ERROR`。
- 权威持久化与迁移备份（P2）、配置快照与热更新（P3）、凭证解析（P4）、审计与 PII 处理（P5）、管理员命令 watcher（P6）会在后续票中通过应用端口注入。
- 样例 `config/samples/cordis.patch.yml` 使用仅测试用路径，不是生产配置；真实业务配置在启动时从 `businessConfigPath` 校验。
