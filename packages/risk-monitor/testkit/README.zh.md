---
description: "risk-monitor 测试支持：记录顺序的生命周期端口替身、确定性时钟与标识符、审计与日志记录器，以及工具用例替身。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-testkit

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-testkit` 提供 risk-monitor 各包共享的测试替身：`RecordingLifecyclePorts` 按顺序记录每次生命周期端口调用并可模拟锁冲突，`RecordingToolUseCases` 记录工具调用并返回或抛出配置的结果，`FixedClock`、`SequentialIdGenerator`、`RecordingAuditPort`、`RecordingLogger` 与 `TestReadiness` 提供确定性行为，`makeTestRuntimeConfig`、`makeTestBusinessConfig` 与 `EMPTY_RECOVERY_SUMMARY` 提供合法默认值。它只用于测试支持，不会被 Host 插件加载。

## 目录

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## 使用本包

`RecordingLifecyclePorts` 实现应用包的 `LifecyclePorts`。其 `calls` 数组按调用顺序包含每个端口方法名，使生命周期测试可以断言精确的启动与关闭顺序。传入 `{ lockConflict: true, lockConflictOwner }` 可让 `lock.acquire` 抛出 `RiskMonitorLockConflictError`，设置 `recovery` 为 `RecoverySummary` 可控制 `storage.restore` 的返回值。`makeTestRuntimeConfig(overrides)` 返回符合模式的 `DshRuntimeConfig`，包含默认 `logging` 轮转上限；`RecordingToolUseCases` 记录 `ToolUseCaseContext` 对象，并暴露可变的 `result` 与 `error` 字段供工具服务测试使用。`makeTestBusinessConfig(overrides)` 返回符合模式的 `BusinessConfig`，包含一个 MySQL 业务源、一个带 `errorClassMapping` 的 `MYSQL_LOG_TABLE` 日志源、一个命令模板声明 `keyword` 参数的 `SSH_FILE` 日志源，以及全局日志查询上限。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/index.ts` | 全部测试替身、记录端口与夹具默认值 |

每个替身都实现一个应用端口接口，因此端口变化时测试会编译失败。记录型替身是普通类，不使用定时器、不访问文件系统，也没有全局状态。

</details>

-----

<a id="further-exploration"></a>
## 进一步阅读

- [Application 包](../application/README.zh.md) — 替身实现的端口接口。
- [Contracts 包](../contracts/README.zh.md) — 夹具使用的配置与审计模式。
- [Host 插件包](../plugin/README.zh.md) — 使用真实适配器的测试。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

`tests/testkit.spec.ts` 中的测试验证每个替身，包括锁冲突错误码与配置对业务字段的拒绝。端口变化时同步更新这些替身。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 本包只包含测试替身与夹具默认值，不实现任何生产适配器，也不是 Host 插件的运行时依赖。
- 十一个工具的业务用例夹具会随实现这些用例的票一并提供。
