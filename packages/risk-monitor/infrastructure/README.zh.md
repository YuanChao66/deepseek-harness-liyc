---
description: "P1 基线 risk-monitor 基础设施适配器：目录锁、YAML 业务配置、SQLite 引导存储、确定性调度器、审计日志与系统时钟和标识符。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-infrastructure` 为 Host 端口提供 P1 基线适配器：带 PID 与租约陈旧锁清理的单实例目录锁、YAML 业务配置加载器与运行时配置校验器、打开数据库并执行冻结模式迁移的 SQLite 引导存储、确定性调度器外壳、空操作管理员 watcher、日志审计输出、系统时钟与标识符生成器，以及未实现用例适配器。后续票在不改变应用端口的前提下替换各个适配器。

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

`RuntimeConfigAdapter` 通过 `dshRuntimeConfigSchema` 校验原始 Host 配置，拒绝业务规则等未知字段。`YamlBusinessConfigAdapter` 读取 `businessConfigPath` 指向的 YAML 文件，用 `js-yaml` 解析，用 `businessConfigSchema` 校验并运行 `validateBusinessConfig`；任何解析、模式或交叉引用失败都会在启动期间抛出 `RiskMonitorBusinessConfigError`。

### 引导存储

`SqliteBootstrapStorageAdapter` 使用 `node:sqlite` 打开 SQLite 文件，在事务中执行 contracts 包的待应用迁移，校验模式 v1 表存在，并查询待处理任务、Outbox 与 Inbox 行、巡检周期和过期租约以生成恢复摘要。`flushOutbox` 执行预写日志检查点，`close` 释放数据库句柄。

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
| `src/storage.ts` | `SqliteBootstrapStorageAdapter` 迁移、恢复摘要、WAL 检查点与关闭 |
| `src/scheduler.ts` | `DeterministicSchedulerAdapter` 生命周期外壳 |
| `src/admin-watcher.ts` | `NoopAdminWatcherAdapter` 生命周期外壳 |
| `src/audit.ts` | `LoggingAuditAdapter` |
| `src/system.ts` | `SystemClockAdapter` 与 `RandomIdGeneratorAdapter` |
| `src/tool-use-cases.ts` | `UnavailableToolUseCaseAdapter` |
| `src/index.ts` | 公共再导出 |

适配器只承担文件系统与进程工作；它们导入应用端口与冻结契约，反向不成立。锁的时间常量是基础设施适配器中的协议默认值，已为后续持久化里程碑记录说明。

</details>

-----

<a id="further-exploration"></a>
## 进一步阅读

- [Application 包](../application/README.zh.md) — 端口、生命周期编排器与工具服务。
- [Contracts 包](../contracts/README.zh.md) — 配置模式、SQLite DDL 与迁移辅助函数。
- [Host 插件包](../plugin/README.zh.md) — 默认适配器组合。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

P1 刻意让这些适配器保持轻薄，使 Host 插件能够以真实文件系统行为启动、加锁、迁移、恢复和关闭。`tests/` 中的测试使用临时目录来验证真实锁文件、真实 YAML 文件与真实 SQLite 数据库。

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- `SqliteBootstrapStorageAdapter` 是引导适配器而非权威持久化层：事务持久化、迁移前备份、失败回滚、任务租约与 Outbox 投递属于 P2。
- 配置快照、热更新与回滚属于 P3；凭证解析属于 P4；PII 感知的审计与日志属于 P5；管理员命令 watcher 属于 P6。
- P1 的 `DeterministicSchedulerAdapter` 不执行定时采集，`UnavailableToolUseCaseAdapter` 在业务用例实现前对每个业务工具返回结构化 `INTERNAL_ERROR`。
