---
description: "risk-monitor 包组地图：冻结契约、确定性领域逻辑、Host 生命周期、基础设施适配器、agent 会话策略与测试支持。"
kind: "package-group"
---

# risk-monitor/ — risk-monitor 契约、领域与 Host 插件

[English](README.md) | 中文

## Summary

`risk-monitor/` 包组保存 risk-monitor Host 插件及其组合的各层。`contracts/` 负责工具、事件、管理员、配置、幂等与 SQLite 模式；`domain/` 负责状态机转移表、三值规则求值、评分与恢复连续窗口；`application/` 负责生命周期编排、端口、配置快照与重载、管理员命令处理、巡检周期快照绑定与工具服务；`infrastructure/` 提供文件系统、YAML、配置快照内容、权威 SQLite 持久化、调度器、审计与系统适配器；`plugin/` 是 `risk-monitor-host` Cordis 入口；`agent-profile/` 提供无状态的 `risk-monitor-session-policy`；`testkit/` 提供共享测试替身。

## Table of Contents

- [Packages](#packages)
- [Related documentation](#related-documentation)
- [Dev Note](#dev-note)

-----

<a id="packages"></a>
## Packages

每个包负责 risk-monitor Host 插件及其契约基线中的一层。

| 包 | 职责 |
|---|---|
| [`contracts/`](contracts/README.zh.md) | 冻结的工具、事件、管理员、配置、幂等与 SQLite 契约 |
| [`domain/`](domain/README.zh.md) | 状态机转移表、规则求值、评分与恢复连续窗口 |
| [`application/`](application/README.zh.md) | 生命周期编排、服务端口、配置快照与重载、管理员命令、周期绑定、工具服务、审计记录构造器与结构化错误 |
| [`infrastructure/`](infrastructure/README.zh.md) | 目录锁、YAML 配置、不可变快照内容、权威 SQLite 持久化、调度器、审计与系统适配器 |
| [`plugin/`](plugin/README.zh.md) | `risk-monitor-host` Cordis Host 插件、配置模式与工具注册 |
| [`agent-profile/`](agent-profile/README.zh.md) | 限制 agent 工具可见性的无状态 `risk-monitor-session-policy` |
| [`testkit/`](testkit/README.zh.md) | 共享的记录型生命周期端口、确定性时钟与标识符，以及工具用例替身 |

-----

<a id="related-documentation"></a>
## Related documentation

- [契约包](contracts/README.zh.md) — 模式、校验辅助函数、fixtures 与配置样例。
- [领域包](domain/README.zh.md) — 转移表、规则求值、评分与恢复连续窗口。
- [Host 插件包](plugin/README.zh.md) — `risk-monitor-host` 入口、配置与生命周期。
- [应用包](application/README.zh.md) — 端口、生命周期编排、配置快照与重载、管理员命令与工具服务。
- [基础设施包](infrastructure/README.zh.md) — 端口的默认适配器，包括权威持久化与快照内容。
- [Agent Profile 包](agent-profile/README.zh.md) — 无状态会话策略。
- [Testkit 包](testkit/README.zh.md) — 共享测试替身。
- [包组地图](../README.zh.md) — 仓库的包组及其发布分类。

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>维护者工作上下文——点击展开</summary>

契约基线依据 risk-monitor 需求 01 V1.10、02 V1.4 与 03 V1.3 冻结；变更契约需要提升受影响模式版本并更新所有消费方。Host 插件包遵循需求 02 §2.5 与工单 #9 的生命周期顺序；02 §6.1 在注册工具之前启动管理员 watcher，与 §2.5 和工单 #9 冲突，因此插件遵循 §2.5。P2–P6 通过应用端口替换基础设施适配器；P3 加入配置快照、热更新、回滚与管理员命令处理器。

</details>
