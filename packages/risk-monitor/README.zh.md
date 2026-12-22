---
description: "risk-monitor 包组地图：为 risk-monitor Host 插件冻结契约模式、领域对象、状态机与确定性评分。"
kind: "package-group"
---

# risk-monitor/ — risk-monitor 契约与领域

[English](README.md) | 中文

## Summary

`risk-monitor/` 包组保存每个 risk-monitor 工作流赖以构建的冻结契约与领域包。`contracts/` 负责工具、事件、管理员、配置、幂等与 SQLite 模式；`domain/` 负责状态机转移表、三值规则求值、评分与恢复连续窗口。两者都是库：它们不注册 Cordis 服务、工具或事件，组合它们的 Host 插件位于本包组之外。

## Table of Contents

- [Packages](#packages)
- [Related documentation](#related-documentation)
- [Dev Note](#dev-note)

-----

<a id="packages"></a>
## Packages

每个包负责 risk-monitor 契约基线中的一个冻结层。

| 包 | 职责 |
|---|---|
| [`contracts/`](contracts/README.zh.md) | 冻结的工具、事件、管理员、配置、幂等与 SQLite 契约 |
| [`domain/`](domain/README.zh.md) | 状态机转移表、规则求值、评分与恢复连续窗口 |

-----

<a id="related-documentation"></a>
## Related documentation

- [契约包](contracts/README.zh.md) — 模式、校验辅助函数、fixtures 与配置样例。
- [领域包](domain/README.zh.md) — 转移表、规则求值、评分与恢复连续窗口。
- [包组地图](../README.zh.md) — 仓库的包组及其发布分类。

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>维护者工作上下文——点击展开</summary>

契约基线依据 risk-monitor 需求 01 V1.10、02 V1.4 与 03 V1.3 冻结；变更契约需要提升受影响模式版本并更新所有消费方。

</details>
