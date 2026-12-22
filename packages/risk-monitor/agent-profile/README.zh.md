---
description: "无状态的 risk-monitor 会话策略插件：把每个所属 agent 限制为十一个 risk-monitor 业务工具加 ask_user_question。"
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-agent-profile

[English](README.md) | 中文

## 概述

`@deepseek-ai/dsh-risk-monitor-agent-profile` 提供无状态的 `risk-monitor-session-policy` Cordis 插件。挂载到 preset 或 agent 作用域后，它对每个所属 agent 调用 `agent.ctx.tools.restrict({ allow: [...TOOL_NAMES, 'ask_user_question'] })`，使该 agent 只能看到全局 Host 插件注册的十一个 risk-monitor 业务工具以及 `ask_user_question`，别无其他。该策略不注册工具、不写存储、不启动调度器，并在 agent 上下文或其 tools 服务不可用时失败关闭。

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

把插件挂载到需要承载策略的 preset 作用域。它注入 `agents` 与 `tools`，并接受空配置对象。启动时它限制作用域内所有已存在的 agent，随后监听 `agent/created` 与 `agent/disposed`。`allow` 列表包含 `@deepseek-ai/dsh-risk-monitor-contracts` 的 `TOOL_NAMES` 以及 `ask_user_question`。每个限制的注销函数会在 agent 销毁或策略插件卸载时释放，恢复该 agent 继承的工具可见性。当 `agent.ctx`、`agent.ctx.tools` 或 `tools.restrict` 不可用或拒绝该过滤器时，插件抛出 `RiskMonitorSessionPolicyError`，而不会让 agent 处于不受限制的状态。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>源码地图与设计决策 — 点击展开</summary>

| 文件 | 职责 |
|---|---|
| `src/index.ts` | Cordis 插件入口：`name`、`inject`、空 `Config`、`apply` |
| `src/policy.ts` | `installSessionPolicy`、允许工具列表、`RiskMonitorSessionPolicyError` |

策略使用 `ctx.tools.restrict`，而不是在 agent 作用域注册同名工具，因此全局 Host 工具仍是唯一事实来源，工具总数不变。作用域归属通过 `scopeOf(ctx)` 与 `scopeChainOf(agent)` 判断，所以 preset 作用域内的策略只限制挂载在该 preset 下的 agent。限制注销函数按 agent 保存，并通过 `ctx.effect` 与 `agent/disposed` 事件清理。

</details>

-----

<a id="further-exploration"></a>
## 进一步阅读

- [Host 插件包](../plugin/README.zh.md) — 注册十一个工具的全局 Host 插件。
- [Contracts 包](../contracts/README.zh.md) — `TOOL_NAMES` 与工具模式。
- [包分组地图](../README.zh.md) — risk-monitor 分组及其包职责。

-----

<a id="dev-note"></a>
## 开发备注

<details>
<summary>维护者工作上下文 — 点击展开</summary>

`tests/policy.spec.ts` 针对真实 tools 栈验证该策略，包括 agent 创建与销毁、插件卸载、缺少 `agent.ctx` 时的失败关闭，以及 preset 作用域归属。把策略挂载进正式 preset 仍留待后续 preset 集成步骤。

</details>

-----

<a id="model-experience"></a>
## Model Experience

Indirectly, through the `ctx.tools.restrict` allow-list it applies to each owned agent's scoped tools service, which changes which inherited tools the model can call without adding a tool, prompt section, or Session event.

#### KV Cache effect

None; this package neither assembles nor sends model requests.

<a id="known-limitations-and-deferred-work"></a>
## 已知限制与后续工作

- 完整 preset 集成留待后续票：本包交付策略插件及其测试，挂载它的 preset 需在后续票中更新。
- 策略依赖 agent 作用域中可用的 `ctx.tools.restrict`，以及从全局 Host 插件继承的十一个业务工具；不满足时有意失败关闭。
- 策略无状态，除工具可见性外不执行业务规则；会话级权限与守卫仍由工具与 Host 应用层负责。
