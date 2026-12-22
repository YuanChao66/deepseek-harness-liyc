---
description: "Stateless risk-monitor session policy plugin that restricts each owned agent to the eleven risk-monitor business tools plus ask_user_question."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-agent-profile

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-agent-profile` provides the stateless `risk-monitor-session-policy` Cordis plugin. When mounted in a preset or agent scope, it calls `agent.ctx.tools.restrict({ allow: [...TOOL_NAMES, 'ask_user_question'] })` for every owned agent, so the agent sees the eleven risk-monitor business tools registered by the global Host plugin plus `ask_user_question`, and nothing else. The policy registers no tool, writes no storage, starts no scheduler, and fails closed when an agent context or its tools service is unavailable.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## Use this package

Mount the plugin in the preset scope that should carry the policy. It injects `agents` and `tools` and takes an empty configuration object. On startup it restricts every existing agent in its scope; afterwards it listens for `agent/created` and `agent/disposed`. The `allow` list contains `TOOL_NAMES` from `@deepseek-ai/dsh-risk-monitor-contracts` plus `ask_user_question`. Each restriction disposer is released when the agent is disposed or when the policy plugin unloads, restoring the agent's inherited tool visibility. When `agent.ctx`, `agent.ctx.tools`, or `tools.restrict` is unavailable or rejects the filter, the plugin throws `RiskMonitorSessionPolicyError` instead of leaving the agent unrestricted.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/index.ts` | Cordis plugin entry: `name`, `inject`, empty `Config`, `apply` |
| `src/policy.ts` | `installSessionPolicy`, allowed tool list, `RiskMonitorSessionPolicyError` |

The policy uses `ctx.tools.restrict` rather than registering same-named tools in the agent scope, so the global Host tools stay the single source of truth and tool count is unchanged. Scope ownership is checked with `scopeOf(ctx)` and `scopeChainOf(agent)`, so a preset-scoped policy restricts only agents mounted under that preset. The restriction disposers are stored per agent and cleaned through `ctx.effect` and the `agent/disposed` event.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Host plugin package](../plugin/README.md) — the global Host plugin that registers the eleven tools.
- [Contracts package](../contracts/README.md) — `TOOL_NAMES` and tool schemas.
- [Package group map](../README.md) — the risk-monitor group and its package roles.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

`tests/policy.spec.ts` exercises the policy against the real tools stack, including agent creation and disposal, plugin unload, fail-closed behavior when `agent.ctx` is absent, and preset-scoped ownership. Mounting the policy in a shipped preset remains a later preset-integration step.

</details>

-----

<a id="model-experience"></a>
## Model Experience

Indirectly, through the `ctx.tools.restrict` allow-list it applies to each owned agent's scoped tools service, which changes which inherited tools the model can call without adding a tool, prompt section, or Session event.

#### KV Cache effect

None; this package neither assembles nor sends model requests.

## Known Limitations and Deferred Work

- Full preset integration is deferred: the package ships the policy plugin and its tests, and the preset that mounts it must be updated in a later ticket.
- The policy depends on `ctx.tools.restrict` being available in the agent scope and on the eleven business tools being inherited from the global Host plugin; it intentionally fails closed otherwise.
- The policy is stateless and enforces no business rule beyond tool visibility; session-level permissions and guards remain with the tools and the Host application layer.
