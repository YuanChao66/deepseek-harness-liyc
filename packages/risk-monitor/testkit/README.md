---
description: "Test support for risk-monitor: recording lifecycle port doubles, deterministic clock and identifiers, audit and logger recorders, and tool use-case doubles."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-testkit

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-testkit` provides the shared test doubles for the risk-monitor packages: `RecordingLifecyclePorts` records every lifecycle port call in order and can simulate a lock conflict, `RecordingToolUseCases` records tool invocations and returns or throws a configured outcome, `FixedClock`, `SequentialIdGenerator`, `RecordingAuditPort`, `RecordingLogger`, and `TestReadiness` give deterministic behavior, and `makeTestRuntimeConfig`, `makeTestBusinessConfig`, and `EMPTY_RECOVERY_SUMMARY` supply valid defaults. It is test support only and is not loaded by the Host plugin.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## Use this package

`RecordingLifecyclePorts` implements `LifecyclePorts` from the application package. Its `calls` array contains each port method name in call order, which lets lifecycle tests assert the exact startup and shutdown sequences. Pass `{ lockConflict: true, lockConflictOwner }` to make `lock.acquire` throw `RiskMonitorLockConflictError`, and set `recovery` to a `RecoverySummary` to control what `storage.restore` returns. `makeTestRuntimeConfig(overrides)` returns a schema-valid `DshRuntimeConfig`, including default `logging` rotation limits; `RecordingToolUseCases` records `ToolUseCaseContext` objects and exposes mutable `result` and `error` fields for tool service tests. `makeTestBusinessConfig(overrides)` returns a schema-valid `BusinessConfig` with a MySQL business source, a `MYSQL_LOG_TABLE` log source carrying an `errorClassMapping`, an `SSH_FILE` log source whose command template declares a `keyword` parameter, and the global log query limits.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/index.ts` | All test doubles, recording ports, and fixture defaults |

Every double implements an application port interface, so tests fail to compile if a port changes. The recording doubles are plain classes with no timers, no filesystem access, and no global state.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Application package](../application/README.md) — the port interfaces implemented by the doubles.
- [Contracts package](../contracts/README.md) — the configuration and audit schemas used by the fixtures.
- [Host plugin package](../plugin/README.md) — tests that exercise the real adapters instead.
- [Package group map](../README.md) — the risk-monitor group and its package roles.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

Tests in `tests/testkit.spec.ts` verify each double, including the lock-conflict error code and the config rejection of business fields. Keep the doubles aligned with the application ports whenever a port changes.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- The package contains test doubles and fixture defaults only; it implements no production adapter and is not a published runtime dependency of the Host plugin.
- Business use-case fixtures for the eleven tools arrive with the tickets that implement those use cases.
