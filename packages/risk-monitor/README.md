---
description: "Package map for risk-monitor: frozen contracts, deterministic domain logic, Host lifecycle, infrastructure adapters, agent session policy, and test support."
kind: "package-group"
---

# risk-monitor/ — risk-monitor contracts, domain, and Host plugin

English | [中文](README.zh.md)

## Summary

The `risk-monitor/` group holds the risk-monitor Host plugin and the layers it composes. `contracts/` owns the tool, event, admin, configuration, idempotency, and SQLite schemas; `domain/` owns the state-machine tables, three-valued rule evaluation, scoring, and recovery streaks; `application/` owns lifecycle orchestration, ports, configuration snapshots and reload, administrator command handling, inspection-cycle snapshot binding, and the tool service; `infrastructure/` supplies the filesystem, YAML, configuration snapshot content, authoritative SQLite persistence, scheduler, audit, and system adapters; `plugin/` is the `risk-monitor-host` Cordis entry; `agent-profile/` provides the stateless `risk-monitor-session-policy`; and `testkit/` provides shared test doubles.

## Table of Contents

- [Packages](#packages)
- [Related documentation](#related-documentation)
- [Dev Note](#dev-note)

-----

<a id="packages"></a>
## Packages

Each package owns one layer of the risk-monitor Host plugin and its contract baseline.

| Package | Role |
|---|---|
| [`contracts/`](contracts/README.md) | Frozen tool, event, admin, configuration, idempotency, and SQLite contracts |
| [`domain/`](domain/README.md) | State-machine tables, rule evaluation, scoring, and recovery streaks |
| [`application/`](application/README.md) | Lifecycle orchestration, service ports, configuration snapshots and reload, administrator commands, cycle binding, tool service, audit record builder, structured errors |
| [`infrastructure/`](infrastructure/README.md) | Directory lock, YAML configuration, immutable snapshot content, authoritative SQLite persistence, scheduler, audit, and system adapters |
| [`plugin/`](plugin/README.md) | `risk-monitor-host` Cordis Host plugin, configuration schema, and tool registration |
| [`agent-profile/`](agent-profile/README.md) | Stateless `risk-monitor-session-policy` restricting agent tool visibility |
| [`testkit/`](testkit/README.md) | Shared recording lifecycle ports, deterministic clock and identifiers, and tool use-case doubles |

-----

<a id="related-documentation"></a>
## Related documentation

- [Contracts package](contracts/README.md) — schemas, validation helpers, fixtures, and configuration samples.
- [Domain package](domain/README.md) — transition tables, rule evaluation, scoring, and recovery streaks.
- [Host plugin package](plugin/README.md) — the `risk-monitor-host` entry, configuration, and lifecycle.
- [Application package](application/README.md) — ports, lifecycle orchestration, configuration snapshots and reload, administrator commands, and tool service.
- [Infrastructure package](infrastructure/README.md) — default adapters for the ports, including authoritative persistence and snapshot content.
- [Agent profile package](agent-profile/README.md) — the stateless session policy.
- [Testkit package](testkit/README.md) — shared test doubles.
- [Package group map](../README.md) — the repository's package groups and their release classification.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

The contract baseline is frozen against risk-monitor requirements 01 V1.10, 02 V1.4, and 03 V1.3; changing a contract requires bumping the affected schema version and updating every consumer. The Host plugin packages follow requirements 02 §2.5 and issue #9 for lifecycle order; 02 §6.1 starts the administrator watcher before tool registration, which conflicts with §2.5 and issue #9, so the plugin follows §2.5. P2–P6 replace the infrastructure adapters through the application ports; P3 adds configuration snapshots, hot reload, rollback, and the administrator command handler.

</details>
