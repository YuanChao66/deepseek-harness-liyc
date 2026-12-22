---
description: "Package map for risk-monitor: frozen contract schemas, domain objects, state machines, and deterministic scoring for the risk-monitor Host plugin."
kind: "package-group"
---

# risk-monitor/ — risk-monitor contracts and domain

English | [中文](README.zh.md)

## Summary

The `risk-monitor/` group holds the frozen contract and domain packages that every risk-monitor workflow builds on. `contracts/` owns the tool, event, admin, configuration, idempotency, and SQLite schemas; `domain/` owns the state-machine tables, three-valued rule evaluation, scoring, and recovery streaks. Both are libraries: they register no Cordis service, tool, or event, and the Host plugin that composes them lives outside this group.

## Table of Contents

- [Packages](#packages)
- [Related documentation](#related-documentation)
- [Dev Note](#dev-note)

-----

<a id="packages"></a>
## Packages

Each package owns one frozen layer of the risk-monitor contract baseline.

| Package | Role |
|---|---|
| [`contracts/`](contracts/README.md) | Frozen tool, event, admin, configuration, idempotency, and SQLite contracts |
| [`domain/`](domain/README.md) | State-machine tables, rule evaluation, scoring, and recovery streaks |

-----

<a id="related-documentation"></a>
## Related documentation

- [Contracts package](contracts/README.md) — schemas, validation helpers, fixtures, and configuration samples.
- [Domain package](domain/README.md) — transition tables, rule evaluation, scoring, and recovery streaks.
- [Package group map](../README.md) — the repository's package groups and their release classification.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

The contract baseline is frozen against risk-monitor requirements 01 V1.10, 02 V1.4, and 03 V1.3; changing a contract requires bumping the affected schema version and updating every consumer.

</details>
