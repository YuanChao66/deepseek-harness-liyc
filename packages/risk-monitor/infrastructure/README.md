---
description: "P1 baseline risk-monitor infrastructure adapters: directory lock, YAML business configuration, SQLite bootstrap storage, deterministic scheduler, audit logging, and system clock and identifiers."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-infrastructure` supplies the P1 baseline adapters for the Host ports: a single-instance directory lock with PID and lease based stale-lock cleanup, the YAML business configuration loader and runtime configuration validator, a SQLite bootstrap storage that opens the database and applies the frozen schema migrations, a deterministic scheduler shell, a no-op administrator watcher, logging audit output, the system clock and identifier generator, and the unavailable-use-case adapter. Later tickets replace the individual adapters without changing the application ports.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## Use this package

### Directory lock

`DirectoryLockAdapter` creates `dataDir/.risk-monitor.lock` with the owner PID, instance id, acquisition time, heartbeat time, and lease expiry. A live owner or an unexpired lease rejects the second instance with `RiskMonitorLockConflictError`; a stale lock whose owner PID is gone or whose lease expired is removed and retried. A heartbeat timer renews the lease while the lock is held, and `release` removes the file only when its instance id still matches.

### Configuration

`RuntimeConfigAdapter` validates raw Host configuration through `dshRuntimeConfigSchema`, rejecting unknown fields such as business rules. `YamlBusinessConfigAdapter` reads the YAML file at `businessConfigPath`, parses it with `js-yaml`, validates it with `businessConfigSchema`, and runs `validateBusinessConfig`; any parse, schema, or cross-reference failure throws `RiskMonitorBusinessConfigError` during startup.

### Bootstrap storage

`SqliteBootstrapStorageAdapter` opens the SQLite file with `node:sqlite`, applies pending migrations from the contracts package inside a transaction, verifies that the schema v1 tables exist, and queries the pending tasks, outbox and inbox rows, inspection cycles, and expired leases for the recovery summary. `flushOutbox` checkpoints the write-ahead log and `close` releases the database handle.

### Scheduler, administrator, and system adapters

`DeterministicSchedulerAdapter` implements the scheduler lifecycle methods without timers or job claims; `NoopAdminWatcherAdapter` implements the watcher start and stop hooks without watching a directory. `LoggingAuditAdapter` writes each audit record as a structured log line through `LoggerPort`; `SystemClockAdapter` returns ISO timestamps; `RandomIdGeneratorAdapter` returns prefixed random ids; `UnavailableToolUseCaseAdapter` throws a structured `INTERNAL_ERROR` for every business use case.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/directory-lock.ts` | `DirectoryLockAdapter` with lease heartbeat and stale-lock cleanup |
| `src/runtime-config.ts` | `RuntimeConfigAdapter` validating Host configuration |
| `src/business-config.ts` | `YamlBusinessConfigAdapter` loading and validating business YAML |
| `src/storage.ts` | `SqliteBootstrapStorageAdapter` migration, recovery summary, WAL checkpoint, close |
| `src/scheduler.ts` | `DeterministicSchedulerAdapter` lifecycle shell |
| `src/admin-watcher.ts` | `NoopAdminWatcherAdapter` lifecycle shell |
| `src/audit.ts` | `LoggingAuditAdapter` |
| `src/system.ts` | `SystemClockAdapter` and `RandomIdGeneratorAdapter` |
| `src/tool-use-cases.ts` | `UnavailableToolUseCaseAdapter` |
| `src/index.ts` | Public re-exports |

The adapters own filesystem and process work only; they import the application ports and the frozen contracts, never the reverse. Lock timing constants are protocol defaults in the infrastructure adapter and are documented for the later persistence milestone.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Application package](../application/README.md) — ports, lifecycle orchestrator, and tool service.
- [Contracts package](../contracts/README.md) — configuration schemas, SQLite DDL, and migration helpers.
- [Host plugin package](../plugin/README.md) — default adapter composition.
- [Package group map](../README.md) — the risk-monitor group and its package roles.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

P1 keeps these adapters deliberately thin so the Host plugin can start, lock, migrate, recover, and shut down with real filesystem behavior. The tests in `tests/` use temporary directories to exercise real lock files, real YAML files, and a real SQLite database.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- `SqliteBootstrapStorageAdapter` is a bootstrap adapter, not the authoritative persistence layer: transactional persistence, backup before migration, rollback on failure, task leases, and Outbox delivery belong to P2.
- Configuration snapshots, hot reload, and rollback belong to P3; credential resolution belongs to P4; PII-aware audit and logging belong to P5; the administrator command watcher belongs to P6.
- `DeterministicSchedulerAdapter` performs no scheduled collection in P1, and `UnavailableToolUseCaseAdapter` answers every business tool with a structured `INTERNAL_ERROR` until the business use cases exist.
