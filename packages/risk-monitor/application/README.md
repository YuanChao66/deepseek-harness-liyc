---
description: "Risk-monitor Host lifecycle orchestration, service and persistence ports, risk-aggregate transaction coordinator, tool invocation service, audit record builder, and structured lifecycle errors."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-application

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-application` holds the risk-monitor Host application layer: the lifecycle orchestrator that runs the documented startup and shutdown sequences through explicit ports, the port interfaces implemented by the Host plugin and infrastructure adapters, the persistence transaction coordinator that commits one risk aggregate with a logical Journal record, the tool invocation service that validates inputs and outputs against the frozen contracts and writes audit records, the task manager that persists asynchronous tasks with idempotency, leases, cancellation, deadlines, and concurrency budgets, the side-effect-free task status query service, the event standardization helpers and event lifecycle service that persist, version, and resolve collected events, and the structured lifecycle errors. It performs no I/O and registers no Cordis service, tool, or event.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## Use this package

### Lifecycle orchestration

`LifecycleOrchestrator` runs `LIFECYCLE_START_STEPS` in order: `config.resolve`, `businessConfig.loadAndValidate`, `lock.acquire`, `storage.openAndMigrate`, `storage.restore`, `storage.rebuildIndexes`, `storage.coordinateRecovery`, `scheduler.start`, `tools.registerAll`, `admin.start`, and `readiness.markReady`. Shutdown marks the runtime not ready and runs `LIFECYCLE_STOP_STEPS` in order: `scheduler.stopAcceptingSchedules`, `scheduler.stopClaimingTasks`, `scheduler.drainInFlightOrReleaseLeases`, `storage.flushOutbox`, `tools.unregisterAll`, `admin.stop`, `storage.close`, and `lock.release`. A failed start stops accepting work and releases resources in reverse order; a lock conflict writes a `SYSTEM` audit record before throwing `RiskMonitorLockConflictError`.

### Ports

`LifecyclePorts` bundles `RuntimeConfigPort`, `BusinessConfigPort`, `DirectoryLockPort`, `StoragePort`, `SchedulerPort`, `ToolRegistrarPort`, `AdminWatcherPort`, `ReadinessPort`, `AuditPort`, `ClockPort`, `IdGeneratorPort`, and `LoggerPort`. `StoragePort.restore` returns a `RecoverySummary` naming pending tasks, outbox and inbox rows, cycles, and expired leases without changing database state; `StoragePort.rebuildIndexes` rebuilds indexes, and `StoragePort.coordinateRecovery` coordinates the interrupted work described by that summary. `PersistencePort` extends `StoragePort` with serialized write transactions, pinned read snapshots, risk-event and risk-cycle reads, task and inspection-cycle writes, Journal replay, task lease and cancellation operations, Outbox and Inbox transitions, index rebuild, and export. `releaseTaskLease` releases a lease only when the caller names its current owner. Each port is the seam where a later milestone supplies its authoritative adapter.

### Persistence transaction coordinator

`PersistenceTransactionCoordinator.commitRiskAggregate` writes one `RiskEvent`, its `RiskCycle`, transitions, Evidence versions, attack events and links, Outbox rows, and a Journal logical record stored as a reserved `audit_log` row inside one SQLite transaction. The coordinator validates aggregate ownership before writing and returns an identical previously committed aggregate as a replay without duplicating rows; `verifyJournal` checks unique, contiguous Journal versions backed by persisted risk events.

### Tool service

`ToolService.invoke` returns the unified tool envelope. Before the runtime is ready it returns a `PLUGIN_NOT_READY` error envelope and writes a `REJECTED` audit record; after readiness it validates input and output through the contracts package and delegates the single use case to `ToolUseCasePort`. `buildAuditRecord` fills the frozen `AuditRecord` fields, and `RiskMonitorConfigError`, `RiskMonitorBusinessConfigError`, `RiskMonitorLockConflictError`, and `RiskMonitorLifecycleError` extend `HarnessError`.

### Task management and status queries

`TaskManager` persists each task as `QUEUED` inside the write transaction, derives the periodic and non-periodic idempotency keys, and returns the existing task for a repeated key with the same input hash; a repeated periodic key with a different input hash raises `IDEMPOTENCY_CONFLICT`. `claimTask` admits a task only within the business configuration's global and per-type concurrency budgets, expires overdue leases to `UNKNOWN`, and records the lease, attempt, and audit entry; `heartbeatTask`, `updateProgress`, `completeTask`, and `releaseTask` require the current lease owner. `requestCancel` records cooperative cancellation, `checkpointCancellation` finalizes a cancelled task, and completion past `deadlineAt` yields `TIMED_OUT`. `QueryTaskStatusService` reads a task or inspection cycle without side effects and returns the separated `taskStatus` and `collectionStatus`, including `PARTIAL` coverage reasons; `QueryTaskStatusUseCase` routes `query_task_status` and delegates other tool names.

### Event standardization and lifecycle

`events.ts` normalizes wall-clock and offset timestamps to UTC, evaluates half-open business windows, builds the five event DTO payloads, marks timestamp ordering deviations without rewriting original timestamps, derives idempotency keys over source, table, primary key, and source version, and standardizes mapped source rows and system metric samples into `Event` records whose `DataQuality` is independent of collection and event status. `EventLifecycleService` ingests an Event inside one persistence transaction: it rejects in-place mutation, returns identical replays as `DUPLICATE` without a new row, creates a new Event version and marks the previous accepted version `SUPERSEDED` when the source version changes, keeps `QUARANTINED` events for `ACCEPT` or `REJECT` resolution, and applies the late-data policy: within the threshold it records a sequential recalculation version and retains the configured history, and beyond the threshold it drops the event, writes an audit record, and calls the alert sink. `PersistencePort`, `PersistenceWriteTransaction`, and `PersistenceSnapshotReader` expose Event, EventLifecycle, and audit reads and writes; `RiskMonitorEventError` carries the event error codes.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/ports.ts` | Lifecycle step constants and every Host port interface |
| `src/persistence.ts` | `PersistencePort`, Journal and lease types, and `PersistenceTransactionCoordinator` |
| `src/lifecycle.ts` | `LifecycleOrchestrator` startup, shutdown, rollback, and state machine |
| `src/tool-service.ts` | Tool envelope construction, readiness gate, input/output validation, audit and use-case delegation |
| `src/task-manager.ts` | `TaskManager`: async enqueue, idempotency, leases, budgets, progress, deadline, and cancellation |
| `src/query-task-status.ts` | `QueryTaskStatusService` and `QueryTaskStatusUseCase` for side-effect-free status queries |
| `src/audit.ts` | `AuditRecord` construction for tool and lifecycle events |
| `src/errors.ts` | Structured `HarnessError` subclasses and lock-owner metadata |
| `src/events.ts` | Timestamp normalization, event DTO construction, mapped-row and metric standardization, idempotency, status and lifecycle transitions, late-data assessment |
| `src/event-lifecycle.ts` | `EventLifecycleService` ingestion, versioning, supersession, quarantine resolution, late-data recalculation and drop alerts, and audit records |
| `src/index.ts` | Public re-exports |

The orchestrator knows only the ports; it never imports infrastructure code. The coordinator owns the atomic risk-aggregate write and Journal record but leaves SQLite details to the persistence port. Tool handlers do argument validation, readiness, idempotency-hash recording, audit, and a single use-case call; business rules stay in the domain layer.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Contracts package](../contracts/README.md) — tool schemas, envelopes, error codes, audit object, and configuration schemas.
- [Infrastructure package](../infrastructure/README.md) — default adapters for the ports.
- [Host plugin package](../plugin/README.md) — the `risk-monitor-host` entry that composes this layer.
- [Package group map](../README.md) — the risk-monitor group and its package roles.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

The startup and shutdown step lists follow requirements 02 §2.5 and issue #9; 02 §6.1 starts the administrator watcher before tool registration, which conflicts with §2.5 and issue #9, so the orchestrator registers tools before starting the watcher. Tests in `tests/lifecycle.spec.ts` assert the exact step order with a recording port double; changing an order requires updating the tests and the specification together. P2 adds the persistence port and coordinator without changing the lifecycle order; the infrastructure package supplies the SQLite implementation.

C1 adds `TaskManager` and the task status query over the existing persistence transaction surface; concurrency budgets come from the business configuration and are re-read on each claim.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- The default use-case adapter routes `query_task_status` to `QueryTaskStatusService`; the remaining ten business tools still return a structured `INTERNAL_ERROR` until their business workflow tickets implement them.
- Authoritative persistence is implemented by the infrastructure package; configuration snapshots and hot reload, credential resolution, audit and PII handling, retention jobs, and the administrator command channel belong to later tickets and are injected through the ports.
- The frozen schema v1 `event` and `event_lifecycle` tables do not store `piiLevel`, `auditRef`, `configSnapshotId`, or `sourceVersions`; read-back derives `piiLevel` as `NONE`, `auditRef` from the lifecycle reference, and `createdAt`/`updatedAt` from `ingestedAt`. Tokenized payload values and their `TOKENIZED` classification exist only in memory. Late-data recalculation is recorded as versioned audit requests; actual metric recalculation versions belong to R1.
