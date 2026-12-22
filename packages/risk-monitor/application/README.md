---
description: "Risk-monitor Host lifecycle orchestration, service and persistence ports, configuration snapshot and reload service, administrator command service and use cases, risk-aggregate transaction coordinator, tool invocation service, audit record builder, and structured lifecycle errors."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-application

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-application` holds the risk-monitor Host application layer: lifecycle orchestration through explicit ports, the ports implemented by the Host plugin and infrastructure adapters, configuration snapshot, reload, rollback, and administrator command services with the application use cases those commands dispatch, the persistence coordinator that commits one risk aggregate with a logical Journal record, the tool invocation service that validates inputs and outputs, redacts PII, and writes audit records, the retention service that archives and deletes expired Evidence with audit records and purges expired PII vault tokens, and structured lifecycle errors. It performs no I/O and registers no Cordis service, tool, or event.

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

`LifecyclePorts` bundles `RuntimeConfigPort`, `BusinessConfigPort`, `DirectoryLockPort`, `StoragePort`, `SchedulerPort`, `ToolRegistrarPort`, `AdminWatcherPort`, `ReadinessPort`, `AuditPort`, `ClockPort`, `IdGeneratorPort`, and `LoggerPort`. `StoragePort.restore` returns a `RecoverySummary` naming pending tasks, outbox and inbox rows, cycles, and expired leases without changing database state; `StoragePort.rebuildIndexes` rebuilds indexes, and `StoragePort.coordinateRecovery` coordinates the interrupted work described by that summary. `PersistencePort` extends `StoragePort` with serialized write transactions, pinned read snapshots, risk-event, risk-cycle, proposal, and proposal-review reads and writes, risk-cycle version reads, task and inspection-cycle writes, Journal replay, task lease and cancellation operations, Outbox and Inbox transitions, index rebuild, export, append-only audit append and query operations, and retention listing and audited Evidence deletion. `PiiRedactorPort` defines configured field policies, masking, salted hashing, tokenization, recursive value and text redaction, and plaintext rejection; `PiiVaultPort` adds token resolution, deletion, and expired-token listing; `EvidenceArchivePort` and `RetentionPort` define archive-before-delete and retention runs. `releaseTaskLease` releases a lease only when the caller names its current owner. Each port is the seam where a later milestone supplies its authoritative adapter.

### Persistence transaction coordinator

`PersistenceTransactionCoordinator.commitRiskAggregate` writes one `RiskEvent`, its `RiskCycle`, transitions, Evidence versions, attack events and links, Outbox rows, and a Journal logical record stored as a reserved `audit_log` row inside one SQLite transaction. The coordinator validates aggregate ownership before writing and returns an identical previously committed aggregate as a replay without duplicating rows; `verifyJournal` checks unique, contiguous Journal versions backed by persisted risk events.

### Configuration snapshots and hot reload

`ConfigService` loads business configuration through `BusinessConfigPort`, validates it with the frozen schema and cross-reference checks, computes canonical SHA-256 hashes for the DSH runtime configuration, business configuration, and schedule, and stores an immutable `ConfigSnapshot` row plus sidecar content through `ConfigSnapshotContentPort`. `activateInitialSnapshot` reuses an identical active snapshot or creates version 1 after storage opens. `reload` validates the new configuration, retains the active snapshot with a warning and a `REJECTED` audit record when validation fails, compares `expectedVersion` atomically in the configuration store, marks the previous active snapshot `SUPERSEDED`, and inserts the new active snapshot and audit record in one transaction. `rollback` validates the target snapshot's stored content and credential references, then creates a new active version with `rolledBackFrom` set to the previous active snapshot; the target row stays unchanged and the previous active row becomes `ROLLED_BACK`. `bindNewWork` and `resolveBinding` pin the active snapshot for newly created tasks and cycles. Every content read re-reads the sidecar and compares its canonical hash with the snapshot row, so missing or tampered content fails with `CONFIG_SNAPSHOT_CONTENT_INVALID` instead of serving cached data. Optional `CredentialReferencePort` validation reports missing credential references. `CredentialAdapter` implements that port over `CredentialProviderPort`: it resolves the current value on every access, validates configured references through `describe` without resolving values, and fails closed with structured errors and a `REJECTED` audit record when the provider is absent or a reference is missing, unconfigured, empty, or invalid. DSH credentials expose no expiry or revocation signal; the adapter honors an optional `expiresAt` timestamp supplied by a provider and rejects an already-expired credential with `CREDENTIAL_EXPIRED`, while a revoked or unavailable reference resolves to no value and fails closed on the next access. Rotation auditing records only reference names, signing key ids, and change kinds; the administrator signing-key baseline is established when a snapshot activates or reloads, tracked references accumulate across reloads, and a baseline failure is retried on the next update event. The adapter rejects private-key PEM material in the signing keyring. `ConfigService` collects references from `sources[].credentialRef`, `targets[].credentialRef`, `notification.webhook.credentialRef`, and `admin.signingKeyRef`; the Host composition supplies the adapter.

### Administrator commands

`AdminCommandService.handle` validates an `admin_command` envelope and payload hash, returns the stored result for an identical `commandId` and payload, rejects a conflicting payload with `IDEMPOTENCY_CONFLICT`, checks `allowedCommands` and `authMode`, rejects replayed nonces, claims the command and nonce atomically, and dispatches the operation through the `ADMIN_COMMAND_HANDLERS` registry in `src/admin-use-cases.ts`. `CONFIG_RELOAD` and `CONFIG_ROLLBACK` delegate to `ConfigService`; the other seven operations (`PROPOSAL_REVIEW_RECORD`, `RISK_CYCLE_CLOSE`, `RISK_CYCLE_REOPEN`, `RISK_CYCLE_OBSERVE_START`, `UNKNOWN_RESOLVE`, `CYCLE_CATCHUP`, and `TASK_CANCEL`) run as application use cases inside one `PersistencePort.runWriteTransaction` that validates `expectedVersion`, applies the domain state-machine transition, writes the aggregate, and appends the `ADMIN` audit record. A rejected command row and its `REJECTED` audit record are persisted atomically with `NOT_FOUND`, `CONFLICT`, or `VALIDATION_ERROR`; a conflicting payload for an existing `commandId` records `admin.command.idempotency_conflict` without replacing the stored command or its result. `TASK_CANCEL` records a cooperative cancellation request on a `QUEUED` or `RUNNING` task (`cancelRequestedAt`, `cancelReason`, incremented version) and leaves the final `CANCELLED` transition to the worker checkpoint. An unexpected failure rolls back the transaction, records only the failure code, and finalizes the command as `UNKNOWN` with an `admin.command.failed` audit record. When the administrator runtime configuration or persistence is unavailable, the handler fails closed with `AUTHORIZATION_ERROR` and records a `REJECTED` audit entry; malformed envelopes are also audited before the error is thrown. Signature verification and directory ACL enforcement are implemented by the infrastructure `AdminCommandAdapter`.

### Inspection cycle snapshot binding

`InspectionCycleBindingService.bindWindow` computes the `inspection_cycle` idempotency key from `scheduleId`, `windowStart`, and `windowEnd`. An existing cycle for that key is returned unchanged with its original snapshot; a new window binds the current active snapshot and creates a `PENDING` cycle with the snapshot id and schedule hash. The C9 scheduler invokes this service; the service itself starts no timers.

### Tool service

`ToolService.invoke` returns the unified tool envelope. Before the runtime is ready it returns a `PLUGIN_NOT_READY` error envelope and writes a `REJECTED` audit record; after readiness it validates input and output through the contracts package and delegates the single use case to `ToolUseCasePort`. The optional `redactor` protects tool outputs, warnings, error messages, and log fields before they are returned or written; a value that still contains plaintext PII or credentials is rejected with `RISK_MONITOR_PII_PLAINTEXT`. Every invocation logs structured correlation fields (`traceId`, `correlationId`, `taskId`, `cycleId`, and `configSnapshotId`) and records an audit entry with `paramsHash`, actor `AGENT`, the session id as `actorId`, and the tool name as `action`. `buildAuditRecord` fills the frozen `AuditRecord` fields, including optional before/after state and PII level, and `RiskMonitorConfigError`, `RiskMonitorBusinessConfigError`, `RiskMonitorLockConflictError`, and `RiskMonitorLifecycleError` extend `HarnessError`. The optional `configSnapshotIdProvider` records the active snapshot id on tool envelopes and audit records.

### Retention and PII

`RetentionService.run` computes the Evidence cutoff from the active business configuration's `retention.evidenceDays`, lists expired Evidence versions oldest first, archives them before deleting each one in a transaction with a `SYSTEM` `retention.evidence.delete` audit record that carries the archive hash (not the archive filesystem path), then lists expired PII vault tokens, writes a `SYSTEM` `retention.pii_vault.purge` audit record, and deletes each listed token only after that audit write succeeds. The service reads the active parsed business configuration from `ConfigService.getActiveBusinessConfig` and performs no scheduling of its own.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/ports.ts` | Lifecycle step constants and every Host port interface |
| `src/config-service.ts` | `ConfigService`: business configuration validation, immutable snapshots, atomic reload, rollback, and snapshot binding |
| `src/config-store.ts` | `ConfigStorePort` and in-memory configuration, administrator command, and cycle stores |
| `src/admin-commands.ts` | `AdminCommandService` validating envelopes, claiming commands and nonces, and dispatching all nine administrator operations |
| `src/admin-use-cases.ts` | Application use cases for the nine administrator commands with transaction, `expectedVersion`, and audit semantics |
| `src/inspection-cycle-binding.ts` | `InspectionCycleBindingService` fixing snapshots by cycle window idempotency key |
| `src/persistence.ts` | `PersistencePort`, Journal and lease types, and `PersistenceTransactionCoordinator` |
| `src/lifecycle.ts` | `LifecycleOrchestrator` startup, shutdown, rollback, and state machine |
| `src/tool-service.ts` | Tool envelope construction, readiness gate, input/output validation, redaction, structured logging, audit, and use-case delegation |
| `src/retention-service.ts` | `RetentionService`: archive and delete expired Evidence with audit records and purge expired PII vault tokens |
| `src/audit.ts` | `AuditRecord` construction for tool and lifecycle events |
| `src/errors.ts` | Structured `HarnessError` subclasses and lock-owner metadata |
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

The startup and shutdown step lists follow requirements 02 §2.5 and issue #9; 02 §6.1 starts the administrator watcher before tool registration, which conflicts with §2.5 and issue #9, so the orchestrator registers tools before starting the watcher. Tests in `tests/lifecycle.spec.ts` assert the exact step order with a recording port double; changing an order requires updating the tests and the specification together. P2 adds the persistence port and coordinator without changing the lifecycle order; the infrastructure package supplies the SQLite implementation. P3 adds the configuration snapshot, administrator command, and cycle binding services without adding lifecycle steps; the Host plugin calls `activateInitialSnapshot` after storage opens. P5 adds the PII redaction and vault ports, retention service, audited Evidence deletion, and structured tool logging without adding lifecycle steps. P6 adds the administrator command dispatch registry and the seven non-configuration use cases without adding lifecycle steps; the infrastructure `AdminCommandAdapter` supplies signature verification, directory ACL checks, command and result files, and crash recovery.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- The tool service still delegates business use cases to `ToolUseCasePort`, and the default adapter returns a structured `INTERNAL_ERROR` until the business workflow tickets implement them.
- Credential resolution is implemented in `CredentialAdapter`: `ConfigService` validates credential references through `CredentialReferencePort`, and the Host composition wires it to the optional DSH `credentials` service. When that service is absent, startup and reload fail closed on any configured reference. Secret values are never persisted; the runtime audits `credentials/reference-updated` events for tracked references. Administrator signature verification and the command watcher transport are implemented in the infrastructure `AdminCommandAdapter`.
- Rule evaluation belongs to R3 and scheduled cycle execution to C9; this package supplies the command dispatch and use cases, while the infrastructure package supplies the local command-file transport, signature verification, and ACL enforcement.
- Authoritative persistence is implemented by the infrastructure package; P5 supplies PII redaction and vault ports, SQLite audit persistence, and the retention service. Retention is invoked explicitly through `RetentionPort.run`; a periodic scheduler trigger, external log shipping, and the full TBD-012 PII field taxonomy remain deferred.
