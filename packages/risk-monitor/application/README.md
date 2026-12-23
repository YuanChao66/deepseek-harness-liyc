---
description: "Risk-monitor Host lifecycle orchestration, service and persistence ports, configuration snapshot and reload service, administrator command service, risk-aggregate transaction coordinator, tool invocation service, audit record builder, and structured lifecycle errors."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-application

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-application` holds the risk-monitor Host application layer: the lifecycle orchestrator, port interfaces for Host and infrastructure adapters, configuration snapshot and reload service, administrator command service for `CONFIG_RELOAD`, `CONFIG_ROLLBACK`, and `CYCLE_CATCHUP`, deterministic inspection scheduler with window calculation, cycle state machine, and catch-up, risk-aggregate transaction coordinator, tool invocation service, task manager with leases and concurrency budgets, side-effect-free task status query, event standardization and lifecycle services, MySQL business-data collection planning and orchestration, application log collection and read-only query, SSH component-metric collection, HTTP component-metric collection, eight-component metric sets, test-fixture metric parsers, coverage evaluation, production mapping gate, and structured lifecycle errors. It performs no I/O and registers no Cordis service, tool, or event.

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

### Configuration snapshots and hot reload

`ConfigService` loads business configuration through `BusinessConfigPort`, validates it with the frozen schema and cross-reference checks, computes canonical SHA-256 hashes for the DSH runtime configuration, business configuration, and schedule, and stores an immutable `ConfigSnapshot` row plus sidecar content through `ConfigSnapshotContentPort`. `activateInitialSnapshot` reuses an identical active snapshot or creates version 1 after storage opens. `reload` validates the new configuration, retains the active snapshot with a warning and a `REJECTED` audit record when validation fails, compares `expectedVersion` atomically in the configuration store, marks the previous active snapshot `SUPERSEDED`, and inserts the new active snapshot and audit record in one transaction. `rollback` validates the target snapshot's stored content and credential references, then creates a new active version with `rolledBackFrom` set to the previous active snapshot; the target row stays unchanged and the previous active row becomes `ROLLED_BACK`. `bindNewWork` and `resolveBinding` pin the active snapshot for newly created tasks and cycles. Every content read re-reads the sidecar and compares its canonical hash with the snapshot row, so missing or tampered content fails with `CONFIG_SNAPSHOT_CONTENT_INVALID` instead of serving cached data. Optional `CredentialReferencePort` validation reports missing credential references. `CredentialAdapter` implements that port over `CredentialProviderPort`: it resolves the current value on every access, validates configured references through `describe` without resolving values, and fails closed with structured errors and a `REJECTED` audit record when the provider is absent or a reference is missing, unconfigured, empty, or invalid. DSH credentials expose no expiry or revocation signal; the adapter honors an optional `expiresAt` timestamp supplied by a provider and rejects an already-expired credential with `CREDENTIAL_EXPIRED`, while a revoked or unavailable reference resolves to no value and fails closed on the next access. Rotation auditing records only reference names, signing key ids, and change kinds; the administrator signing-key baseline is established when a snapshot activates or reloads, tracked references accumulate across reloads, and a baseline failure is retried on the next update event. The adapter rejects private-key PEM material in the signing keyring. `ConfigService` collects references from `sources[].credentialRef`, `targets[].credentialRef`, `notification.webhook.credentialRef`, and `admin.signingKeyRef`; the Host composition supplies the adapter. `ConfigService` also validates embedded source and component mappings before activation, rejects invalid configuration with `RISK_MONITOR_BUSINESS_CONFIG_INVALID` without writing a snapshot, and stamps every source and manifest with the committed snapshot id; snapshot reads verify those bindings.

### Administrator commands

`AdminCommandService.handle` validates an `admin_command` envelope and payload hash, returns the stored result for an identical `commandId` and payload, rejects a conflicting payload with `IDEMPOTENCY_CONFLICT`, checks `allowedCommands` and `authMode`, rejects replayed nonces, claims the command and nonce atomically, dispatches `CONFIG_RELOAD` or `CONFIG_ROLLBACK` to `ConfigService` and `CYCLE_CATCHUP` to the optional catch-up handler, and finalizes the command status, result, error, and audit reference. When the administrator runtime configuration is unavailable, the handler fails closed with `AUTHORIZATION_ERROR` and records a `REJECTED` audit entry; malformed envelopes are also audited before the error is thrown. Without a configured catch-up handler, `CYCLE_CATCHUP` is rejected as an unsupported operation. Signature verification and ACL enforcement belong to the P6 administrator transport.

### Inspection cycles and deterministic scheduling

`InspectionCycleBindingService.bindWindow` computes the `inspection_cycle` idempotency key from `scheduleId`, `windowStart`, and `windowEnd`. An existing cycle for that key is returned unchanged with its original snapshot; a new window binds the current active snapshot and creates a `PENDING` or `MISSED` cycle with the snapshot id and schedule hash, and a conflicting hash for the same window raises `IDEMPOTENCY_CONFLICT`. `ScheduleWindowCalculator` computes half-open `[start, end)` windows in the business timezone for `every`, `daily`, `weekly`, `cron`, and `rrule` triggers, persists UTC instants, skips nonexistent DST local times, and chooses the earlier instant for repeated local times; cron uses the five-field Vixie subset from `@deepseek-ai/dsh-util-time` and rrule accepts that package's RFC 5545 subset, synthesizing a missing `DTSTART` at 1970-01-01T00:00 in the business timezone. `InspectionScheduler` implements `SchedulerPort`: on start it restores from persisted cycles, creates the current window on first enable, marks earlier unprocessed windows `MISSED` with warnings when `missedWindowPolicy` is `MARK_MISSED`, creates only the latest unprocessed window according to `catchUpPolicy`, and arms one timer after recovery completes; it uses no tools, LLM calls, agent sessions, or `ctx.schedule` callbacks, and only one scheduler may run in the process. `InspectionCycleStateMachine` applies the frozen `INSPECTION_CYCLE_TRANSITIONS` table and rejects illegal transitions with `ILLEGAL_TRANSITION`. `InspectionCycleCatchUpService` handles explicit `CYCLE_CATCHUP`: it validates the named window against the active schedule, creates a missing window as `BACKFILL` with `catchUp` and creator `ADMIN`, reuses and transitions a `MISSED` cycle to `RUNNING` with `catchUp`, returns an existing `PENDING` or `RUNNING` cycle unchanged, and rejects other terminal states with `CYCLE_WINDOW_CONFLICT`.

### Tool service

`ToolService.invoke` returns the unified tool envelope. Before the runtime is ready it returns a `PLUGIN_NOT_READY` error envelope and writes a `REJECTED` audit record; after readiness it validates input and output through the contracts package and delegates the single use case to `ToolUseCasePort`. `buildAuditRecord` fills the frozen `AuditRecord` fields, including optional before/after state for configuration changes, and `RiskMonitorConfigError`, `RiskMonitorBusinessConfigError`, `RiskMonitorLockConflictError`, and `RiskMonitorLifecycleError` extend `HarnessError`. The optional `configSnapshotIdProvider` records the active snapshot id on tool envelopes and audit records.

### Task management and status queries

`TaskManager` persists each task as `QUEUED` inside the write transaction, derives the periodic and non-periodic idempotency keys, and returns the existing task for a repeated key with the same input hash; a repeated periodic key with a different input hash raises `IDEMPOTENCY_CONFLICT`. `claimTask` admits a task only within the business configuration's global and per-type concurrency budgets, expires overdue leases to `UNKNOWN`, and records the lease, attempt, and audit entry; `heartbeatTask`, `updateProgress`, `completeTask`, and `releaseTask` require the current lease owner. `requestCancel` records cooperative cancellation, `checkpointCancellation` finalizes a cancelled task, and completion past `deadlineAt` yields `TIMED_OUT`. `QueryTaskStatusService` reads a task or inspection cycle without side effects and returns the separated `taskStatus` and `collectionStatus`, including `PARTIAL` coverage reasons; `QueryTaskStatusUseCase` routes `query_task_status` and delegates other tool names.

### Event standardization and lifecycle

`events.ts` normalizes wall-clock and offset timestamps to UTC, evaluates half-open business windows, builds the five event DTO payloads, marks timestamp ordering deviations without rewriting original timestamps, derives idempotency keys over source, table, primary key, and source version, and standardizes mapped source rows and system metric samples into `Event` records whose `DataQuality` is independent of collection and event status. `EventLifecycleService` ingests an Event inside one persistence transaction: it rejects in-place mutation, returns identical replays as `DUPLICATE` without a new row, creates a new Event version and marks the previous accepted version `SUPERSEDED` when the source version changes, keeps `QUARANTINED` events for `ACCEPT` or `REJECT` resolution, and applies the late-data policy: within the threshold it records a sequential recalculation version and retains the configured history, and beyond the threshold it drops the event, writes an audit record, and calls the alert sink. `PersistencePort`, `PersistenceWriteTransaction`, and `PersistenceSnapshotReader` expose Event, EventLifecycle, and audit reads and writes; `RiskMonitorEventError` carries the event error codes.

### SSH component-metric collection

`SshCollectionService.collect` accepts only logical identifiers (target id, component, optional pinned snapshot id, and declared template parameter values), resolves the configuration snapshot fixed for the work, and uses the registered versioned command template from that target's mapping. `bindSshCommand` validates declared parameters by type, enum, pattern, and length, rejects shell metacharacters, path traversal, and undeclared placeholders, and renders single-quoted argv tokens; unsafe templates are rejected before any connection. The service resolves the credential reference freshly for each run through `CredentialAdapter`, builds a `SshConnectionSpec` from the pinned endpoint, applies the smaller of the mapping and template timeout and byte limits, and delegates transport to `SshSourceClientFactory`. A host key that does not match a configured fingerprint fails with `HOST_KEY_MISMATCH`. Connect, timeout, output-limit, and parse failures follow the mapping's `failureMapping` to `TASK_ERROR` or `DATA_QUALITY`; a `DATA_QUALITY` output-limit failure returns `PARTIAL` with `BYTE_LIMIT` without invoking the parser, and a `DATA_QUALITY` parse failure or missing, mismatched, throwing, or empty parser result returns `PARTIAL` with `PARSE_FAILED` instead of an empty success. Successful output is parsed by the exact `parserId` and `parserVersion` and standardized into system metric events through `EventLifecycleService`. Start, completion, failure, and target health audit records carry the template and parser versions and host key verification result but never credentials, raw output, or host addresses.

### HTTP component-metric collection

`HttpCollectionService.collect` accepts only logical identifiers and declared template parameter values, resolves the snapshot fixed for the work, and uses the versioned read-only HTTP GET template from the target mapping. `bindHttpRequest` validates declared parameters by type, enum, pattern, and length, rejects unsafe values, path traversal, and undeclared placeholders, and percent-encodes parameter values; templates that are not `GET` with `readOnly: true` are rejected before any request. The service resolves the credential reference freshly for each run through `CredentialAdapter`, builds an `HttpRequestSpec` from the pinned endpoint, applies the smallest of the mapping, template, and endpoint timeout, byte, and rate limits, and delegates transport to `HttpSourceClientFactory`. Only the configured HTTPS endpoint host and address allowlists are eligible; the infrastructure adapter enforces TLS verification, resolves and pins validated addresses for each attempt, rejects redirects, and blocks loopback, private, link-local, and metadata addresses except loopback and private addresses under `TEST_FIXTURE` provenance. Timeout, rate-limit, status, TLS, address, redirect, output-limit, and parse failures follow the mapping's `failureMapping` to `TASK_ERROR` or `DATA_QUALITY`; a `DATA_QUALITY` output-limit failure returns `PARTIAL` with `BYTE_LIMIT` without invoking the parser, and a `DATA_QUALITY` parse failure or missing, mismatched, throwing, or empty parser result returns `PARTIAL` with `PARSE_FAILED` instead of an empty success. Successful output is parsed by the exact `parserId` and `parserVersion` and standardized into system metric events through `EventLifecycleService`; raw response text never leaves the parser and never reaches the model or Agent. Start, completion, failure, and target health audit records carry the template and parser versions, TLS verification result, and counters but never URLs, headers, credentials, or response bodies.

### Eight-component metric mappings

`COMPONENT_REQUIRED_METRICS` in the contracts package fixes the minimal metric set for `JAVA`, `TOMCAT`, `REDIS`, `MYSQL`, `NGINX`, `DOCKER`, `ZOOKEEPER`, and `APACHE`; `JAVA`, `TOMCAT`, `NGINX`, and `APACHE` accept `SSH` or `HTTP` collection, while `REDIS`, `MYSQL`, `DOCKER`, and `ZOOKEEPER` accept only `SSH`. `createTestFixtureComponentMetricParserRegistry` registers `parser-<component>@1` SSH and HTTP parsers for `TEST_FIXTURE` JSON documents shaped as `{ "metrics": { ... } }`; a missing required metric is omitted so event standardization stores a `null` value with `PARTIAL` quality and `METRIC_MISSING`, never zero. `evaluateComponentCoverage` derives `ComponentCoverage` from persisted system-metric observations without probing: `NOT_CONFIGURED` when no mapping exists, `NOT_ENABLED` when the target is disabled, `COLLECTION_FAILED` for a recorded failure or a missing or non-`NORMAL` required metric, `STALE` when no recent successful observation exists, and `NORMAL` only when every required metric is present, `NORMAL`, and fresh. `evaluateComponentMappingGate` and `validateProductionComponentMappings` reject `TEST_FIXTURE` provenance, fixture parser, template, or source identifiers, missing mappings, disabled mappings, and invalid manifests; `ConfigService` runs the production gate on load, reload, rollback, and snapshot reads. Production endpoints, templates, parsers, and field mappings remain TBD-002/G1 work, and fixtures cannot substitute for production acceptance.

### MySQL business-data collection

`planMySqlCollectionQuery` validates a configured query template without executing its text and generates one parameterized `SELECT` over the schema-approved table and field whitelist, binding the `updated_at` (or numeric) watermark with its overlap window and primary-key tie-breaker; it rejects non-MySQL sources, non-read-only sources, unauthorized tables or columns, and arbitrary SQL with structured errors. `CollectionService.collect` resolves the credential reference at run time, opens a read-only source client through `MySqlSourceClientFactory`, standardizes each mapped row into a `TransactionEvent`, `LoginEvent`, or `ApiAccessEvent`, and delegates ingestion to `EventLifecycleService` so idempotency, source-version supersession, and late-data handling keep the C3 semantics. The checkpoint is persisted only in a transaction after every processed event is committed, so a crash between persistence and checkpoint advancement resumes from the previous watermark and replays idempotently; incremental queries use the composite watermark cursor with overlap, while `RECONCILE` scans the authorized table and marks missing rows as tombstones when the mapping's delete semantics allow it. Row, byte, and time limits return `PARTIAL` with `ROW_LIMIT`, `BYTE_LIMIT`, or `QUERY_TIMEOUT` reasons while keeping already-persisted rows, parse failures are reported as `PARTIAL` with `PARSE_FAILED` instead of an empty result, and every start, completion, failure, checkpoint, tombstone, health, and enable/disable action writes an audit record without credentials or raw sensitive values. `enableSource` and `disableSource` persist the source status in audit records, and a disabled source fails closed with `SOURCE_DISABLED` before any connection is opened.

### Application log collection and query

`ApplicationLogCollectionService.collect` handles only `MYSQL_LOG_TABLE` log sources from `logSources`; an `SSH_FILE` source fails with `SOURCE_NOT_MYSQL` before any connection, so V1 never schedules SSH file collection. The service validates the configured table mapping, query template, field whitelist, and watermark column, resolves the credential reference on every run through `CredentialAdapter`, executes one parameterized read-only MySQL query, standardizes mapped rows into `ApplicationLogEvent` records, and delegates ingestion to `EventLifecycleService` so repeated collection returns duplicates instead of new facts. `errorClass` is assigned deterministically by the configured level, logger-prefix, and message-substring rules; a stored event with an `errorClass` registers an `APP_LOG_ERROR` risk input through an audit record without creating a risk event. A `WINDOW` collection advances its checkpoint in the same transaction that commits the processed events, while `BACKFILL` never advances it; row, byte, and time limits return `PARTIAL`, and every start, completion, failure, checkpoint, health, and risk-input action is audited without credentials, SQL, or raw log text.

`ApplicationLogQueryService.query` accepts only a logical `logSourceId` and filters; host, path, command, and SQL fields are rejected by the input schema. The default range is `[now-1h, now)`, the configured per-source and global range caps apply, and a range above 24 hours fails with `LIMIT_EXCEEDED`; `limit` defaults to 100 and caps at 500. `keyword` is at most 256 characters and rejects only line breaks and control characters: it is bound as a positional parameter for MySQL and as a single template argument for SSH, never interpreted as a path, shell text, or regular expression. `levels`, `logger`, and `traceId` filter the returned entries; MySQL pages by a keyset cursor and SSH pages by an offset cursor, and an invalid or cross-source cursor fails with `CURSOR_INVALID`. Rotation, truncation, invalid encoding, parse failures, and byte or row limits return `truncated: true` with `PARTIAL` data quality rather than a complete-looking result. Messages are redacted and truncated, queries write no files, events, checkpoints, or risk changes, and the audit record holds only logical references and filter counts, never keywords, credentials, paths, commands, or raw messages.

`CollectApplicationLogsUseCase` and `QueryApplicationLogsUseCase` route `collect_application_logs` and `query_application_logs`. The collect use case creates an idempotent asynchronous task without opening a connection, rejects `SSH_FILE` sources as query-only, and honors `WINDOW` or explicit `BACKFILL` ranges; the query use case delegates to `ApplicationLogQueryService` and falls back to the collect use case for other tool names.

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
| `src/admin-commands.ts` | `AdminCommandService` for `CONFIG_RELOAD`, `CONFIG_ROLLBACK`, and `CYCLE_CATCHUP` |
| `src/inspection-cycle-binding.ts` | `InspectionCycleBindingService` fixing snapshots by cycle window idempotency key |
| `src/schedule-window.ts` | `ScheduleWindowCalculator` for every/daily/weekly/cron/rrule windows in the business timezone |
| `src/inspection-cycle-state-machine.ts` | `InspectionCycleStateMachine` applying the frozen cycle transitions |
| `src/inspection-cycle-catchup.ts` | `InspectionCycleCatchUpService` for explicit administrator catch-up |
| `src/inspection-scheduler.ts` | `InspectionScheduler` for recovery, missed-window policy, and single-instance timers |
| `src/persistence.ts` | `PersistencePort`, Journal and lease types, and `PersistenceTransactionCoordinator` |
| `src/lifecycle.ts` | `LifecycleOrchestrator` startup, shutdown, rollback, and state machine |
| `src/tool-service.ts` | Tool envelope construction, readiness gate, input/output validation, audit and use-case delegation |
| `src/task-manager.ts` | `TaskManager`: async enqueue, idempotency, leases, budgets, progress, deadline, and cancellation |
| `src/query-task-status.ts` | `QueryTaskStatusService` and `QueryTaskStatusUseCase` for side-effect-free status queries |
| `src/audit.ts` | `AuditRecord` construction for tool and lifecycle events |
| `src/errors.ts` | Structured `HarnessError` subclasses and lock-owner metadata |
| `src/events.ts` | Timestamp normalization, event DTO construction, mapped-row and metric standardization, idempotency, status and lifecycle transitions, late-data assessment |
| `src/event-lifecycle.ts` | `EventLifecycleService` ingestion, versioning, supersession, quarantine resolution, late-data recalculation and drop alerts, and audit records |
| `src/collection-ports.ts` | MySQL source client, connection specification, query request/result, and structured source client error ports |
| `src/mysql-collection.ts` | `planMySqlCollectionQuery` table/column authorization, template validation, parameterized SQL generation, and composite watermark cursor handling |
| `src/collection-service.ts` | `CollectionService` incremental and reconciliation collection, checkpoint-after-persistence, row limits, tombstones, source enable/disable, health, and audit records |
| `src/ssh-collection-ports.ts` | SSH connection specification, bound command, execution result, source client/factory, parser registry, and structured SSH client error ports |
| `src/ssh-collection.ts` | `bindSshCommand` template validation and parameter binding, and `SshCollectionService` snapshot-pinned SSH collection, failure routing, metric ingestion, and audit |
| `src/http-collection-ports.ts` | HTTP request specification, bound GET request, execution result, source client/factory, parser registry, and structured HTTP client error ports |
| `src/http-collection.ts` | `bindHttpRequest` template validation and parameter binding, and `HttpCollectionService` snapshot-pinned HTTP collection, failure routing, metric ingestion, and audit |
| `src/component-metric-parsers.ts` | `TEST_FIXTURE` component metric parsers and the combined SSH/HTTP parser registry for all eight components |
| `src/component-coverage.ts` | `evaluateComponentCoverage` deriving `ComponentCoverage` from persisted system-metric observations |
| `src/component-mapping-gate.ts` | `evaluateComponentMappingGate` and `validateProductionComponentMappings` rejecting fixture and incomplete production mappings |
| `src/application-log.ts` | Application log message redaction and truncation, deterministic `errorClass` mapping, SSH log output parsing with rotation and encoding detection, and keyword template binding |
| `src/application-log-collection.ts` | `planApplicationLogCollectionQuery` and `ApplicationLogCollectionService` for whitelisted MySQL log-table collection, checkpointed ingestion, and `APP_LOG_ERROR` risk-input registration |
| `src/application-log-query.ts` | `ApplicationLogQueryService` for read-only MySQL and SSH log queries with range and limit enforcement, cursors, partial results, redaction, and audit |
| `src/application-log-tools.ts` | `CollectApplicationLogsUseCase` and `QueryApplicationLogsUseCase` tool routing and asynchronous task admission |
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

The startup and shutdown step lists follow requirements 02 §2.5 and issue #9; 02 §6.1 starts the administrator watcher before tool registration, which conflicts with §2.5 and issue #9, so the orchestrator registers tools before starting the watcher. Tests in `tests/lifecycle.spec.ts` assert the exact step order with a recording port double; changing an order requires updating the tests and the specification together. P2 adds the persistence port and coordinator without changing the lifecycle order; the infrastructure package supplies the SQLite implementation. P3 adds the configuration snapshot, administrator command, and cycle binding services without adding lifecycle steps; the Host plugin calls `activateInitialSnapshot` after storage opens.

C1 adds `TaskManager` and the task status query over the existing persistence transaction surface; concurrency budgets come from the business configuration and are re-read on each claim.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- The default use-case adapter routes `query_task_status`, `collect_application_logs`, and `query_application_logs`; the remaining nine business tools still return a structured `INTERNAL_ERROR` until their business workflow tickets implement them.
- MySQL collection supports business-table mappings for `TRANSACTION`, `LOGIN`, and `API_ACCESS` events and, since C8, `MYSQL_LOG_TABLE` application log sources. Production table and column mappings depend on TBD-001 and G1, the `errorClass` dictionary depends on TBD-011, and the sample configuration is a `TEST_FIXTURE` source. The real MySQL integration test is gated by `RISK_MONITOR_MYSQL_TEST_URL` and is skipped when no MySQL test database is configured. The Host runtime does not resolve MySQL endpoint profiles from deployment configuration yet; tests and embedding callers supply `mysqlClientFactory`.
- `query_application_logs` supports only configured `MYSQL_LOG_TABLE` and `SSH_FILE` logical sources; `SSH_FILE` sources are query-only and are rejected by `collect_application_logs` and by scheduled collection. Application log risk rules, scoring, and proposals belong to R3, R4, and L1, and production SSH log sources depend on TBD-001 and G1.
- SSH collection ships the versioned command-template binder and service, the infrastructure `ssh2` adapter, and test-only command templates; C7 supplies the eight-component minimal metric sets, test-fixture metric parsers, coverage evaluation, and the production mapping gate. Production endpoints, command templates, parsers, and field mappings depend on TBD-002 and G1, and `TEST_FIXTURE` fixtures cannot substitute for production acceptance. Wiring `collect_system_metrics` execution into the Host tool use case remains with the tool workflow ticket.
- HTTP collection ships the versioned GET template binder and service, the infrastructure HTTPS adapter, and test-only templates and fixtures; C7 supplies the eight-component minimal metric sets, test-fixture metric parsers, coverage evaluation, and the production mapping gate. Production endpoints, HTTP templates, parsers, and field mappings depend on TBD-002 and G1, and `TEST_FIXTURE` fixtures cannot substitute for production acceptance. Wiring `collect_system_metrics` execution into the Host tool use case remains with the tool workflow ticket.
- Credential resolution is implemented in `CredentialAdapter`: `ConfigService` validates credential references through `CredentialReferencePort`, and the Host composition wires it to the optional DSH `credentials` service. When that service is absent, startup and reload fail closed on any configured reference. Secret values are never persisted; the runtime audits `credentials/reference-updated` events for tracked references, while administrator signature verification and the command watcher transport belong to P6.
- Rule evaluation belongs to R3, scheduled cycle execution to C9, and administrator command transport, signature verification, and ACL enforcement to P6; this package supplies the configuration and command handlers only.
- Authoritative persistence is implemented by the infrastructure package; audit and PII handling, retention jobs, and the administrator command channel belong to later tickets and are injected through the ports.
- The frozen schema v1 `event` and `event_lifecycle` tables do not store `piiLevel`, `auditRef`, `configSnapshotId`, or `sourceVersions`; read-back derives `piiLevel` as `NONE`, `auditRef` from the lifecycle reference, and `createdAt`/`updatedAt` from `ingestedAt`. Tokenized payload values and their `TOKENIZED` classification exist only in memory. Late-data recalculation is recorded as versioned audit requests; actual metric recalculation versions belong to R1.
