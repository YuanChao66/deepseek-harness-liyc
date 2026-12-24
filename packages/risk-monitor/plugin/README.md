---
description: "risk-monitor-host Cordis Host plugin: validated runtime configuration, lifecycle orchestration with authoritative SQLite persistence, configuration snapshots and reload handlers, local administrator command channel, SQLite audit, PII redaction and vault, structured JSONL logs, retention, and registration of the eleven risk-monitor business tools."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-plugin

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-plugin` is the profile-level `risk-monitor-host` Cordis function plugin. It validates runtime configuration, runs the application-layer lifecycle (business configuration snapshots, directory lock, SQLite persistence and recovery, deterministic scheduler, tool registration, administrator watcher, readiness), exposes the configuration service, administrator command handler and watcher, PII vault, and retention service, and registers the eleven business tools through `ctx.tools.register`. Its default composition persists audit records to SQLite, writes redacted structured JSONL logs, and redacts tool outputs and reports. Its cleanup effect stops the runtime on unload or HMR and releases all handles. It creates no MCP server, private tool registry, or administrator Agent tool.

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

### Configuration

The plugin exports `name = 'risk-monitor-host'`, `inject = ['tools']`, `Config`, and `apply`. The configuration contains only Host runtime fields: `enabled`, `dataDir`, `sqlitePath`, `businessConfigPath`, `scheduler.enabled`, `admin.{authMode, commandDir, acl, allowedCommands, signingKeyRef, clockSkewSeconds, nonceTtlSeconds}`, `notification.agentTarget.sessionId`, `logLevel`, and `logging.{maxFileBytes, maxFiles}`. It carries no rules, thresholds, metric formulas, source SQL, or business schedule windows; `RuntimeConfigAdapter` re-validates the raw object with the strict `dshRuntimeConfigSchema`, so any such field fails startup. Retention periods and other business policy stay in the business YAML; the Host configuration adds no business thresholds. `config/samples/cordis.patch.yml` is a sample profile patch with test-only data directories and references the sample business configuration. Credential reference fields accept only DSH POSIX names such as `RISK_MONITOR_MYSQL_RO`; values that are not valid POSIX reference names, including URLs, paths, slashed names, and PEM text, are rejected. A POSIX-shaped literal secret cannot be distinguished from a reference name by syntax alone, so secrets belong only in the credentials service.

### Lifecycle

`apply` creates the runtime from `runtime.ts`, starts it, and registers one `ctx.effect` cleanup that awaits `runtime.stop()`. Startup follows the fixed port sequence `config.resolve`, `businessConfig.loadAndValidate`, `lock.acquire`, `storage.openAndMigrate`, `storage.restore`, `storage.rebuildIndexes`, `storage.coordinateRecovery`, `scheduler.start`, `tools.registerAll`, `admin.start`, `readiness.markReady`. Shutdown marks the runtime not ready and follows `scheduler.stopAcceptingSchedules`, `scheduler.stopClaimingTasks`, `scheduler.drainInFlightOrReleaseLeases`, `storage.flushOutbox`, `tools.unregisterAll`, `admin.stop`, `storage.close`, `lock.release`. The default storage is the authoritative `SqlitePersistenceAdapter`: `openAndMigrate` verifies and migrates the schema with a pre-migration backup, `restore` reads unfinished work, `rebuildIndexes` rebuilds indexes, and `coordinateRecovery` coordinates RUNNING/UNKNOWN tasks, pending Outbox rows, RECEIVED Inbox rows, and RUNNING inspection cycles before tools are registered. After storage initialization, `runtime.persistence` exposes the live `PersistencePort` and `runtime.transactions` exposes a `PersistenceTransactionCoordinator` bound to it. A second instance on the same data directory writes a `SYSTEM` audit record and fails to start; tools are registered only after recovery completes, so no business tool is visible before readiness. The default scheduler port is the application `InspectionScheduler`: it starts after `storage.coordinateRecovery`, restores missed windows from persisted cycles before arming a single timer, cancels that timer on stop or unload, and becomes a no-op when `scheduler.enabled` is `false`. `runtime.inspectionScheduler` exposes the scheduler instance, or `null` when another scheduler override is injected.

### Configuration snapshots and administrator commands

`runtime.configService` loads and validates the business YAML, activates the initial immutable snapshot after storage opens, handles atomic `reload` and `rollback` with compare-and-set on the active version, and pins snapshots for new work through `bindNewWork` and `resolveBinding`. A validation failure during startup stops the plugin; during reload it logs a warning, writes a `REJECTED` audit record, and retains the active snapshot. The default Host composition stores snapshot sidecar content under `dataDir/config-snapshots` and records snapshot, audit, and administrator command rows in SQLite. `runtime.adminCommands` dispatches all nine commands: `CONFIG_RELOAD` and `CONFIG_ROLLBACK` delegate to `runtime.configService`; `RISK_CYCLE_CLOSE`, `RISK_CYCLE_REOPEN`, `RISK_CYCLE_OBSERVE_START`, `UNKNOWN_RESOLVE`, and `PROPOSAL_REVIEW_RECORD` route through `ProposalService` and `RiskLifecycleService` resolved against the open persistence handle, with automatic attack association wired through `AttackEventService` and a closed handle failing closed; `CYCLE_CATCHUP` uses `runtime.cycleCatchUp`; and `TASK_CANCEL` runs the application use case inside one SQLite transaction. `runtime.scheduler` starts the deterministic inspection scheduler when `scheduler.enabled` is true and always starts the proposal expiry sweep, which calls `ProposalService.expireDueProposals` at the configured `proposalExpiry.sweepInterval`. `runtime.admin` defaults to `AdminCommandAdapter`, which watches `admin.commandDir`, creates `outbox`, `processed`, and `rejected` under it, validates the directory ACL (owner-only on POSIX, no broad-write principals on Windows), authenticates `SIGNATURE` commands through `runtime.credentialAdapter` with the Ed25519/RFC 8785 signature check, or `OS_ACL` commands by matching the `operator` to the command file's OS owner and requiring an independent account distinct from the Host process account, validates `issuedAt`, nonce, payload hash, and command idempotency, writes completed and non-conflict rejected results atomically to `<commandDir>/outbox/<commandId>.json`, writes idempotency-conflict results to `rejected/<commandId>-conflict-<auditRef>.json` without overwriting an existing result, archives inputs by outcome, refuses directories with group or other POSIX permissions instead of changing them, and recovers persisted `RECEIVED` or `PROCESSING` commands as `UNKNOWN` on startup without re-execution with the recovery audit in the same transaction. The channel is not registered as an Agent tool and has no network exposure. Tool envelopes and their audit records carry the active `configSnapshotId` from `runtime.configService`. Snapshot content reads verify the stored hash, and rollback revalidates credential references. `runtime.credentialAdapter` resolves credential references through the optional DSH `credentials` service obtained with `ctx.get('credentials')` on each access, never persists or logs secret values, and fails closed when the service or a referenced credential is unavailable. The adapter establishes the administrator signing-key baseline when a snapshot activates or reloads, accumulates tracked references across reloads, rejects private-key PEM entries in the signing keyring, and honors an optional provider-supplied `expiresAt` timestamp with `CREDENTIAL_EXPIRED`; DSH credentials expose no expiry or revocation signal, so a revoked reference fails closed when it resolves to no value. `credentials/reference-updated` notifications audit rotation with only the reference name, signing key ids, and change kinds.

### Audit, PII, and structured logs

`runtime.audit` defaults to `SqliteAuditAdapter`, which logs each audit record and appends it idempotently to `audit_log`; tool calls, configuration changes, administrator commands, credential resolution failures, and retention operations all write through the port with separate `AGENT`, `ADMIN`, and `SYSTEM` actor types. `runtime.logger` defaults to `StructuredJsonlLoggerAdapter`, writing `<dataDir>/logs/risk-monitor.jsonl` with `traceId`, `correlationId`, `taskId`, `cycleId`, `configSnapshotId`, and `level` from the DSH `logLevel`, rotating by `logging.maxFileBytes` and `logging.maxFiles`, and mirroring redacted lines to the Cordis logger. `runtime.vault` is the default `PiiVaultAdapter`; tool outputs, warnings, error messages, and log fields are redacted through it, and outputs that still contain plaintext PII or credentials fail with `RISK_MONITOR_PII_PLAINTEXT`. `runtime.retention.run()` archives expired Evidence and deletes it with `SYSTEM` audit records and lists expired PII vault tokens, writing the purge `SYSTEM` audit record before deleting each token; it is invoked explicitly and no periodic trigger is registered.

### Tool registration

`ToolRegistrar` calls `ctx.tools.register` for each of the eleven `TOOL_NAMES`, stores each disposer, and releases all of them in `unregisterAll`. Tool handlers validate input through the frozen tool input schemas, redact outputs and warnings through the PII vault, log correlated structured events, return the unified envelope, and record an audit entry for every call; before readiness the tool service returns `PLUGIN_NOT_READY` with a `REJECTED` audit record. The administrator channel is not registered as an Agent tool.

The default tool use-case adapter routes `query_task_status` to the side-effect-free `QueryTaskStatusService`, `query_risks` to `RiskQueryService`, and `collect_application_logs` and `query_application_logs` to the application-log use cases; the other seven tools return `INTERNAL_ERROR` until their business workflow tickets replace that adapter.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/index.ts` | Function plugin entry: `name`, `inject`, `Config`, `apply` |
| `src/config.ts` | Schemastery `Config` schema for the DSH runtime fields |
| `src/runtime.ts` | Default adapter composition (SQLite audit, PII vault, structured JSONL logger, retention, local administrator command watcher), configuration service and administrator command handler, authoritative persistence handle, deterministic inspection scheduler and proposal expiry scheduler, and lifecycle runtime |
| `src/tool-registrar.ts` | `ToolRegistrar` over `ctx.tools.register` |
| `src/tool-definitions.ts` | Eleven `ToolDefinition` objects mapped to the contracts input schemas |
| `src/readiness.ts` | `ReadinessGate` used by the tool service |
| `src/logger.ts` | `CordisLoggerAdapter` over `ctx.logger`, used as the structured logger mirror |
| `config/samples/cordis.patch.yml` | Sample profile patch with test-only paths |

The entry exports only the Cordis plugin protocol symbols; internal helpers stay behind `./src/*` for tests. The runtime accepts port overrides so P2–P6 can inject authoritative persistence, configuration, audit, and administrator adapters without changing the plugin entry.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Application package](../application/README.md) — lifecycle orchestrator, ports, and tool service.
- [Infrastructure package](../infrastructure/README.md) — default adapters.
- [Agent profile package](../agent-profile/README.md) — `risk-monitor-session-policy` restricting agent tool visibility.
- [Contracts package](../contracts/README.md) — tool schemas, envelopes, and configuration schemas.
- [Package group map](../README.md) — the risk-monitor group and its package roles.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

`tests/composition.host.spec.ts` loads the plugin through the real Cordis Loader and Include plugins with the real tools stack, verifying registration, disable and re-enable through `entry.update`, and single-instance behavior. `tests/runtime.spec.ts`, `tests/tool-registrar.spec.ts`, and `tests/config.spec.ts` cover lifecycle order, tool registration and cleanup, configuration boundaries, and the P2 persistence handle. `tests/config-runtime.integration.spec.ts` covers invalid startup configuration, rejected reloads retaining the active snapshot, administrator reload and rollback commands, snapshot-pinned cycles and tasks, concurrent switch atomicity, and secret-free audit records. `tests/admin-risk-runtime.integration.spec.ts` covers cycle close, reopen, observation start, UNKNOWN resolution, and proposal review through `runtime.adminCommands` with SQLite persistence, audits, duplicate replay, restart recovery, the proposal expiry sweep, and `query_risks` through the runtime tool service. `tests/p5-runtime.integration.spec.ts` composes the real default SQLite audit adapter, PII vault, structured JSONL logger, and retention service, covering correlated tool and administrator audits, credential failure audits, output redaction, JSONL log fields, and Evidence archive deletion with PII token purge. `tests/p6-admin.integration.spec.ts` covers all nine administrator commands end to end with real SQLite persistence, command and result files, the real Loader with a signed command, tool visibility, directory ACL failure, and crash recovery. Persistence behavior and crash recovery are covered by the infrastructure package tests.

</details>

-----

<a id="model-experience"></a>
## Model Experience

Indirectly, through the eleven risk-monitor business tools registered on the Host `tools` service; the tool definitions and contracts package own the model-visible schemas, rendered results, and logged outcomes, and this package adds no prompt section or Session event. Tool results pass through the PII redactor before they reach the model, masking, hashing, or tokenizing configured fields and removing credential patterns.

#### KV Cache effect

None; this package neither assembles nor sends model requests.

## Known Limitations and Deferred Work

- The plugin ships the lifecycle, P2 authoritative persistence, the C1 task manager and status query, the C9 deterministic inspection scheduler with explicit catch-up and the proposal expiry sweep, the P3 configuration snapshot and administrator command handlers, the L4 administrator risk-lifecycle and proposal-review handlers with automatic attack association, the P4 credential adapter, the P5 SQLite audit, PII vault and redaction, structured JSONL logging, and retention service, and the P6 local administrator command watcher. The default tool use-case adapter routes `query_task_status`, `query_risks`, `collect_application_logs`, and `query_application_logs`; the other seven tools return a structured `INTERNAL_ERROR` until their business workflow tickets replace the default use-case adapter.
- Credential resolution is wired to the optional DSH `credentials` service; when it is absent, startup and reload fail closed for configured credential references. Rotation auditing of `credentials/reference-updated` events is included in P4; SQLite audit, PII redaction and vault, and structured logging are included in P5; the P6 administrator command watcher with signature verification and directory ACL enforcement is wired through `AdminCommandAdapter`. V1 persistence provides pre-migration backups and a recovery drill, not full backup, high availability, or point-in-time recovery.
- Retention runs only when `runtime.retention.run()` is invoked; periodic retention scheduling, external log shipping, and the full TBD-012 PII field taxonomy are deferred.
- The sample `config/samples/cordis.patch.yml` uses test-only paths and is not production configuration; real business configuration is validated from `businessConfigPath` at startup.
