---
description: "risk-monitor-host Cordis Host plugin: validated runtime configuration, lifecycle orchestration with authoritative SQLite persistence, configuration snapshots and reload handlers, and registration of the eleven risk-monitor business tools."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-plugin

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-plugin` is the profile-level `risk-monitor-host` Cordis function plugin. It validates its DSH runtime configuration, runs the lifecycle through the application layer (business configuration validation and snapshot activation, single-instance directory lock, authoritative SQLite persistence and recovery, deterministic scheduler start, tool registration, administrator watcher start, readiness), exposes the configuration service and administrator command handler, and registers the eleven risk-monitor business tools through `ctx.tools.register`. Its cleanup effect stops the runtime on unload or HMR and releases tools, lock, watcher, scheduler, and storage handles. It creates no MCP server, private tool registry, or administrator Agent tool.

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

The plugin exports `name = 'risk-monitor-host'`, `inject = ['tools']`, `Config`, and `apply`. The configuration contains only Host runtime fields: `enabled`, `dataDir`, `sqlitePath`, `businessConfigPath`, `scheduler.enabled`, `admin.{authMode, commandDir, acl, allowedCommands, signingKeyRef, clockSkewSeconds, nonceTtlSeconds}`, `notification.agentTarget.sessionId`, and `logLevel`. It carries no rules, thresholds, metric formulas, source SQL, or business schedule windows; `RuntimeConfigAdapter` re-validates the raw object with the strict `dshRuntimeConfigSchema`, so any such field fails startup. Retention periods and other business policy stay in the business YAML; the Host configuration adds no business thresholds. `config/samples/cordis.patch.yml` is a sample profile patch with test-only data directories and references the sample business configuration. Credential reference fields accept only DSH POSIX names such as `RISK_MONITOR_MYSQL_RO`; values that are not valid POSIX reference names, including URLs, paths, slashed names, and PEM text, are rejected. A POSIX-shaped literal secret cannot be distinguished from a reference name by syntax alone, so secrets belong only in the credentials service.

### Lifecycle

`apply` creates the runtime from `runtime.ts`, starts it, and registers one `ctx.effect` cleanup that awaits `runtime.stop()`. Startup follows the fixed port sequence `config.resolve`, `businessConfig.loadAndValidate`, `lock.acquire`, `storage.openAndMigrate`, `storage.restore`, `storage.rebuildIndexes`, `storage.coordinateRecovery`, `scheduler.start`, `tools.registerAll`, `admin.start`, `readiness.markReady`. Shutdown marks the runtime not ready and follows `scheduler.stopAcceptingSchedules`, `scheduler.stopClaimingTasks`, `scheduler.drainInFlightOrReleaseLeases`, `storage.flushOutbox`, `tools.unregisterAll`, `admin.stop`, `storage.close`, `lock.release`. The default storage is the authoritative `SqlitePersistenceAdapter`: `openAndMigrate` verifies and migrates the schema with a pre-migration backup, `restore` reads unfinished work, `rebuildIndexes` rebuilds indexes, and `coordinateRecovery` coordinates RUNNING/UNKNOWN tasks, pending Outbox rows, RECEIVED Inbox rows, and RUNNING inspection cycles before tools are registered. After storage initialization, `runtime.persistence` exposes the live `PersistencePort` and `runtime.transactions` exposes a `PersistenceTransactionCoordinator` bound to it. A second instance on the same data directory writes a `SYSTEM` audit record and fails to start; tools are registered only after recovery completes, so no business tool is visible before readiness. The default scheduler port is the application `InspectionScheduler`: it starts after `storage.coordinateRecovery`, restores missed windows from persisted cycles before arming a single timer, cancels that timer on stop or unload, and becomes a no-op when `scheduler.enabled` is `false`. `runtime.inspectionScheduler` exposes the scheduler instance, or `null` when another scheduler override is injected.

### Configuration snapshots and administrator commands

`runtime.configService` loads and validates the business YAML, activates the initial immutable snapshot after storage opens, handles atomic `reload` and `rollback` with compare-and-set on the active version, and pins snapshots for new work through `bindNewWork` and `resolveBinding`. A validation failure during startup stops the plugin; during reload it logs a warning, writes a `REJECTED` audit record, and retains the active snapshot. The default Host composition stores snapshot sidecar content under `dataDir/config-snapshots` and records snapshot, audit, and administrator command rows in SQLite. `runtime.adminCommands` handles `CONFIG_RELOAD`, `CONFIG_ROLLBACK`, `CYCLE_CATCHUP`, `RISK_CYCLE_CLOSE`, `RISK_CYCLE_REOPEN`, `RISK_CYCLE_OBSERVE_START`, `UNKNOWN_RESOLVE`, and `PROPOSAL_REVIEW_RECORD` through the frozen `admin_command` contract; for the risk and proposal operations it resolves `ProposalService` and `RiskLifecycleService` against the open persistence handle and fails closed if that handle is closed. It fails closed with an audited `AUTHORIZATION_ERROR` when the administrator runtime configuration is unavailable. Signature verification, ACL enforcement, result-file delivery, and the directory watcher transport belong to P6. `runtime.cycleCatchUp` exposes the application catch-up service wired to the `CYCLE_CATCHUP` handler. Tool envelopes and their audit records carry the active `configSnapshotId` from `runtime.configService`. Snapshot content reads verify the stored hash, and rollback revalidates credential references. `runtime.credentialAdapter` resolves credential references through the optional DSH `credentials` service obtained with `ctx.get('credentials')` on each access, never persists or logs secret values, and fails closed when the service or a referenced credential is unavailable. The adapter establishes the administrator signing-key baseline when a snapshot activates or reloads, accumulates tracked references across reloads, rejects private-key PEM entries in the signing keyring, and honors an optional provider-supplied `expiresAt` timestamp with `CREDENTIAL_EXPIRED`; DSH credentials expose no expiry or revocation signal, so a revoked reference fails closed when it resolves to no value. `credentials/reference-updated` notifications audit rotation with only the reference name, signing key ids, and change kinds.

### Tool registration

`ToolRegistrar` calls `ctx.tools.register` for each of the eleven `TOOL_NAMES`, stores each disposer, and releases all of them in `unregisterAll`. Tool handlers validate input through the frozen tool input schemas, return the unified envelope, and record an audit entry for every call; before readiness the tool service returns `PLUGIN_NOT_READY` with a `REJECTED` audit record. The administrator channel is not registered as an Agent tool.

The default tool use-case adapter answers `query_task_status` through the side-effect-free `QueryTaskStatusService` over the live persistence handle; the other ten tools return `INTERNAL_ERROR` until their business workflow tickets replace that adapter.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/index.ts` | Function plugin entry: `name`, `inject`, `Config`, `apply` |
| `src/config.ts` | Schemastery `Config` schema for the DSH runtime fields |
| `src/runtime.ts` | Default adapter composition, configuration service, administrator command handler, deterministic inspection scheduler and catch-up wiring, authoritative persistence handle, and lifecycle runtime |
| `src/tool-registrar.ts` | `ToolRegistrar` over `ctx.tools.register` |
| `src/tool-definitions.ts` | Eleven `ToolDefinition` objects mapped to the contracts input schemas |
| `src/readiness.ts` | `ReadinessGate` used by the tool service |
| `src/logger.ts` | `CordisLoggerAdapter` over `ctx.logger` |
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

`tests/composition.host.spec.ts` loads the plugin through the real Cordis Loader and Include plugins with the real tools stack, verifying registration, disable and re-enable through `entry.update`, and single-instance behavior. `tests/runtime.spec.ts`, `tests/tool-registrar.spec.ts`, and `tests/config.spec.ts` cover lifecycle order, tool registration and cleanup, configuration boundaries, and the P2 persistence handle. `tests/config-runtime.integration.spec.ts` covers invalid startup configuration, rejected reloads retaining the active snapshot, administrator reload and rollback commands, snapshot-pinned cycles and tasks, concurrent switch atomicity, and secret-free audit records. `tests/admin-risk-runtime.integration.spec.ts` covers cycle close, reopen, observation start, UNKNOWN resolution, and proposal review through `runtime.adminCommands` with SQLite persistence, audits, duplicate replay, and restart recovery. Persistence behavior and crash recovery are covered by the infrastructure package tests.

</details>

-----

<a id="model-experience"></a>
## Model Experience

Indirectly, through the eleven risk-monitor business tools registered on the Host `tools` service; the tool definitions and contracts package own the model-visible schemas, rendered results, and logged outcomes, and this package adds no prompt section or Session event.

#### KV Cache effect

None; this package neither assembles nor sends model requests.

## Known Limitations and Deferred Work

- The plugin ships the lifecycle, P2 authoritative persistence, the C1 task manager and status query, the P3 configuration snapshot and administrator command handlers, the L4 administrator risk-lifecycle and proposal-review handlers, the P4 credential adapter, and the C9 deterministic inspection scheduler with explicit catch-up; the other ten business tools return a structured `INTERNAL_ERROR` until their business workflow tickets replace the default use-case adapter.
- Configuration snapshots and hot reload (P3) and credential resolution (P4) are wired through the application ports. Credential resolution uses the optional DSH `credentials` service; when it is absent, startup and reload fail closed for configured credential references. Rotation auditing of `credentials/reference-updated` events is included in P4; audit and PII handling (P5), and the administrator command watcher transport with signature verification, ACL enforcement, and result-file delivery (P6), are injected through the application ports in later tickets. V1 persistence provides pre-migration backups and a recovery drill, not full backup, high availability, or point-in-time recovery.
- The sample `config/samples/cordis.patch.yml` uses test-only paths and is not production configuration; real business configuration is validated from `businessConfigPath` at startup.
