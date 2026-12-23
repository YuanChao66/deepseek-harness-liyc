---
description: "Risk-monitor infrastructure adapters: directory lock, YAML business configuration, immutable config snapshot content, authoritative SQLite persistence with migration backup and recovery drills, deterministic scheduler, audit logging, and system clock and identifiers."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-infrastructure` supplies the infrastructure adapters for the Host ports: a single-instance directory lock with PID and lease based stale-lock cleanup, the YAML business configuration loader and runtime configuration validator, an immutable config snapshot content store, an authoritative SQLite persistence adapter with transactional migrations, pre-migration backup, rollback, single-writer serialization, snapshot reads, risk-aggregate Journal records, task leases, cooperative cancellation, Outbox/Inbox idempotency, startup recovery coordination, export and recovery drills, read-only MySQL, SSH, and HTTPS source adapters, a deterministic scheduler shell, a no-op administrator watcher, logging audit output, the system clock and identifier generator, and the unavailable-use-case adapter.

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

`RuntimeConfigAdapter` validates raw Host configuration through `dshRuntimeConfigSchema`, rejecting unknown fields such as business rules. `YamlBusinessConfigAdapter` reads the YAML file at `businessConfigPath`, parses it with `js-yaml`, validates it with `businessConfigSchema`, and runs `validateBusinessConfig`; any parse, schema, or cross-reference failure throws `RiskMonitorBusinessConfigError` during startup. `FileConfigSnapshotContentAdapter` stores each immutable business configuration sidecar at `dataDir/config-snapshots/<sha256(snapshotId)>.json`: the first write creates the file exclusively, an identical rewrite is idempotent, a differing rewrite raises `RISK_MONITOR_CONFIG_SNAPSHOT_CONFLICT`, and reads revalidate the stored configuration with `businessConfigSchema` and `validateBusinessConfig`.

### SQLite persistence

`SqlitePersistenceAdapter` (also exported as the compatibility alias `SqliteBootstrapStorageAdapter`) opens the SQLite file with `node:sqlite` in WAL mode and serializes every write through one connection. `openAndMigrate` checks `schema_migration` versions and checksums, creates a `VACUUM INTO` backup before applying pending migrations to an existing database, runs pending migrations in one transaction with index rebuild (`REINDEX`) and integrity and foreign-key verification, and rolls back while preserving the original database when a migration fails. Pending migrations include v2, which creates `risk_event_history`, and v3, which adds `config_snapshot_id` and `source_versions_json` to `outbox`; schema verification derives the expected tables from the adapter's configured migrations. `restore` reads the unfinished work summary without changing database state. `rebuildIndexes` runs `REINDEX`, and `coordinateRecovery` then coordinates the reported work in one transaction: RUNNING tasks become UNKNOWN with leases cleared, PROCESSING Outbox rows become UNKNOWN, RECEIVED Inbox rows stay available for idempotent processing, and RUNNING inspection cycles become UNKNOWN; every coordination step writes an audit record. The adapter also implements task lease claim, heartbeat, expiry, and owner-checked release; cooperative `TASK_CANCEL` requests and worker checkpoints; Outbox claim, retry, UNKNOWN, and SENT transitions; Inbox deduplication and processing; pinned snapshot reads; JSON/JSONL export from one read transaction in rowid order; and WAL checkpoint on `flushOutbox`. It stores `Event` and `EventLifecycle` rows through `putEvent` and `putEventLifecycle`: event writes reject in-place mutation of immutable fields, allow only legal status transitions, detect idempotency-key conflicts, and derive contract-only fields such as `piiLevel` and `auditRef` when reading the frozen schema v1 rows back. It persists AttackEvents and append-only AttackEventLinks through `putAttackEvent`, `insertAttackEventLink`, and `putAttackEventLink`, and reads them by id, attack event, risk event, and attack type; a link update against a missing row fails with `RISK_MONITOR_ATTACK_LINK_NOT_FOUND`, and invalidation keeps the original `validFrom` while recording `validTo`. It persists Proposals and append-only ProposalReviewRecords through `putProposal` and `insertProposalReview`, and reads them by id, risk event, risk cycle, due expiry, and proposal; submitted proposals with an `expiresAt` at or before the sweep time are listed for expiry. As a `ConfigStorePort` it persists immutable configuration snapshots, performs compare-and-set activation and rollback transitions with the audit record in one transaction, rejects a commit whose `previousActiveStatus` does not match the observed active snapshot or whose version already exists, stores administrator commands and nonces with idempotency and replay checks, and looks up or inserts inspection cycles by idempotency key.

Task write transactions expose task lookup by idempotency key, status listing, and lease row read, write, and delete for the application task manager.

`PersistenceSnapshotReader` and the write transaction expose full-list readers for RiskEvents, RiskCycles, AttackEvents, and Evidence in stable creation order, and write transactions expose `getOutbox` for deterministic report-trigger reuse. The schema v3 `outbox` table stores `configSnapshotId` and `sourceVersions` alongside the logical payload reference and hash, so a `report-requested` row reads those fields back from SQLite.

### SSH collection source

`Ssh2SourceClientFactory` implements the application `SshSourceClientFactory` port with `ssh2`. It parses credential material at connection time from `username:password`, a bare password paired with the endpoint user name, or a JSON object with a password or private key and optional passphrase. The `hostVerifier` callback compares the server host key with the configured pinned SHA-256 fingerprints and never skips verification; a mismatch fails with `HOST_KEY_MISMATCH`, and errors never contain credentials or host addresses. A shared semaphore enforces `maxConcurrentConnections`, waits for a free slot, and releases it on `close`. Retryable connect and command failures, including timeouts, are retried up to `maxAttempts` with `retryBackoffMs`. Commands are rendered as single-quoted argv tokens from the validated template, executed through `exec`, and bounded by `timeoutMs` and `maxBytes`; output beyond `maxBytes` is truncated and reported with `truncated: true` so the service treats it as `PARTIAL`, while timeouts and non-zero exits map to structured `TIMEOUT` or `EXEC_FAILED` errors.

### HTTPS collection source

`HttpsSourceClientFactory` implements the application `HttpSourceClientFactory` port with `node:https`. Each request must be a read-only `GET` bound to a configured endpoint; the adapter rejects other methods and control characters before opening a connection. On every attempt it re-resolves the endpoint host, validates the normalized host against `allowedHosts` and the endpoint policy, requires every resolved address to fall within `allowedCidrs` and the address policy, and pins the connection lookup to the validated address so DNS cannot rebind between validation and connect. TLS verification is always enabled, with the configured minimum version, optional CA certificate, and optional server name; untrusted certificates fail with `TLS_VERIFICATION_FAILED`. Redirects are never followed and fail with `REDIRECT_BLOCKED`. Loopback, private, link-local, metadata, reserved, multicast, and unspecified addresses are blocked; `TEST_FIXTURE` provenance permits loopback and private addresses but never metadata or link-local ranges. Response bodies are truncated at `maxBytes` and reported as `truncated: true`; timeouts, HTTP status failures, rate limiting per endpoint and template, and connection limits map to structured secret-free errors. Credentials are sent only as a bearer `Authorization` header, never logged or persisted, and retryable attempts re-run address validation. A shared semaphore enforces `maxConcurrentRequests`.

### MySQL collection source

`MySql2SourceClientFactory` implements the application `MySqlSourceClientFactory` port with `mysql2/promise`. It resolves the configured endpoint reference to host, port, database, and optional TLS, parses the credential value at connection time from `user:password` or a JSON object, and never writes credentials into errors, logs, or persisted state. Connections always use `multipleStatements: false`, `dateStrings: true`, and the source timeout as the connection timeout; after connecting, the adapter issues `SET SESSION TRANSACTION READ ONLY` and rejects the connection with `READ_ONLY_REQUIRED` if the session cannot be made read-only. Each query rejects multi-statement text, comments, literals, and non-`SELECT` statements with `QUERY_REJECTED`, runs inside `START TRANSACTION READ ONLY` with bound positional parameters, rolls back even on timeout, and truncates results at the requested row and byte limits with `ROW_LIMIT` or `BYTE_LIMIT`. Driver failures map to `QUERY_TIMEOUT`, `AUTHENTICATION_FAILED`, `QUERY_REJECTED`, or `DATA_SOURCE_UNAVAILABLE` with fixed secret-free messages. The same factory serves `collect_application_logs` on `MYSQL_LOG_TABLE` sources and `query_application_logs` on MySQL log sources; the application service binds every filter and time bound as a positional parameter and uses the adapter's row and byte truncation to report `PARTIAL` results.

### Export and recovery drill

`exportRiskMonitorDatabase` writes every schema table, including `risk_event_history`, as JSON or JSONL with `schemaVersion`, `generatedAt`, and a deterministic SHA-256 hash over canonicalized rows. `createDatabaseBackup` uses `VACUUM INTO`. `runRecoveryDrill` restores a pre-migration backup to a target path, migrates it through the adapter, and verifies the current schema version, `PRAGMA integrity_check`, foreign keys, and table counts. Run the scripts from the repository root:

```sh
pnpm exec tsx packages/risk-monitor/infrastructure/scripts/export.ts --db data/risk-monitor.sqlite --output export.json --format json
pnpm exec tsx packages/risk-monitor/infrastructure/scripts/recovery-drill.ts --backup data/risk-monitor.sqlite.backup-<stamp>.sqlite --target data/restore-drill.sqlite
```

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
| `src/config-snapshot-content.ts` | `FileConfigSnapshotContentAdapter` storing immutable configuration snapshot sidecars |
| `src/persistence.ts` | `SqlitePersistenceAdapter`: migrations, backup and rollback, transactions, leases, Outbox/Inbox, attack-event, link, and proposal persistence, recovery coordination, export, configuration snapshots and administrator commands |
| `src/mysql-source.ts` | `MySql2SourceClientFactory`: read-only MySQL connections, parameterized single-statement queries, truncation, and secret-free error mapping |
| `src/ssh-source.ts` | `Ssh2SourceClientFactory`: pinned host key verification, credential parsing, concurrency and retry limits, read-only command execution, output truncation, and secret-free error mapping |
| `src/http-source.ts` | `HttpsSourceClientFactory`: pinned HTTPS GET transport, TLS verification, host/address allowlist and DNS rebinding checks, redirect rejection, response limits, rate limiting, concurrency and retry limits, and secret-free error mapping |
| `src/storage.ts` | Compatibility re-export of the persistence adapter as `SqliteBootstrapStorageAdapter` |
| `src/export.ts` | JSON/JSONL export with deterministic hash and `VACUUM INTO` backups |
| `src/recovery-drill.ts` | Backup restore and post-migration integrity drill |
| `src/scheduler.ts` | `DeterministicSchedulerAdapter` lifecycle shell |
| `src/admin-watcher.ts` | `NoopAdminWatcherAdapter` lifecycle shell |
| `src/audit.ts` | `LoggingAuditAdapter` |
| `src/system.ts` | `SystemClockAdapter` and `RandomIdGeneratorAdapter` |
| `src/tool-use-cases.ts` | `UnavailableToolUseCaseAdapter` |
| `src/index.ts` | Public re-exports |

The adapters own filesystem and process work only; they import the application ports and the frozen contracts, never the reverse. The single-instance lock and the single SQLite writer keep one owner per data directory; lease timing constants are protocol defaults documented in the adapter.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Application package](../application/README.md) — ports, lifecycle orchestrator, persistence transaction coordinator, and tool service.
- [Contracts package](../contracts/README.md) — configuration schemas, SQLite DDL, and migration helpers.
- [Host plugin package](../plugin/README.md) — default adapter composition.
- [Package group map](../README.md) — the risk-monitor group and its package roles.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

P2 replaces the bootstrap storage with the authoritative persistence adapter while keeping the P1 `StoragePort` lifecycle and plugin tests intact. P3 adds immutable configuration snapshot sidecars and the configuration store methods on the persistence adapter. The tests in `tests/` use temporary directories to exercise real lock files, real YAML files, real SQLite databases, crash copies, migration failures, lease expiry, Outbox/Inbox idempotency, snapshot isolation, configuration snapshot persistence, and the export and recovery-drill helpers.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- V1 persistence provides pre-migration backups and the recovery drill only; it does not provide full backups, high availability, or point-in-time recovery.
- Credential resolution is implemented in the application package; PII-aware audit and logging belong to P5; the administrator command watcher transport belongs to P6. Configuration snapshot persistence and the configuration store are implemented here; the configuration service and rollback policy live in the application package.
- Retention jobs that archive or delete expired records are deferred; the business YAML carries the retention periods and the Host configuration introduces no additional threshold.
- `DeterministicSchedulerAdapter` performs no scheduled collection, and `UnavailableToolUseCaseAdapter` answers every business tool with a structured `INTERNAL_ERROR` until the business use cases exist.
- The real MySQL integration test in `tests/mysql-source.integration.spec.ts` is gated by `RISK_MONITOR_MYSQL_TEST_URL` and skipped when the variable is absent; unit and integration tests otherwise use an injected fake source client. Production table and column mappings depend on TBD-001 and G1, and only `TEST_FIXTURE` samples are shipped.
- The plugin runtime constructs `MySql2SourceClientFactory` without a deployment MySQL endpoint profile (`resolveProfile` returns `undefined`) because the runtime configuration defines no MySQL endpoint block; embeddings and tests inject a factory. Application-log integration tests run an in-process `ssh2` server for `SSH_FILE` queries and an injected fake MySQL source client for log-table collection; the real MySQL test remains gated by `RISK_MONITOR_MYSQL_TEST_URL`, and production log source mappings depend on TBD-001 and G1.
- The SSH integration test in `tests/ssh-source.integration.spec.ts` starts an in-process `ssh2` server with a temporary RSA host key; production endpoints and command templates depend on TBD-002 and G1, and only `TEST_FIXTURE` samples are shipped. C7's test-fixture component metric parsers are exercised over a real SSH connection by `tests/component-mapping.integration.spec.ts`; those fixtures do not replace production acceptance.
- The HTTP integration test in `tests/http-source.integration.spec.ts` starts an in-process `https` server with a temporary self-signed certificate and `TEST_FIXTURE` provenance; production endpoints depend on TBD-002 and G1, and only `TEST_FIXTURE` samples are shipped. C7's test-fixture component metric parsers are exercised over a real HTTPS connection by `tests/component-mapping.integration.spec.ts`; those fixtures do not replace production acceptance.
- `tests/component-mapping.integration.spec.ts` collects the minimal metric set for all eight components through real SSH and HTTPS transports with the `TEST_FIXTURE` parser registry, asserts that a missing required metric is stored as a `null` `PARTIAL` observation rather than zero, and routes an unparsable response through the manifest's failure mapping.
