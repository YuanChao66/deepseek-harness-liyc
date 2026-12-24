---
description: "Risk-monitor infrastructure adapters: directory lock, YAML business configuration, immutable config snapshot content, authoritative SQLite persistence with migration backup and recovery drills, append-only audit persistence, local administrator command watcher, PII vault, rotating JSONL logs, deterministic scheduler, and system clock and identifiers."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-infrastructure` supplies the Host port adapters: a single-instance directory lock with PID and lease based stale-lock cleanup, the YAML business configuration loader and runtime configuration validator, an immutable config snapshot content store, authoritative SQLite persistence with transactional migrations, pre-migration backup, rollback, serialized writes, snapshot reads, risk-aggregate Journal records, task leases, cooperative cancellation, Outbox/Inbox idempotency, startup recovery coordination, export and drills, append-only audit persistence and audited Evidence retention deletion, read-only MySQL, SSH, and HTTPS source adapters, a deterministic scheduler shell, a local administrator command watcher with ACL checks, Ed25519 signature or OS-identity authentication, command/result files, crash recovery, and audit, a PII vault and redactor, rotating JSONL logs, an Evidence archive writer, the system clock and identifiers, and the unavailable-use-case adapter.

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

`SqlitePersistenceAdapter` (also exported as the compatibility alias `SqliteBootstrapStorageAdapter`) opens the SQLite file with `node:sqlite` in WAL mode and serializes every write through one connection. `openAndMigrate` checks `schema_migration` versions and checksums, creates a `VACUUM INTO` backup before applying pending migrations to an existing database, runs pending migrations in one transaction with index rebuild (`REINDEX`) and integrity and foreign-key verification, and rolls back while preserving the original database when a migration fails. Pending migrations include v2 append-only audit and Evidence triggers, v3 `risk_event_history`, and v4 `config_snapshot_id` and `source_versions_json` on `outbox`; schema verification derives the expected tables from the adapter's configured migrations. `restore` reads the unfinished work summary without changing database state. `rebuildIndexes` runs `REINDEX`, and `coordinateRecovery` then coordinates the reported work in one transaction: RUNNING tasks become UNKNOWN with leases cleared, PROCESSING Outbox rows become UNKNOWN, RECEIVED Inbox rows stay available for idempotent processing, and RUNNING inspection cycles become UNKNOWN; every coordination step writes an audit record. The adapter also implements task lease claim, heartbeat, expiry, and owner-checked release; cooperative `TASK_CANCEL` requests and worker checkpoints; Outbox claim, retry, UNKNOWN, and SENT transitions; Inbox deduplication and processing; pinned snapshot reads; JSON/JSONL export from one read transaction in rowid order; and WAL checkpoint on `flushOutbox`. It stores `Event` and `EventLifecycle` rows through `putEvent` and `putEventLifecycle`: event writes reject in-place mutation of immutable fields, allow only legal status transitions, detect idempotency-key conflicts, and derive contract-only fields such as `piiLevel` and `auditRef` when reading the frozen schema v1 rows back. It persists AttackEvents and append-only AttackEventLinks through `putAttackEvent`, `insertAttackEventLink`, and `putAttackEventLink`, and reads them by id, attack event, risk event, and attack type; a link update against a missing row fails with `RISK_MONITOR_ATTACK_LINK_NOT_FOUND`, and invalidation keeps the original `validFrom` while recording `validTo`. It persists Proposals and append-only ProposalReviewRecords through `putProposal` and `insertProposalReview`, and reads them by id, risk event, risk cycle, due expiry, and proposal; submitted proposals with an `expiresAt` at or before the sweep time are listed for expiry. As a `ConfigStorePort` it persists immutable configuration snapshots, performs compare-and-set activation and rollback transitions with the audit record in one transaction, rejects a commit whose `previousActiveStatus` does not match the observed active snapshot or whose version already exists, stores administrator commands and nonces with idempotency and replay checks, lists stored administrator commands for recovery, and looks up or inserts inspection cycles by idempotency key. It also reads risk-cycle versions for optimistic concurrency checks.

The adapter also exposes `appendAuditRecord`, which is idempotent by audit id and throws `RISK_MONITOR_AUDIT_CONFLICT` when a different record reuses an existing id; `queryAuditRecords` filters by action, actor type, actor id, inclusive `from`, exclusive `to`, and limit; `listEvidenceOlderThan` returns expired Evidence versions; and `deleteEvidenceWithAudit` deletes one Evidence version and inserts its retention audit record in a single transaction. `openAndMigrate` applies the schema v2 triggers that make `audit_log` append-only, reject `evidence` updates, and require a successful `retention.evidence.delete` audit record before an Evidence row can be deleted.

Task write transactions expose task lookup by idempotency key, status listing, and lease row read, write, and delete for the application task manager.

`PersistenceSnapshotReader` and the write transaction expose full-list readers for RiskEvents, RiskCycles, AttackEvents, and Evidence in stable creation order, and write transactions expose `getOutbox` for deterministic report-trigger reuse. The schema v4 `outbox` table stores `configSnapshotId` and `sourceVersions` alongside the logical payload reference and hash, so a `report-requested` row reads those fields back from SQLite.

Metric persistence follows the same transaction path. `putMetric` rejects overwriting an existing calculation version with different content (`RISK_MONITOR_METRIC_IMMUTABLE`) and rejects a second metric with the same series and calculation version (`RISK_MONITOR_METRIC_CONFLICT`); recalculating an existing series requires an audit record whose `objectRefs` reference the metric and calculation version, otherwise it fails with `RISK_MONITOR_METRIC_AUDIT_REQUIRED`. `getMetric`, `listMetricsBySeries`, and `listEventsInWindow` serve metric calculation reads, with series lookup filtered by dimensions and ordered by `computed_at`, and `deleteMetric` removes a pruned calculation version. Read-back of the frozen schema v1 `metric` table derives `piiLevel` as `NONE`, `auditRef` from `calculationId`, and `createdAt`/`updatedAt` from `computedAt`.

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

`DeterministicSchedulerAdapter` implements the scheduler lifecycle methods without timers or job claims. `AdminCommandAdapter` watches `admin.commandDir` at the fixed `ADMIN_POLL_INTERVAL_MS` cadence (250 ms; tests may override `adminPollIntervalMs`): `start` creates the command directory and its `outbox`, `processed`, and `rejected` subdirectories, validates the directory ACL through `AdminAclPort` (the default `PlatformAdminAclAdapter` requires owner-only permissions on POSIX and rejects broad-write principals on Windows through `icacls`), recovers persisted `RECEIVED` and `PROCESSING` commands as `UNKNOWN` without re-execution, and then polls top-level `*.json` command files. `SIGNATURE` mode verifies the Ed25519 signature over the RFC 8785 canonical envelope through the configured `signingKeyRef` keyring; `OS_ACL` mode compares the command `operator` with the command file's OS owner and requires the operator to differ from the Host process account (`OsUserIdentityAdapter` resolves both). Accepted commands are finalized through `AdminCommandService`; completed results and non-conflict rejected results are written atomically to `<commandDir>/outbox/<commandId>.json`, idempotency-conflict results are written to `rejected/<commandId>-conflict-<auditRef>.json` without overwriting an existing outbox result, and inputs move to `processed/` or `rejected/` according to the outcome. Missing result files are restored with the original `auditRef`, resolved from the persisted command or its audit records. The watcher rejects command ids that are not safe file names, refuses directories whose POSIX mode grants group or other access instead of changing their permissions, persists rejected commands with their audit records in one transaction, and finalizes recovered commands together with their `admin.command.recovered` audit record in one transaction. `stop` clears the timer and waits for the in-flight poll; `dispose` stops the watcher permanently. `NoopAdminWatcherAdapter` remains available for tests and non-watching compositions. `LoggingAuditAdapter` writes each audit record as a structured log line through `LoggerPort`; `SystemClockAdapter` returns ISO timestamps; `RandomIdGeneratorAdapter` returns prefixed random ids; `UnavailableToolUseCaseAdapter` throws a structured `INTERNAL_ERROR` for every business use case.

### Structured JSONL logs

`StructuredJsonlLoggerAdapter` writes one JSON object per line under `<dataDir>/logs/risk-monitor.jsonl` with `timestamp`, `level`, `message`, and the reserved correlation fields `traceId`, `correlationId`, `taskId`, `cycleId`, and `configSnapshotId`. It filters by the DSH `logLevel`, redacts messages and metadata through a `PiiRedactorPort` before writing or mirroring to an optional logger, and rotates the active file when a line would exceed `logging.maxFileBytes`, keeping at most `logging.maxFiles` files including the active one. Write failures are mirrored at error level and never throw into the caller.

### PII vault and redaction

`PiiVaultAdapter` stores a 32-byte HMAC key at `<dataDir>/pii-vault.key` and AES-256-GCM-encrypted token entries under `<dataDir>/pii-vault/`. It applies configured `pii.classes` policies by field name (`MASK`, `HASH`, `TOKENIZE`, or `NONE`), redacts credential fields and free-text patterns (authorization, email, `sk-` keys, and `token=`/`client_secret=`/`secret_key=`/`cookie=`/password-style assignments), derives deterministic salted hashes and tokens, refreshes expired tokens on re-tokenization, honors per-class `retentionDays` for token expiry, and lists expired tokens without deleting them. `assertSafe` rejects plaintext PII or credential patterns (including numeric PII and non-mask strings) with `RISK_MONITOR_PII_PLAINTEXT`. Token plaintext never appears in logs or audit records; deleting a token removes the vault entry.

### Evidence archive and audit export

`EvidenceArchiveAdapter` writes expired Evidence versions as JSONL under `<dataDir>/archive/` before retention deletion and returns the path, SHA-256 hash, and record count. `SqliteAuditAdapter` logs every audit record and appends it idempotently to `audit_log` once storage is open, propagating persistence failures so callers can fail closed; `LoggingAuditAdapter` remains for tests and non-authoritative use. `exportAuditRecords` produces a deterministic JSON or JSONL export document with `schemaVersion`, `generatedAt`, and a SHA-256 hash; JSON content embeds the header and records, while JSONL content is one record per line with the header returned alongside. Schema v2 triggers reject `audit_log` updates and deletes, reject `evidence` updates, and require a successful `retention.evidence.delete` audit row before an Evidence row can be deleted.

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
| `src/admin-watcher.ts` | `AdminCommandAdapter` local command watcher, `PlatformAdminAclAdapter`, `OsUserIdentityAdapter`, and `NoopAdminWatcherAdapter` |
| `src/audit.ts` | `SqliteAuditAdapter`, `LoggingAuditAdapter`, and `exportAuditRecords` |
| `src/structured-logger.ts` | `StructuredJsonlLoggerAdapter` with level filtering, redaction, and rotation |
| `src/pii-vault.ts` | `PiiVaultAdapter`: salted hashing, masking, tokenization, redaction, and expiry purge |
| `src/evidence-archive.ts` | `EvidenceArchiveAdapter`: JSONL Evidence archive writer |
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

P2 replaces the bootstrap storage with the authoritative persistence adapter while keeping the P1 `StoragePort` lifecycle and plugin tests intact. P3 adds immutable configuration snapshot sidecars and the configuration store methods on the persistence adapter. P5 adds SQLite audit persistence, schema v2 append-only triggers, the PII vault, structured JSONL logging, Evidence archiving, and audited retention deletion. P6 implements `AdminCommandAdapter` and adds proposal and proposal-review persistence for the administrator use cases. The tests in `tests/` use temporary directories to exercise real lock files, real YAML files, real SQLite databases, crash copies, migration failures, lease expiry, Outbox/Inbox idempotency, snapshot isolation, configuration snapshot persistence, audit triggers and export, PII redaction and vault expiry, log rotation, Evidence archive deletion, command and result files, ACL failure, signature and nonce replay rejection, and crash recovery, as well as the export and recovery-drill helpers.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- V1 persistence provides pre-migration backups and the recovery drill only; it does not provide full backups, high availability, or point-in-time recovery.
- Credential resolution is implemented in the application package; the PII vault, redaction, and structured logs are implemented here, while external log shipping and the full TBD-012 PII field taxonomy are deferred. The administrator command watcher transport is implemented here by `AdminCommandAdapter`; its directory ACL check is platform-local (POSIX owner-only mode and Windows `icacls` broad-write rejection). Configuration snapshot persistence and the configuration store are implemented here; the configuration service and rollback policy live in the application package.
- Retention deletes expired Evidence and PII vault tokens when `RetentionPort.run` is invoked; a periodic retention scheduler trigger is deferred. The business YAML carries the retention periods; the Host configuration adds only the log rotation and quota limits.
- `DeterministicSchedulerAdapter` performs no scheduled collection, and `UnavailableToolUseCaseAdapter` answers every business tool with a structured `INTERNAL_ERROR` until the business use cases exist.
- The real MySQL integration test in `tests/mysql-source.integration.spec.ts` is gated by `RISK_MONITOR_MYSQL_TEST_URL` and skipped when the variable is absent; unit and integration tests otherwise use an injected fake source client. Production table and column mappings depend on TBD-001 and G1, and only `TEST_FIXTURE` samples are shipped.
- The plugin runtime constructs `MySql2SourceClientFactory` without a deployment MySQL endpoint profile (`resolveProfile` returns `undefined`) because the runtime configuration defines no MySQL endpoint block; embeddings and tests inject a factory. Application-log integration tests run an in-process `ssh2` server for `SSH_FILE` queries and an injected fake MySQL source client for log-table collection; the real MySQL test remains gated by `RISK_MONITOR_MYSQL_TEST_URL`, and production log source mappings depend on TBD-001 and G1.
- The SSH integration test in `tests/ssh-source.integration.spec.ts` starts an in-process `ssh2` server with a temporary RSA host key; production endpoints and command templates depend on TBD-002 and G1, and only `TEST_FIXTURE` samples are shipped. C7's test-fixture component metric parsers are exercised over a real SSH connection by `tests/component-mapping.integration.spec.ts`; those fixtures do not replace production acceptance.
- The HTTP integration test in `tests/http-source.integration.spec.ts` starts an in-process `https` server with a temporary self-signed certificate and `TEST_FIXTURE` provenance; production endpoints depend on TBD-002 and G1, and only `TEST_FIXTURE` samples are shipped. C7's test-fixture component metric parsers are exercised over a real HTTPS connection by `tests/component-mapping.integration.spec.ts`; those fixtures do not replace production acceptance.
- `tests/component-mapping.integration.spec.ts` collects the minimal metric set for all eight components through real SSH and HTTPS transports with the `TEST_FIXTURE` parser registry, asserts that a missing required metric is stored as a `null` `PARTIAL` observation rather than zero, and routes an unparsable response through the manifest's failure mapping.
