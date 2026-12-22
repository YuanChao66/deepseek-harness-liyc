---
description: "Risk-monitor infrastructure adapters: directory lock, YAML business configuration, immutable config snapshot content, authoritative SQLite persistence with migration backup and recovery drills, append-only audit persistence, local administrator command watcher, PII vault, rotating JSONL logs, deterministic scheduler, and system clock and identifiers."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-infrastructure

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-infrastructure` supplies the Host port adapters: a single-instance directory lock, the YAML business configuration loader and runtime configuration validator, an immutable config snapshot store, authoritative SQLite persistence with migrations, backup, rollback, serialized writes, snapshot reads, risk-aggregate Journal records, task leases, cancellation, Outbox/Inbox idempotency, recovery, export, drills, append-only audit persistence and audited Evidence retention deletion, a deterministic scheduler shell, a local administrator command watcher with ACL checks, Ed25519 signature or OS-identity authentication, command/result files, crash recovery, and audit, a PII vault and redactor, rotating JSONL logs, an Evidence archive writer, the system clock and identifiers, and the unavailable-use-case adapter.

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

`SqlitePersistenceAdapter` (also exported as the compatibility alias `SqliteBootstrapStorageAdapter`) opens the SQLite file with `node:sqlite` in WAL mode and serializes every write through one connection. `openAndMigrate` checks `schema_migration` versions and checksums, creates a `VACUUM INTO` backup before applying pending migrations to an existing database, runs pending migrations in one transaction with index rebuild (`REINDEX`) and integrity and foreign-key verification, and rolls back while preserving the original database when a migration fails. `restore` reads the unfinished work summary without changing database state. `rebuildIndexes` runs `REINDEX`, and `coordinateRecovery` then coordinates the reported work in one transaction: RUNNING tasks become UNKNOWN with leases cleared, PROCESSING Outbox rows become UNKNOWN, RECEIVED Inbox rows stay available for idempotent processing, and RUNNING inspection cycles become UNKNOWN; every coordination step writes an audit record. The adapter also implements task lease claim, heartbeat, expiry, and owner-checked release; cooperative `TASK_CANCEL` requests and worker checkpoints; Outbox claim, retry, UNKNOWN, and SENT transitions; Inbox deduplication and processing; pinned snapshot reads; JSON/JSONL export from one read transaction in rowid order; and WAL checkpoint on `flushOutbox`. As a `ConfigStorePort` it persists immutable configuration snapshots, performs compare-and-set activation and rollback transitions with the audit record in one transaction, rejects a commit whose `previousActiveStatus` does not match the observed active snapshot or whose version already exists, stores administrator commands and nonces with idempotency and replay checks, lists stored administrator commands for recovery, and looks up or inserts inspection cycles by idempotency key. It also persists proposals and proposal reviews and reads risk-cycle versions for optimistic concurrency checks.

The adapter also exposes `appendAuditRecord`, which is idempotent by audit id and throws `RISK_MONITOR_AUDIT_CONFLICT` when a different record reuses an existing id; `queryAuditRecords` filters by action, actor type, actor id, inclusive `from`, exclusive `to`, and limit; `listEvidenceOlderThan` returns expired Evidence versions; and `deleteEvidenceWithAudit` deletes one Evidence version and inserts its retention audit record in a single transaction. `openAndMigrate` applies the schema v2 triggers that make `audit_log` append-only, reject `evidence` updates, and require a successful `retention.evidence.delete` audit record before an Evidence row can be deleted.

### Export and recovery drill

`exportRiskMonitorDatabase` writes every frozen schema table as JSON or JSONL with `schemaVersion`, `generatedAt`, and a deterministic SHA-256 hash over canonicalized rows. `createDatabaseBackup` uses `VACUUM INTO`. `runRecoveryDrill` restores a pre-migration backup to a target path, migrates it through the adapter, and verifies schema version, `PRAGMA integrity_check`, foreign keys, and table counts. Run the scripts from the repository root:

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
| `src/persistence.ts` | `SqlitePersistenceAdapter`: migrations, backup and rollback, transactions, leases, Outbox/Inbox, recovery coordination, export, configuration snapshots and administrator commands |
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
