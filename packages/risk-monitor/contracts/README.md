---
description: "Frozen risk-monitor contracts: tool schemas and envelopes, event DTOs, domain objects, error codes, idempotency hashing, admin commands, configuration schemas, and the SQLite schema."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-contracts

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-contracts` holds the frozen risk-monitor contract baseline: the eleven business tool schemas, the unified tool envelope, the five event DTOs, the idempotency key specification, admin command payloads and signing, the DSH runtime and business configuration schemas, the mapping manifests, and the SQLite schema and migration strategy. It re-exports the domain objects, enums, rule DSL, and error codes from `@deepseek-ai/dsh-risk-monitor-domain`. It is a pure library of Zod schemas, validators, and constants; it registers no Cordis service, tool, or event.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## Use this package

The package exports schema definitions and validation helpers only. Every runtime consumer (the Host plugin, the application layer, and the persistence layer) validates at its boundary through these exports.

### Tool protocol

`TOOL_INPUT_SCHEMAS` and `TOOL_OUTPUT_SCHEMAS` map each of the eleven tool names to its input and output schema. `validateToolInput` and `validateToolOutput` return structured issue lists (`{ path, message }[]`) and never throw. The unified envelope is `toolEnvelopeSchema`; error codes and their retry flags live in `TOOL_ERROR_CODES`, and task failure reasons in `TASK_FAILURE_REASONS`.

### Events

`events.ts` defines the five event payload DTOs and the `Event` union. The domain objects (`Task`, `InspectionCycle`, `RiskEvent`, `RiskCycle`, `RiskEventHistory`, `AttackEvent`, `AttackEventLink`, `Evidence`, `Proposal`, `ProposalReviewRecord`, `Report`, `ReportNarrative`, `Notification`, `Delivery`, `DeliveryAttempt`, `Outbox`, `Inbox`, `AdminCommand`, `AuditRecord`, `AdminNonce`, `ConfigSnapshot`, and the supporting metric, rule, and evaluation objects) live in `@deepseek-ai/dsh-risk-monitor-domain` and are re-exported by this package.

### Idempotency

`computeIdempotencyKeyHash(kind, fields)` builds the canonical preimage from the frozen field order and hashes it with SHA-256. `resolveIdempotency` classifies an existing record as replay, in-progress, or conflict. `canonicalizeJson` produces RFC 8785 canonical JSON for admin signing bytes.

### Admin commands

`admin.ts` validates each of the nine admin operation payloads, builds the signing bytes (`adminSigningBytes`), signs and verifies Ed25519 signatures (`signAdminCommand`, `verifyAdminCommandSignature`), and checks clock skew and nonce replay (`checkAdminReplay`).

### Configuration

`config.ts` defines the DSH runtime configuration (`dshRuntimeConfigSchema`, including `logLevel` and the `logging.maxFileBytes`/`logging.maxFiles` rotation and quota fields), the business YAML configuration (`businessConfigSchema`, including `retention` periods and `pii.classes` with `NONE`, `MASK`, `HASH`, or `TOKENIZE` redaction), the frozen eight-component minimal metric sets (`COMPONENT_REQUIRED_METRICS`), the source and component mapping manifests, and the cross-field validators (`validateBusinessConfig`, `validateScoringConfig`, `validateProposalCatalog`, `validateSourceMappingManifest`, `validateSourceMappingAgainstSchema`, `validateComponentMappingManifest`, `validateComponentMappingSet`, `validateConfigSnapshotBinding`). Business YAML embeds `sources[].mapping` and `sources[].sourceSchema` for startup table, column, event-time, primary-key, status-enum, DTO-field, PII-class, and drift validation, embeds `targets[].mapping` for the eight-component metric and failure-routing checks, and marks `provenance` as `PRODUCTION` or `TEST_FIXTURE`; `bindConfigSnapshotId` and `normalizeConfigSnapshotIds` pin manifest versions to the active snapshot. The optional `lateData` policy sets the lateness `threshold` and the `recalcVersionRetention` count (default 2). A metric definition may declare a `baseline` block with `type`, `window`, `minSamples`, and the closed-enum policies `freezePolicy` (`FREEZE_ON_ACTIVE_RISK` | `NONE`) and `exclusionPolicy` (`EXCLUDE_FLAGGED_ABNORMAL` | `NONE`); `contracts/config/samples/baseline-r2.yaml` shows a mergeable sample. Sources may carry an optional persisted `checkpoint` (watermark value, primary-key cursor, and update time) and `health` state (status, last check time, and last error code); both are absent or `null` until the first collection run. The top-level `commandTemplates` array registers versioned read-only SSH command templates with declared parameters, parameter types, timeouts, and byte limits; `validateCommandTemplateConfig` allows only allowlisted executables, rejects shell control characters and path traversal, and requires every placeholder to be declared. The optional `ssh` block lists pinned endpoints (`endpointRef`, `host`, `port`, `username`, `hostKeyFingerprints`), connect timeout, concurrency limit, and retry attempts; SSH component mappings must reference a registered template, the template's version, and a configured endpoint, and `validateComponentMappingManifest` routes connect, timeout, output-limit, and parse failures to `TASK_ERROR` or `DATA_QUALITY`. The top-level `httpTemplates` array registers versioned read-only HTTP GET templates with declared parameters, query values, timeouts, and byte limits; `validateHttpTemplateConfig` accepts only `GET` with `readOnly: true`, rejects path traversal, control characters, and undeclared placeholders, and requires every parameter to be used. The optional `http` block lists controlled HTTPS endpoints (`endpointRef`, `baseUrl`, `allowedHosts`, `allowedCidrs`, TLS settings, timeout, byte limit, and rate limit), concurrency, retry attempts, and backoff; `validateHttpConfig` rejects non-HTTPS URLs, embedded credentials, and hosts or CIDRs that overlap blocked or metadata address ranges, while `TEST_FIXTURE` provenance relaxes only loopback and private ranges.

`logSources[]` registers application log sources. A `MYSQL_LOG_TABLE` source requires an `APPLICATION_LOG` mapping, a matching `sourceSchema`, and a query template over the same source; an `SSH_FILE` source requires a registered read-only `commandTemplateId` that declares a `keyword` parameter and a configured SSH endpoint, and must not carry a collection mapping. Validation rejects duplicate log source ids across `sources` and `logSources`, columns outside `fieldWhitelist`, empty `errorClassMapping` rules, and per-source `queryLimits` that exceed the global `queries.limits` caps for range, limit, bytes, or timeout. `collectApplicationLogsInputSchema` accepts a logical source id, an optional explicit range, and `WINDOW` or `BACKFILL` mode; `queryApplicationLogsInputSchema` accepts only the logical source id and filters, defaults to the last hour, rejects ranges over 24 hours, defaults `limit` to 100 with a maximum of 500, and accepts a `keyword` of at most 256 characters that rejects only line breaks and control characters.

`queries.sortWhitelist` restricts the `sort` values accepted by `query_risks`; it defaults to all three `QUERY_SORTS` entries and rejects duplicates. `queries.limits.risksDefault` and `queries.limits.risksMax` cap the risk-query limit (the sample uses 50 and 200); validation rejects a default above the maximum or a maximum above 200. `reportTrigger` enables or disables `report-requested` Outbox emission globally and per lifecycle trigger (`newRisk`, `cycleCompleted`, `recovery`, `manualClose`), all enabled by default.

`businessConfigSchema` requires a `concurrency` block with positive integer `global`, `collection`, `evaluation`, `notification`, and `report` budgets; the sample YAML and configuration fixture use 8/3/2/1/1. The optional `risk` block sets recovery `requiredNoHitWindows` (positive integer, default 2) and `dataQualityRequired` (literal `NORMAL`, default `NORMAL`); an omitted block parses with those defaults. The optional `attackAssociation` block sets automatic rule-hit association `attackType`, `basis`, `confidence` in [0, 1], and reuse `window` as a duration; omitting the block disables automatic association. `proposalCatalog` lists each category with its allowed `proposalTypes` and non-empty `allowedTargets`; `proposalExpiry.submittedTtl` sets the submitted-proposal expiry duration (default `7d`) and `proposalExpiry.sweepInterval` sets the expiry sweep interval (default `1m`).

### Persistence

`sqlite.ts` exposes `SQLITE_SCHEMA_VERSION` (currently 4), `SCHEMA_V1_TABLES`, `SCHEMA_V2_TABLES`, `ALL_SCHEMA_TABLES`, `SCHEMA_V1_DDL`, `SCHEMA_V2_DDL`, `SCHEMA_V3_DDL`, `SCHEMA_V4_DDL`, `MIGRATIONS`, `getPendingMigrations`, `findMissingSchemaV1Tables`, and `findMissingSchemaTables`. Schema v2 adds triggers that make `audit_log` append-only, reject `evidence` updates, and require a successful `retention.evidence.delete` audit record before an `evidence` row can be physically deleted; v3 adds `risk_event_history` and its event index; v4 adds `config_snapshot_id` and `source_versions_json` to `outbox`. `SCHEMA_V2_TABLES` names the `risk_event_history` table set and `ALL_SCHEMA_TABLES` covers the 31 persisted tables. `schema/v1.sql` is the v1 DDL as a standalone file.

### Fixtures and samples

`fixtures/` holds the minimal contract fixture set; `config/samples/` holds schema-valid sample files. `component-mappings.yaml` and `business-config.yaml` register manifests for all eight components, and `component-metrics.json` and `component-metrics-missing.json` are complete and missing-metric fixture documents for the `TEST_FIXTURE` component metric parsers. `metric-profiles-r1.yaml` demonstrates event-referenced, rate, fixed-point decimal, and derived formula metrics for the R1 metric calculation path. Both directories are test data only, marked `TEST_FIXTURE` where business provenance applies, and not production configuration.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/events.ts` | Five event payload DTOs and the `Event` discriminated union |
| `src/idempotency.ts` | Canonical JSON, preimage construction, SHA-256 hashing, and replay/conflict resolution |
| `src/admin.ts` | Admin payload schemas, signing bytes, Ed25519 sign/verify, clock-skew and nonce checks |
| `src/attack-association.ts` | Manual attack-event link and link-invalidation input schemas |
| `src/config.ts` | Runtime and business configuration schemas, `logSources` and log query limits, mapping manifests, cross-field validators |
| `src/http-policy.ts` | IP/CIDR parsing, address classification, and hostname and parameter safety rules for HTTP endpoint policy |
| `src/sqlite.ts` | SQLite schema v1 tables, DDL, append-only triggers, migration entries, pending-migration and table checks |
| `src/tools.ts` | Eleven tool input/output schemas, envelope, and validation helpers |
| `src/index.ts` | Public re-exports |

Schemas are strict Zod objects: unknown properties are rejected, so an Agent cannot smuggle forbidden fields (`score`, `severity`, `target state`, `evidence body`, `manual review`, host, path, SQL, shell, or URL) through a tool input. Optional fields that the contract marks nullable are required-and-nullable rather than omitted. The idempotency field order and the admin signing bytes are frozen constants and must not be reordered.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Domain package](../domain/README.md) — domain objects, enums, rule DSL, state-machine tables, rule evaluation, scoring, and recovery streaks.
- [Package group map](../README.md) — the risk-monitor group and its package roles.
- [Package group overview](../../README.md) — the repository's package groups and release classification.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

The contract baseline is frozen against risk-monitor requirements 01 V1.10, 02 V1.4, and 03 V1.3. Changing a schema, enum, error code, or the idempotency field order requires bumping the affected object's `schemaVersion` and updating every consumer and fixture.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- The package ships schemas, validators, fixtures, and samples only; runtime enforcement of permissions, audit, idempotency persistence, append-only triggers, and the admin channel belongs to the Host plugin and infrastructure adapters.
- Production source mappings (TBD-001, TBD-002) and business configuration values (TBD-003, TBD-011, TBD-012) are not included; fixtures and samples are test data only.
