/**
 * MySQL business-data collection service: credential resolution, authorized
 * query execution, row standardization, durable event ingestion, checkpoint
 * advancement after persistence, reconciliation tombstones, health, and audit.
 */
import { createHash } from 'node:crypto'
import {
  canonicalizeJson,
  computeIdempotencyKeyHash,
  eventSchema,
  type AuditRecord,
  type BusinessConfig,
  type RiskMonitorEvent,
  type SourceConfig,
  type SourceHealth,
  type SourceMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import type { MySqlSourceClient, MySqlSourceClientFactory } from './collection-ports.ts'
import { MySqlSourceClientError as MySqlClientError } from './collection-ports.ts'
import type { BusinessConfigPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { PersistencePort } from './persistence.ts'
import { EventLifecycleService, type LateDataAlertSink } from './event-lifecycle.ts'
import {
  buildCollectionEventIdempotency,
  deriveEventId,
  standardizeMappedRow,
} from './events.ts'
import {
  planMySqlCollectionQuery,
  RiskMonitorCollectionError,
  type CollectionCursor,
  type CollectionMode,
  type CollectionQueryPlan,
} from './mysql-collection.ts'

const AUDIT_ACTOR = 'risk-monitor-collection'
const CHECKPOINT_ACTION = 'collection.checkpoint.advanced'
const STATUS_CHANGED_ACTION = 'collection.source.status_changed'
const HEALTH_ACTION = 'collection.source.health'
const TOMBSTONE_TAG = 'TOMBSTONE'

/** Credential resolver used by collection; only the resolved value reaches the client factory. */
export interface CollectionCredentialResolver {
  /**
   * Resolve a credential reference for source access.
   * @param credentialRef - configured credential reference name.
   * @param purpose - access purpose, always `source` for collection.
   * @returns the resolved secret value and source metadata.
   */
  resolveForAccess(credentialRef: string, purpose: 'source'): Promise<{ readonly value: string }>
}

/** Dependencies of the collection service. */
export interface CollectionServiceDeps {
  /** Authoritative persistence port. */
  readonly persistence: PersistencePort
  /** Business configuration loader. */
  readonly businessConfig: BusinessConfigPort
  /** Credential reference resolver. */
  readonly credentials: CollectionCredentialResolver
  /** MySQL source client factory. */
  readonly clientFactory: MySqlSourceClientFactory
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Optional structured logger. */
  readonly logger?: LoggerPort | undefined
  /** Optional injected event lifecycle service; defaults to one built from config. */
  readonly lifecycle?: EventLifecycleService | undefined
  /** Optional alert sink forwarded to the default event lifecycle service. */
  readonly alertSink?: LateDataAlertSink | undefined
}

/** Input for one collection run. */
export interface CollectSourceInput {
  /** Logical source identifier. */
  readonly sourceId: string
  /** Collection mode; defaults to INCREMENTAL. */
  readonly mode?: CollectionMode | undefined
}

/** Outcome of one collection run. */
export interface CollectionResult {
  /** Logical source identifier. */
  readonly sourceId: string
  /** Collection mode. */
  readonly mode: CollectionMode
  /** Run status; FAILED is not returned because hard failures throw. */
  readonly status: 'SUCCEEDED' | 'PARTIAL' | 'FAILED'
  /** True when a row, byte, or time limit truncated the run. */
  readonly truncated: boolean
  /** Truncation or data-quality reasons. */
  readonly reasons: readonly string[]
  /** Rows returned by the source query. */
  readonly rowsFetched: number
  /** Rows examined by the service. */
  readonly rowsProcessed: number
  /** Events newly stored by the event lifecycle. */
  readonly eventsStored: number
  /** Events recognized as idempotent duplicates. */
  readonly eventsDuplicate: number
  /** Events stored in a quarantined state. */
  readonly eventsQuarantined: number
  /** Events rejected or dropped by the lifecycle. */
  readonly eventsRejected: number
  /** Events dropped by late-data policy. */
  readonly eventsDropped: number
  /** Tombstone events created by reconciliation or soft-delete rows. */
  readonly tombstones: number
  /** Committed checkpoint before the run. */
  readonly checkpointBefore: CollectionCursor | null
  /** Committed checkpoint after the run. */
  readonly checkpointAfter: CollectionCursor | null
  /** True when the checkpoint advanced during this run. */
  readonly checkpointAdvanced: boolean
  /** Error code when the run was partial. */
  readonly errorCode?: string | undefined
  /** Human-readable partial reason. */
  readonly errorMessage?: string | undefined
  /** Run identifier used in audit records. */
  readonly runId: string
}

/** Current runtime status of one source. */
export interface SourceCollectionState {
  /** Effective enabled state after admin toggles. */
  readonly enabled: boolean
  /** Latest health observation, when present. */
  readonly health: SourceHealth | null
  /** Latest committed checkpoint, when present. */
  readonly checkpoint: CollectionCursor | null
}

/** Read an object field as a record. */
function recordOrNull(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : null
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Return a cursor parsed from an audit afterState, or null. */
function cursorFromAfterState(afterState: Record<string, unknown> | null | undefined): CollectionCursor | null {
  const watermark = recordOrNull(afterState?.watermark)
  if (!watermark) return null
  const value = watermark.value
  if (typeof value !== 'string' && typeof value !== 'number') return null
  const rawPrimaryKey = watermark.primaryKey
  const primaryKeyValues = Array.isArray(rawPrimaryKey)
    ? rawPrimaryKey.filter((entry): entry is string | number => typeof entry === 'string' || typeof entry === 'number')
    : []
  return { watermarkValue: value, primaryKeyValues }
}

/** Compare two cursors for equality. */
function cursorsEqual(left: CollectionCursor | null, right: CollectionCursor | null): boolean {
  if (left === null || right === null) return left === right
  return String(left.watermarkValue) === String(right.watermarkValue)
    && left.primaryKeyValues.length === right.primaryKeyValues.length
    && left.primaryKeyValues.every((value, index) => String(value) === String(right.primaryKeyValues[index]))
}

/** Build the cursor represented by one fetched row. */
function cursorFromRow(row: Readonly<Record<string, unknown>>, mapping: SourceMappingManifest): CollectionCursor | null {
  const rawWatermark = row[mapping.watermark.column]
  if (rawWatermark === undefined || rawWatermark === null) return null
  if (typeof rawWatermark !== 'string' && typeof rawWatermark !== 'number') return null
  const primaryKeyValues = mapping.primaryKey.map((column) => {
    const value = row[column]
    if (typeof value === 'string' || typeof value === 'number') return value
    return value === undefined || value === null ? '' : String(value)
  })
  return { watermarkValue: rawWatermark, primaryKeyValues }
}

/** Build the primary-key identity key used for reconciliation comparison. */
function primaryKeyIdentity(primaryKey: readonly (string | number)[]): string {
  return primaryKey.map(value => String(value)).join('\u0000')
}

/** Build a tombstone event that supersedes an accepted event. */
function buildTombstoneEvent(event: RiskMonitorEvent, now: string, supersedesEventId: string | undefined): RiskMonitorEvent {
  const baseVersion = event.sourceVersion ?? event.sourceReference.sourceVersion ?? `${event.subjectId}@${event.eventTime}`
  const tombstoneVersion = `TOMBSTONE:${baseVersion}`
  const primaryKey = event.sourceReference.primaryKey ?? [event.subjectId]
  const firstPrimaryKey = primaryKey[0]
  const primaryKeyField = primaryKey.length === 1 && firstPrimaryKey !== undefined ? firstPrimaryKey : primaryKey
  const sourceReference = { ...event.sourceReference, sourceVersion: tombstoneVersion }
  const idempotency = buildCollectionEventIdempotency({
    sourceId: event.sourceId,
    sourceReference,
    sourceVersion: tombstoneVersion,
    primaryKey,
  })
  const payloadHash = computeIdempotencyKeyHash('collection_event', {
    source: event.sourceId,
    table: event.sourceReference.table ?? '',
    primaryKey: primaryKeyField,
    sourceVersion: tombstoneVersion,
  })
  const newEventId = deriveEventId(idempotency.idempotencyKeyHash)
  return eventSchema.parse({
    ...event,
    eventId: newEventId,
    idempotencyKey: idempotency.idempotencyKey,
    idempotencyKeyHash: idempotency.idempotencyKeyHash,
    payloadHash,
    sourceVersion: tombstoneVersion,
    sourceReference,
    tags: [...new Set([...(event.tags ?? []), TOMBSTONE_TAG])],
    status: 'ACCEPTED',
    statusReason: 'TOMBSTONE',
    lifecycleRef: `life-${newEventId}`,
    supersedesEventId,
    supersededByEventId: undefined,
    ingestedAt: now,
    collectedAt: now,
    eventTime: now,
  })
}

/**
 * MySQL business-data collection service. One run resolves credentials, plans
 * an authorized query, persists standardized events through the event
 * lifecycle, and only then advances the committed checkpoint.
 */
export class CollectionService {
  private readonly deps: CollectionServiceDeps

  /**
   * Create the service.
   * @param deps - persistence, configuration, credentials, client factory, clock, and ids.
   */
  constructor(deps: CollectionServiceDeps) {
    this.deps = deps
  }

  /**
   * Run one incremental or reconciliation collection for a source.
   * @param input - source identifier and optional mode.
   * @returns collection result with counts, truncation, and checkpoint state.
   */
  async collect(input: CollectSourceInput): Promise<CollectionResult> {
    const mode: CollectionMode = input.mode ?? 'INCREMENTAL'
    const config = await this.deps.businessConfig.loadAndValidate()
    const source = config.sources.find(candidate => candidate.sourceId === input.sourceId)
    if (!source) throw new RiskMonitorCollectionError(`Unknown source ${input.sourceId}`, 'SOURCE_NOT_FOUND')
    const runId = this.deps.idGenerator.nextId('collect')
    const startedAt = this.deps.clock.now()
    if (source.sourceType !== 'MYSQL') {
      throw new RiskMonitorCollectionError(`Source ${source.sourceId} is not a MYSQL source`, 'SOURCE_NOT_MYSQL')
    }
    const enabled = await this.isSourceEnabled(source)
    if (!enabled) {
      await this.writeFailureAudit(source, runId, startedAt, 'SOURCE_DISABLED', 'Source is disabled', 'REJECTED')
      throw new RiskMonitorCollectionError(`Source ${source.sourceId} is disabled`, 'SOURCE_DISABLED')
    }
    const mapping = source.mapping
    if (!mapping) {
      throw new RiskMonitorCollectionError(`Source ${source.sourceId} has no mapping manifest`, 'SOURCE_MAPPING_MISSING')
    }
    const template = source.queryTemplateId
      ? config.queries.templates.find(candidate => candidate.queryTemplateId === source.queryTemplateId)
      : undefined
    if (!template) {
      throw new RiskMonitorCollectionError(`Source ${source.sourceId} has no query template`, 'QUERY_REJECTED')
    }
    const checkpointBefore = await this.readCheckpoint(source, mapping)
    await this.appendAudit(this.auditRecord({
      action: 'collection.started',
      sourceId: source.sourceId,
      resultStatus: 'SUCCESS',
      at: startedAt,
      runId,
      beforeState: null,
      afterState: { sourceId: source.sourceId, mode, table: mapping.table, runId },
      configSnapshotId: source.configSnapshotId ?? null,
    }))
    let plan: CollectionQueryPlan
    try {
      plan = planMySqlCollectionQuery({ source, queryTemplate: template, mode, cursor: checkpointBefore })
    } catch (error) {
      const failure = error instanceof RiskMonitorCollectionError
        ? error
        : new RiskMonitorCollectionError('Collection query planning failed', 'QUERY_REJECTED')
      await this.recordFailure(source, runId, failure.code, failure.message)
      throw failure
    }
    let credentialValue: string
    try {
      const resolved = await this.deps.credentials.resolveForAccess(source.credentialRef, 'source')
      credentialValue = resolved.value
    } catch (error) {
      void error
      const failure = new RiskMonitorCollectionError('Source credential could not be resolved', 'CREDENTIAL_UNAVAILABLE')
      await this.recordFailure(source, runId, failure.code, failure.message)
      throw failure
    }
    let client: MySqlSourceClient | null = null
    try {
      try {
        client = await this.deps.clientFactory.create({
          sourceId: source.sourceId,
          endpointRef: source.endpointRef,
          credentialRef: source.credentialRef,
          credentialValue,
          timeoutMs: source.timeoutMs,
          maxRows: source.maxRows,
          maxBytes: source.maxBytes,
          readOnly: true,
        })
      } catch (error) {
        throw this.mapClientError(error, 'DATA_SOURCE_UNAVAILABLE')
      }
      let queryResult: Awaited<ReturnType<MySqlSourceClient['query']>>
      try {
        queryResult = await client.query({
          sql: plan.sql,
          params: plan.params,
          timeoutMs: plan.timeoutMs,
          maxRows: plan.maxRows + 1,
          maxBytes: plan.maxBytes,
        })
      } catch (error) {
        throw this.mapClientError(error, 'DATA_SOURCE_UNAVAILABLE')
      }
      const result = await this.processRows({ config, source, mapping, plan, mode, runId, queryResult, checkpointBefore })
      return result
    } catch (error) {
      if (error instanceof RiskMonitorCollectionError) {
        await this.recordFailure(source, runId, error.code, error.message)
        throw error
      }
      const failure = new RiskMonitorCollectionError('Collection run failed', 'PERSISTENCE_FAILED', { cause: error })
      await this.recordFailure(source, runId, failure.code, failure.message)
      throw failure
    } finally {
      if (client !== null) {
        try {
          await client.close()
        } catch (error) {
          void error
          this.deps.logger?.warn('MySQL source client close failed', { sourceId: source.sourceId, runId })
        }
      }
    }
  }

  /**
   * Enable a source for future collection runs.
   * @param sourceId - logical source identifier.
   * @param actor - administrator or agent recorded in audit.
   */
  async enableSource(sourceId: string, actor = 'system'): Promise<void> {
    await this.setSourceEnabled(sourceId, true, actor)
  }

  /**
   * Disable a source; later collection runs are rejected until re-enabled.
   * @param sourceId - logical source identifier.
   * @param actor - administrator or agent recorded in audit.
   */
  async disableSource(sourceId: string, actor = 'system'): Promise<void> {
    await this.setSourceEnabled(sourceId, false, actor)
  }

  /**
   * Read effective enabled state, latest health, and latest checkpoint.
   * @param sourceId - logical source identifier.
   * @returns current source collection state.
   */
  async getSourceState(sourceId: string): Promise<SourceCollectionState> {
    const config = await this.deps.businessConfig.loadAndValidate()
    const source = config.sources.find(candidate => candidate.sourceId === sourceId)
    if (!source) throw new RiskMonitorCollectionError(`Unknown source ${sourceId}`, 'SOURCE_NOT_FOUND')
    const mapping = source.mapping ?? null
    return {
      enabled: await this.isSourceEnabled(source),
      health: await this.readHealth(sourceId),
      checkpoint: mapping ? await this.readCheckpoint(source, mapping) : null,
    }
  }

  /** Process fetched rows, persist events, and commit checkpoint/audit. */
  private async processRows(input: {
    readonly config: BusinessConfig
    readonly source: SourceConfig
    readonly mapping: SourceMappingManifest
    readonly plan: CollectionQueryPlan
    readonly mode: CollectionMode
    readonly runId: string
    readonly queryResult: Awaited<ReturnType<MySqlSourceClient['query']>>
    readonly checkpointBefore: CollectionCursor | null
  }): Promise<CollectionResult> {
    const { config, source, mapping, plan, mode, runId, queryResult, checkpointBefore } = input
    const reasons: string[] = []
    let truncated = false
    let rows = [...queryResult.rows]
    if (queryResult.truncatedReason === 'TIME_LIMIT') {
      truncated = true
      reasons.push('QUERY_TIMEOUT')
    } else if (queryResult.truncatedReason === 'ROW_LIMIT' || queryResult.truncatedReason === 'BYTE_LIMIT') {
      truncated = true
      reasons.push(queryResult.truncatedReason)
    }
    if (rows.length > plan.maxRows) {
      rows = rows.slice(0, plan.maxRows)
      truncated = true
      reasons.push('ROW_LIMIT')
    }
    const rowsFetched = queryResult.rows.length
    let eventsStored = 0
    let eventsDuplicate = 0
    let eventsQuarantined = 0
    let eventsRejected = 0
    let eventsDropped = 0
    let tombstones = 0
    let rowsProcessed = 0
    let bytesUsed = 0
    let lastPersistedCursor: CollectionCursor | null = null
    const auditRecords: AuditRecord[] = []
    const lifecycle = this.deps.lifecycle ?? new EventLifecycleService(this.deps.persistence, {
      now: () => this.deps.clock.now(),
      lateData: config.lateData,
      businessSchedule: { timezone: config.schedule.timezone, window: config.schedule.window },
      alertSink: this.deps.alertSink,
    })
    for (const row of rows) {
      const rowBytes = Buffer.byteLength(JSON.stringify(row), 'utf8')
      if (bytesUsed + rowBytes > plan.maxBytes) {
        truncated = true
        reasons.push('BYTE_LIMIT')
        break
      }
      bytesUsed += rowBytes
      rowsProcessed += 1
      const now = this.deps.clock.now()
      const standardized = standardizeMappedRow({
        mapping,
        sourceType: 'MYSQL',
        row,
        collectedAt: now,
        ingestedAt: now,
        producer: AUDIT_ACTOR,
        configSnapshotId: source.configSnapshotId ?? null,
      })
      if (standardized.outcome !== 'EVENT') {
        reasons.push('PARSE_FAILED')
        if (standardized.outcome === 'REJECTED') eventsRejected += 1
        else eventsQuarantined += 1
        auditRecords.push(this.auditRecord({
          action: 'collection.row.rejected',
          sourceId: source.sourceId,
          resultStatus: 'REJECTED',
          at: now,
          runId,
          beforeState: null,
          afterState: {
            sourceId: source.sourceId,
            table: mapping.table,
            outcome: standardized.outcome,
            reason: standardized.reason,
            missingFields: [...standardized.missingFields],
            runId,
          },
          configSnapshotId: source.configSnapshotId ?? null,
        }))
        break
      }
      let event: RiskMonitorEvent = standardized.event
      let softDeleteTombstone = false
      if (mapping.deleteSemantics !== 'NONE' && mapping.deleteColumn && mapping.deleteValue) {
        const deleteRaw = row[mapping.deleteColumn]
        if (deleteRaw !== undefined && deleteRaw !== null && String(deleteRaw) === mapping.deleteValue) {
          event = buildTombstoneEvent(event, now, undefined)
          softDeleteTombstone = true
        }
      }
      let ingestResult: Awaited<ReturnType<EventLifecycleService['ingestEvent']>>
      try {
        ingestResult = await lifecycle.ingestEvent({ event, startedAt: now })
      } catch (error) {
        throw new RiskMonitorCollectionError('Event persistence failed before checkpoint advancement', 'PERSISTENCE_FAILED', { cause: error })
      }
      switch (ingestResult.outcome) {
        case 'STORED': eventsStored += 1; break
        case 'DUPLICATE': eventsDuplicate += 1; break
        case 'QUARANTINED': eventsQuarantined += 1; reasons.push('DATA_QUALITY'); break
        case 'REJECTED': eventsRejected += 1; reasons.push('DATA_QUALITY'); break
        case 'DROPPED': eventsDropped += 1; break
        default: break
      }
      if (softDeleteTombstone) {
        tombstones += 1
        auditRecords.push(this.auditRecord({
          action: 'collection.soft_delete.tombstone',
          sourceId: source.sourceId,
          resultStatus: 'SUCCESS',
          at: now,
          runId,
          beforeState: null,
          afterState: {
            sourceId: source.sourceId,
            table: mapping.table,
            primaryKey: event.sourceReference.primaryKey ?? [],
            eventId: event.eventId,
            supersededEventId: ingestResult.supersededEventId ?? null,
            runId,
          },
          configSnapshotId: source.configSnapshotId ?? null,
        }))
      }
      const cursor = cursorFromRow(row, mapping)
      if (cursor !== null) lastPersistedCursor = cursor
    }
    const reconcileTruncated = truncated
    if (mode === 'RECONCILE' && mapping.deleteSemantics !== 'NONE' && !reconcileTruncated) {
      const currentKeys = new Set<string>()
      for (const row of rows) {
        const values = mapping.primaryKey.map((column) => {
          const value = row[column]
          return typeof value === 'string' || typeof value === 'number' ? value : value === undefined || value === null ? '' : String(value)
        })
        currentKeys.add(primaryKeyIdentity(values))
      }
      const existing = await this.deps.persistence.listEventsBySource(source.sourceId)
      const live = existing.filter(event => event.status === 'ACCEPTED'
        && !(event.tags ?? []).includes(TOMBSTONE_TAG)
        && event.sourceReference.table === mapping.table)
      for (const old of live) {
        const oldKey = primaryKeyIdentity(old.sourceReference.primaryKey ?? [])
        if (oldKey.length === 0 || currentKeys.has(oldKey)) continue
        const now = this.deps.clock.now()
        const tombstone = buildTombstoneEvent(old, now, old.eventId)
        let ingestResult: Awaited<ReturnType<EventLifecycleService['ingestEvent']>>
        try {
          ingestResult = await lifecycle.ingestEvent({ event: tombstone, startedAt: now })
        } catch (error) {
          throw new RiskMonitorCollectionError('Tombstone persistence failed before checkpoint advancement', 'PERSISTENCE_FAILED', { cause: error })
        }
        if (ingestResult.outcome === 'STORED' || ingestResult.outcome === 'DUPLICATE') tombstones += 1
        auditRecords.push(this.auditRecord({
          action: 'collection.reconcile.tombstone',
          sourceId: source.sourceId,
          resultStatus: 'SUCCESS',
          at: now,
          runId,
          beforeState: null,
          afterState: {
            sourceId: source.sourceId,
            table: mapping.table,
            primaryKey: old.sourceReference.primaryKey ?? [],
            eventId: tombstone.eventId,
            supersededEventId: ingestResult.supersededEventId ?? null,
            outcome: ingestResult.outcome,
            runId,
          },
          configSnapshotId: source.configSnapshotId ?? null,
        }))
      }
    }
    if (reconcileTruncated && mode === 'RECONCILE') reasons.push('PARTIAL_COVERAGE')
    const checkpointAfter = mode === 'INCREMENTAL' && lastPersistedCursor !== null ? lastPersistedCursor : checkpointBefore
    const checkpointAdvanced = mode === 'INCREMENTAL' && lastPersistedCursor !== null && !cursorsEqual(checkpointBefore, lastPersistedCursor)
    const uniqueReasons = [...new Set(reasons)]
    const partial = truncated || uniqueReasons.length > 0
    const status: CollectionResult['status'] = partial ? 'PARTIAL' : 'SUCCEEDED'
    const completedAt = this.deps.clock.now()
    const healthStatus = partial ? 'DEGRADED' : 'HEALTHY'
    const checkpointState = checkpointAfter === null ? null : {
      column: mapping.watermark.column,
      type: mapping.watermark.type,
      value: checkpointAfter.watermarkValue,
      primaryKey: [...checkpointAfter.primaryKeyValues],
    }
    try {
      await this.deps.persistence.runWriteTransaction((tx) => {
        if (checkpointAdvanced && checkpointAfter !== null) {
          tx.insertAuditRecord(this.auditRecord({
            action: CHECKPOINT_ACTION,
            sourceId: source.sourceId,
            resultStatus: 'SUCCESS',
            at: completedAt,
            runId,
            beforeState: {
              sourceId: source.sourceId,
              table: mapping.table,
              watermark: checkpointBefore === null ? null : {
                column: mapping.watermark.column,
                type: mapping.watermark.type,
                value: checkpointBefore.watermarkValue,
                primaryKey: [...checkpointBefore.primaryKeyValues],
              },
            },
            afterState: {
              sourceId: source.sourceId,
              table: mapping.table,
              mode,
              watermark: checkpointState,
              rowsProcessed,
              runId,
              at: completedAt,
            },
            configSnapshotId: source.configSnapshotId ?? null,
          }))
        }
        for (const record of auditRecords) tx.insertAuditRecord(record)
        tx.insertAuditRecord(this.auditRecord({
          action: 'collection.completed',
          sourceId: source.sourceId,
          resultStatus: 'SUCCESS',
          at: completedAt,
          runId,
          beforeState: {
            sourceId: source.sourceId,
            mode,
            checkpoint: checkpointBefore === null ? null : checkpointStateOf(checkpointBefore, mapping),
          },
          afterState: {
            sourceId: source.sourceId,
            table: mapping.table,
            mode,
            status,
            truncated,
            reasons: uniqueReasons,
            rowsFetched,
            rowsProcessed,
            eventsStored,
            eventsDuplicate,
            eventsQuarantined,
            eventsRejected,
            eventsDropped,
            tombstones,
            checkpoint: checkpointAfter === null ? null : checkpointState,
            runId,
          },
          configSnapshotId: source.configSnapshotId ?? null,
        }))
        tx.insertAuditRecord(this.auditRecord({
          action: HEALTH_ACTION,
          sourceId: source.sourceId,
          resultStatus: 'SUCCESS',
          at: completedAt,
          runId,
          beforeState: null,
          afterState: { sourceId: source.sourceId, status: healthStatus, lastCheckedAt: completedAt, ...(partial ? { message: uniqueReasons.join(',') } : {}) },
          configSnapshotId: source.configSnapshotId ?? null,
        }))
      })
    } catch (error) {
      throw new RiskMonitorCollectionError('Collection completion could not be persisted', 'PERSISTENCE_FAILED', { cause: error })
    }
    return {
      sourceId: source.sourceId,
      mode,
      status,
      truncated,
      reasons: uniqueReasons,
      rowsFetched,
      rowsProcessed,
      eventsStored,
      eventsDuplicate,
      eventsQuarantined,
      eventsRejected,
      eventsDropped,
      tombstones,
      checkpointBefore,
      checkpointAfter,
      checkpointAdvanced,
      ...(partial ? { errorCode: uniqueReasons[0], errorMessage: uniqueReasons.join(',') } : {}),
      runId,
    }
  }

  /** Read effective enabled state from the latest status-change audit, else config. */
  private async isSourceEnabled(source: SourceConfig): Promise<boolean> {
    const records = await this.deps.persistence.listAuditRecords(STATUS_CHANGED_ACTION)
    for (let index = records.length - 1; index >= 0; index -= 1) {
      const record = records[index]
      const after = recordOrNull(record?.afterState)
      if (!record || !after || after.sourceId !== source.sourceId) continue
      if (typeof after.enabled === 'boolean') return after.enabled
    }
    return source.enabled
  }

  /** Read the latest health observation for a source. */
  private async readHealth(sourceId: string): Promise<SourceHealth | null> {
    const records = await this.deps.persistence.listAuditRecords(HEALTH_ACTION)
    for (let index = records.length - 1; index >= 0; index -= 1) {
      const record = records[index]
      const after = recordOrNull(record?.afterState)
      if (!record || !after || after.sourceId !== sourceId) continue
      const status = after.status
      const lastCheckedAt = after.lastCheckedAt
      if ((status === 'UNKNOWN' || status === 'HEALTHY' || status === 'DEGRADED' || status === 'UNHEALTHY')
        && (lastCheckedAt === null || typeof lastCheckedAt === 'string')) {
        return {
          status,
          lastCheckedAt,
          ...(typeof after.lastErrorCode === 'string' ? { lastErrorCode: after.lastErrorCode } : {}),
          ...(typeof after.message === 'string' ? { message: after.message } : {}),
        }
      }
    }
    return null
  }

  /** Read the latest committed checkpoint, falling back to config. */
  private async readCheckpoint(source: SourceConfig, mapping: SourceMappingManifest): Promise<CollectionCursor | null> {
    const records = await this.deps.persistence.listAuditRecords(CHECKPOINT_ACTION)
    for (let index = records.length - 1; index >= 0; index -= 1) {
      const record = records[index]
      const after = recordOrNull(record?.afterState)
      if (!record || !after || after.sourceId !== source.sourceId || after.table !== mapping.table) continue
      const cursor = cursorFromAfterState(after)
      if (cursor !== null) return cursor
    }
    if (source.checkpoint && source.checkpoint.watermarkValue !== null) {
      return {
        watermarkValue: source.checkpoint.watermarkValue,
        primaryKeyValues: source.checkpoint.primaryKeyValue ?? [],
      }
    }
    if (mapping.watermark.initialValue !== null) {
      return { watermarkValue: mapping.watermark.initialValue, primaryKeyValues: [] }
    }
    return null
  }

  /** Toggle source enabled state and record an audit entry. */
  private async setSourceEnabled(sourceId: string, enabled: boolean, actor: string): Promise<void> {
    const config = await this.deps.businessConfig.loadAndValidate()
    const source = config.sources.find(candidate => candidate.sourceId === sourceId)
    if (!source) throw new RiskMonitorCollectionError(`Unknown source ${sourceId}`, 'SOURCE_NOT_FOUND')
    const before = await this.isSourceEnabled(source)
    const at = this.deps.clock.now()
    const auditId = this.deps.idGenerator.nextId('audit')
    const record = buildAuditRecord({
      auditId,
      actorType: 'ADMIN',
      actorId: actor,
      action: STATUS_CHANGED_ACTION,
      objectRefs: [{ type: 'source', id: sourceId }],
      paramsHash: sha256Hex(canonicalizeJson({ action: STATUS_CHANGED_ACTION, sourceId, enabled, actor })),
      resultStatus: 'SUCCESS',
      at,
      traceId: auditId,
      requestId: auditId,
      configSnapshotId: source.configSnapshotId ?? null,
      beforeState: { sourceId, enabled: before },
      afterState: { sourceId, enabled, actor },
    })
    try {
      await this.deps.persistence.runWriteTransaction((tx) => {
        tx.insertAuditRecord(record)
      })
    } catch (error) {
      throw new RiskMonitorCollectionError('Source status change could not be persisted', 'PERSISTENCE_FAILED', { cause: error })
    }
  }

  /** Build one audit record for a collection action. */
  private auditRecord(input: {
    readonly action: string
    readonly sourceId: string
    readonly resultStatus: AuditRecord['resultStatus']
    readonly at: string
    readonly runId: string
    readonly beforeState: Record<string, unknown> | null
    readonly afterState: Record<string, unknown> | null
    readonly configSnapshotId: string | null
  }): AuditRecord {
    const auditId = this.deps.idGenerator.nextId('audit')
    return buildAuditRecord({
      auditId,
      actorType: 'SYSTEM',
      actorId: AUDIT_ACTOR,
      action: input.action,
      objectRefs: [{ type: 'source', id: input.sourceId }],
      paramsHash: sha256Hex(canonicalizeJson({
        action: input.action,
        sourceId: input.sourceId,
        beforeState: input.beforeState,
        afterState: input.afterState,
      })),
      resultStatus: input.resultStatus,
      at: input.at,
      traceId: input.runId,
      requestId: input.runId,
      configSnapshotId: input.configSnapshotId,
      beforeState: input.beforeState,
      afterState: input.afterState,
    })
  }

  /** Persist one audit record in its own transaction. */
  private async appendAudit(record: AuditRecord): Promise<void> {
    try {
      await this.deps.persistence.runWriteTransaction((tx) => {
        tx.insertAuditRecord(record)
      })
    } catch (error) {
      throw new RiskMonitorCollectionError('Collection audit could not be persisted', 'PERSISTENCE_FAILED', { cause: error })
    }
  }

  /** Write a failed collection audit and unhealthy health record. */
  private async recordFailure(source: SourceConfig, runId: string, code: string, message: string): Promise<void> {
    const at = this.deps.clock.now()
    try {
      await this.deps.persistence.runWriteTransaction((tx) => {
        tx.insertAuditRecord(this.auditRecord({
          action: 'collection.failed',
          sourceId: source.sourceId,
          resultStatus: 'FAILED',
          at,
          runId,
          beforeState: null,
          afterState: { sourceId: source.sourceId, errorCode: code, runId },
          configSnapshotId: source.configSnapshotId ?? null,
        }))
        tx.insertAuditRecord(this.auditRecord({
          action: HEALTH_ACTION,
          sourceId: source.sourceId,
          resultStatus: 'SUCCESS',
          at,
          runId,
          beforeState: null,
          afterState: { sourceId: source.sourceId, status: 'UNHEALTHY', lastCheckedAt: at, lastErrorCode: code, message },
          configSnapshotId: source.configSnapshotId ?? null,
        }))
      })
    } catch (error) {
      void error
      this.deps.logger?.error('Failed to persist collection failure audit', { sourceId: source.sourceId, runId, errorCode: code })
    }
  }

  /** Write a rejected collection audit without changing health. */
  private async writeFailureAudit(source: SourceConfig, runId: string, at: string, code: string, message: string, resultStatus: AuditRecord['resultStatus']): Promise<void> {
    try {
      await this.appendAudit(this.auditRecord({
        action: 'collection.failed',
        sourceId: source.sourceId,
        resultStatus,
        at,
        runId,
        beforeState: null,
        afterState: { sourceId: source.sourceId, errorCode: code, message, runId },
        configSnapshotId: source.configSnapshotId ?? null,
      }))
    } catch (error) {
      void error
      this.deps.logger?.error('Failed to persist rejected collection audit', { sourceId: source.sourceId, runId, errorCode: code })
    }
  }

  /** Map a client error to a secret-free collection error. */
  private mapClientError(error: unknown, fallback: 'DATA_SOURCE_UNAVAILABLE'): RiskMonitorCollectionError {
    if (error instanceof MySqlClientError) {
      switch (error.code) {
        case 'QUERY_TIMEOUT': return new RiskMonitorCollectionError('Source query timed out', 'QUERY_TIMEOUT', { cause: error })
        case 'QUERY_REJECTED': return new RiskMonitorCollectionError('Source query was rejected', 'QUERY_REJECTED', { cause: error })
        case 'READ_ONLY_REQUIRED': return new RiskMonitorCollectionError('Source connection is not read-only', 'READ_ONLY_REQUIRED', { cause: error })
        case 'AUTHENTICATION_FAILED': return new RiskMonitorCollectionError('Source authentication failed', 'DATA_SOURCE_UNAVAILABLE', { cause: error })
        case 'DATA_SOURCE_UNAVAILABLE': return new RiskMonitorCollectionError('Source is unavailable', 'DATA_SOURCE_UNAVAILABLE', { cause: error })
        default: return new RiskMonitorCollectionError('Source query failed', fallback, { cause: error })
      }
    }
    return new RiskMonitorCollectionError(fallback === 'DATA_SOURCE_UNAVAILABLE' ? 'Source is unavailable' : 'Source query failed', fallback, { cause: error })
  }
}

/** Serialize a cursor for audit beforeState. */
function checkpointStateOf(cursor: CollectionCursor, mapping: SourceMappingManifest): Record<string, unknown> {
  return {
    column: mapping.watermark.column,
    type: mapping.watermark.type,
    value: cursor.watermarkValue,
    primaryKey: [...cursor.primaryKeyValues],
  }
}
