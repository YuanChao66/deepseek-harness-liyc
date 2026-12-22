/**
 * Event lifecycle orchestration over the authoritative persistence port:
 * ingest, idempotent dedup, source-version superseding, late-data decisions and
 * recalculation versioning, quarantine resolution, and event/lifecycle reads.
 */
import { createHash } from 'node:crypto'
import {
  CONTRACT_SCHEMA_VERSION,
  EVENT_TRANSITIONS,
  applyTransition,
  canonicalizeJson,
  eventSchema,
  windowSchema,
  type AuditRecord,
  type DataQuality,
  type EventLifecycle,
  type EventLifecycleStatus,
  type EventTransitionEvent,
  type EventType,
  type LateDataConfig,
  type RiskMonitorEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { RiskMonitorEventError } from './errors.ts'
import {
  EVENT_LATE_DATA_RECALCULATION_TAG,
  applyEventLifecycleEvents,
  assessLateData,
  businessWindowFor,
  createDataQuality,
  parseDurationMs,
} from './events.ts'
import type { PersistencePort } from './persistence.ts'

/** Input for building the initial lifecycle record of an event. */
export interface CreateEventLifecycleOptions {
  /** Lifecycle start time; defaults to the event ingestion time. */
  readonly startedAt?: string | undefined
  /** Initial lifecycle status; defaults to RECEIVED. */
  readonly status?: EventLifecycleStatus | undefined
  /** Optional reason for the initial status. */
  readonly reason?: string | null | undefined
  /** Attempt number; defaults to 1. */
  readonly attempt?: number | undefined
  /** Optional config snapshot identifier. */
  readonly configSnapshotId?: string | null | undefined
  /** Optional source-version map. */
  readonly sourceVersions?: Readonly<Record<string, string>> | undefined
  /** Optional data quality snapshot. */
  readonly dataQuality?: DataQuality | undefined
}

/** Alert emitted when late data is dropped beyond the threshold. */
export interface LateDataAlert {
  /** Alert type discriminator. */
  readonly type: 'LATE_DATA_DROPPED'
  /** Alert severity. */
  readonly severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
  /** Dropped event identifier. */
  readonly eventId: string
  /** Source identifier. */
  readonly sourceId: string
  /** Business event time in UTC. */
  readonly eventTime: string
  /** Ingestion time in UTC. */
  readonly ingestedAt: string
  /** Lateness in milliseconds. */
  readonly latenessMs: number
  /** Configured threshold in milliseconds. */
  readonly thresholdMs: number
  /** Human-readable alert message. */
  readonly message: string
}

/** Sink notified about dropped late data. */
export interface LateDataAlertSink {
  /**
   * Notify about one dropped late event.
   * @param alert - alert payload.
   * @returns completion when the alert is delivered or recorded.
   */
  alert(alert: LateDataAlert): void | Promise<void>
}

/** Versioned recalculation request recorded for late data within threshold. */
export interface LateDataRecalculation {
  /** Event that triggered the recalculation. */
  readonly eventId: string
  /** Source identifier. */
  readonly sourceId: string
  /** Event type. */
  readonly eventType: EventType
  /** Historical window to recalculate. */
  readonly window: { readonly start: string; readonly end: string }
  /** Sequential calculation version for the window. */
  readonly version: number
  /** Lateness in milliseconds. */
  readonly latenessMs: number
  /** Configured threshold in milliseconds. */
  readonly thresholdMs: number
  /** Number of historical versions retained alongside the current version. */
  readonly recalcVersionRetention: number
  /** Versions retained under the configured retention limit. */
  readonly retainedVersions: readonly number[]
}

/** Input for ingesting one standardized event. */
export interface EventIngestInput {
  /** Standardized event candidate. */
  readonly event: RiskMonitorEvent
  /** Actor recorded in audit records. */
  readonly actor?: string | undefined
  /** Lifecycle start time; defaults to the service clock. */
  readonly startedAt?: string | undefined
  /** Late-data policy override for this ingest. */
  readonly lateData?: LateDataConfig | undefined
  /** Explicit recalculation window override for late data. */
  readonly recalculationWindow?: { readonly start: string; readonly end: string } | undefined
}

/** Outcome of an ingest attempt. */
export type EventIngestOutcome = 'STORED' | 'DUPLICATE' | 'QUARANTINED' | 'REJECTED' | 'DROPPED'

/** Result of ingesting one event. */
export interface EventIngestResult {
  /** Ingest outcome. */
  readonly outcome: EventIngestOutcome
  /** Persisted or existing event. */
  readonly event: RiskMonitorEvent
  /** Current lifecycle record for the event. */
  readonly lifecycle: EventLifecycle
  /** Existing event id when the ingest was an idempotent duplicate. */
  readonly duplicateOf?: string
  /** Event id superseded by this event, when a new source version replaced one. */
  readonly supersededEventId?: string
  /** Recalculation request recorded for late data within threshold. */
  readonly recalculation?: LateDataRecalculation
  /** Alert emitted for late data dropped beyond threshold. */
  readonly alert?: LateDataAlert
}

/** Options for the event lifecycle service. */
export interface EventLifecycleServiceOptions {
  /** Clock returning UTC ISO timestamps; defaults to the system clock. */
  readonly now?: (() => string) | undefined
  /** Default late-data policy. */
  readonly lateData?: LateDataConfig | undefined
  /** Business schedule used to derive recalculation windows. */
  readonly businessSchedule?: { readonly timezone: string; readonly window: string } | undefined
  /** Sink notified when late data is dropped. */
  readonly alertSink?: LateDataAlertSink | undefined
}

/** Options for resolving a quarantined event. */
export interface ResolveQuarantineOptions {
  /** Resolution time; defaults to the service clock. */
  readonly at?: string | undefined
  /** Reason recorded for the resolution. */
  readonly reason?: string | undefined
  /** Actor recorded in audit records. */
  readonly actor?: string | undefined
}

/** Result of resolving a quarantined event. */
export interface EventResolutionResult {
  /** Updated event. */
  readonly event: RiskMonitorEvent
  /** Updated lifecycle record. */
  readonly lifecycle: EventLifecycle
}

/** Compute a SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Build a system audit record for an event pipeline action. */
function eventAuditRecord(input: {
  readonly auditId: string
  readonly action: string
  readonly eventId: string
  readonly at: string
  readonly actor?: string | undefined
  readonly beforeState?: Record<string, unknown> | null | undefined
  readonly afterState?: Record<string, unknown> | null | undefined
  readonly configSnapshotId?: string | null | undefined
}): AuditRecord {
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: input.at,
    updatedAt: input.at,
    piiLevel: 'NONE',
    auditRef: input.auditId,
    auditId: input.auditId,
    actorType: 'SYSTEM',
    actorId: input.actor ?? 'risk-monitor-event-pipeline',
    action: input.action,
    objectRefs: [{ type: 'event', id: input.eventId }],
    paramsHash: sha256Hex(canonicalizeJson({ action: input.action, eventId: input.eventId, afterState: input.afterState ?? null })),
    resultStatus: 'SUCCESS',
    beforeState: input.beforeState ?? null,
    afterState: input.afterState ?? null,
    at: input.at,
    traceId: input.auditId,
    requestId: input.auditId,
    configSnapshotId: input.configSnapshotId ?? null,
  }
}

/** Logical source identity of an event, ignoring source version. */
function logicalSourceKey(event: RiskMonitorEvent): string {
  return canonicalizeJson({
    sourceId: event.sourceId,
    table: event.sourceReference.table ?? event.sourceReference.logSourceId ?? '',
    primaryKey: event.sourceReference.primaryKey ?? [],
  })
}

/** Source version of an event. */
function sourceVersionOf(event: RiskMonitorEvent): string {
  return event.sourceVersion ?? event.sourceReference.sourceVersion ?? ''
}

/**
 * Build the initial lifecycle record for an event.
 * @param event - event whose lifecycle is created.
 * @param options - start time, status, attempt, and optional metadata.
 * @returns lifecycle record ready for persistence.
 */
export function createEventLifecycle(event: RiskMonitorEvent, options: CreateEventLifecycleOptions = {}): EventLifecycle {
  const startedAt = options.startedAt ?? event.ingestedAt
  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: startedAt,
    updatedAt: startedAt,
    piiLevel: 'NONE',
    auditRef: event.lifecycleRef,
    eventId: event.eventId,
    status: options.status ?? 'RECEIVED',
    reason: options.reason ?? null,
    attempt: options.attempt ?? 1,
    startedAt,
    finishedAt: null,
    nextRetryAt: null,
    lastError: null,
    ...(options.configSnapshotId !== undefined ? { configSnapshotId: options.configSnapshotId } : {}),
    ...(options.sourceVersions !== undefined ? { sourceVersions: { ...options.sourceVersions } } : {}),
    ...(options.dataQuality !== undefined ? { dataQuality: options.dataQuality } : {}),
  }
}

/**
 * Orchestrate event ingestion, dedup, superseding, late-data handling, and
 * quarantine resolution against the authoritative persistence port.
 */
export class EventLifecycleService {
  private readonly persistence: PersistencePort
  private readonly now: () => string
  private readonly lateData: LateDataConfig | undefined
  private readonly businessSchedule: { readonly timezone: string; readonly window: string } | undefined
  private readonly alertSink: LateDataAlertSink | undefined

  /**
   * Create the service.
   * @param persistence - authoritative persistence port.
   * @param options - clock, late-data policy, business schedule, and alert sink.
   */
  constructor(persistence: PersistencePort, options: EventLifecycleServiceOptions = {}) {
    this.persistence = persistence
    this.now = options.now ?? (() => new Date().toISOString())
    this.lateData = options.lateData
    this.businessSchedule = options.businessSchedule
    this.alertSink = options.alertSink
  }

  /**
   * Read an event by id.
   * @param eventId - event identifier.
   * @returns stored event or null.
   */
  async getEvent(eventId: string): Promise<RiskMonitorEvent | null> {
    return this.persistence.getEvent(eventId)
  }

  /**
   * List events of one source in event-time order.
   * @param sourceId - source identifier.
   * @returns stored events.
   */
  async listEventsBySource(sourceId: string): Promise<RiskMonitorEvent[]> {
    return this.persistence.listEventsBySource(sourceId)
  }

  /**
   * List lifecycle records of one event.
   * @param eventId - event identifier.
   * @returns lifecycle records in start order.
   */
  async listEventLifecycles(eventId: string): Promise<EventLifecycle[]> {
    return this.persistence.listEventLifecycles(eventId)
  }

  /**
   * Ingest one standardized event through the lifecycle pipeline. Exact
   * idempotent replays return the existing event without a new row; a changed
   * source version supersedes the existing accepted version; late data within
   * threshold records a sequential recalculation version; late data beyond
   * threshold is dropped with an alert and audit record.
   * @param input - event candidate and ingest options.
   * @returns ingest outcome with event, lifecycle, and late-data details.
   */
  async ingestEvent(input: EventIngestInput): Promise<EventIngestResult> {
    const parsed = eventSchema.safeParse(input.event)
    if (!parsed.success) {
      const detail = parsed.error.issues.map(issue => `${issue.path.join('.') || '$'}: ${issue.message}`).join('; ')
      throw new RiskMonitorEventError(`Invalid Event record: ${detail}`, 'RISK_MONITOR_EVENT_INVALID')
    }
    const event = parsed.data
    const startedAt = input.startedAt ?? this.now()
    const lateData = input.lateData ?? this.lateData
    return this.persistence.runWriteTransaction(async (tx) => {
      const existingByHash = tx.getEventByIdempotencyKeyHash(event.idempotencyKeyHash)
      if (existingByHash !== null) {
        if (existingByHash.payloadHash === event.payloadHash && existingByHash.eventType === event.eventType) {
          const lifecycle = tx.getEventLifecycle(existingByHash.lifecycleRef) ?? createEventLifecycle(existingByHash, { startedAt })
          return { outcome: 'DUPLICATE', event: existingByHash, lifecycle, duplicateOf: existingByHash.eventId }
        }
        throw new RiskMonitorEventError(
          `Idempotency hash ${event.idempotencyKeyHash} is already bound to event ${existingByHash.eventId}`,
          'RISK_MONITOR_IDEMPOTENCY_CONFLICT',
        )
      }
      const logicalKey = logicalSourceKey(event)
      const sameLogical = tx.listEventsBySource(event.sourceId).filter(candidate => logicalSourceKey(candidate) === logicalKey)
      for (const candidate of sameLogical) {
        if (sourceVersionOf(candidate) === sourceVersionOf(event)) {
          if (candidate.payloadHash === event.payloadHash && candidate.eventType === event.eventType) {
            const lifecycle = tx.getEventLifecycle(candidate.lifecycleRef) ?? createEventLifecycle(candidate, { startedAt })
            return { outcome: 'DUPLICATE', event: candidate, lifecycle, duplicateOf: candidate.eventId }
          }
          throw new RiskMonitorEventError(
            `Source version ${sourceVersionOf(event)} of ${logicalKey} already exists with different payload`,
            'RISK_MONITOR_IDEMPOTENCY_CONFLICT',
          )
        }
      }
      let lifecycle = createEventLifecycle(event, { startedAt })
      if (event.status === 'REJECTED') {
        lifecycle = applyEventLifecycleEvents(lifecycle, ['PARSED', 'VALIDATED', 'FAIL'], startedAt, {
          reason: event.statusReason ?? 'EVENT_REJECTED',
          lastError: { reason: event.statusReason ?? 'EVENT_REJECTED' },
        })
        tx.putEvent(event)
        tx.putEventLifecycle(lifecycle)
        tx.insertAuditRecord(eventAuditRecord({
          auditId: `audit-${event.eventId}-rejected`,
          action: 'event.rejected',
          eventId: event.eventId,
          at: startedAt,
          actor: input.actor,
          afterState: { status: event.status, statusReason: event.statusReason, lifecycleStatus: lifecycle.status },
          configSnapshotId: event.configSnapshotId ?? null,
        }))
        return { outcome: 'REJECTED', event, lifecycle }
      }
      if (event.status === 'QUARANTINED') {
        lifecycle = applyEventLifecycleEvents(lifecycle, ['PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'FAIL'], startedAt, {
          reason: event.statusReason ?? 'EVENT_QUARANTINED',
          lastError: { reason: event.statusReason ?? 'EVENT_QUARANTINED' },
        })
        tx.putEvent(event)
        tx.putEventLifecycle(lifecycle)
        tx.insertAuditRecord(eventAuditRecord({
          auditId: `audit-${event.eventId}-quarantined`,
          action: 'event.quarantined',
          eventId: event.eventId,
          at: startedAt,
          actor: input.actor,
          afterState: { status: event.status, statusReason: event.statusReason, lifecycleStatus: lifecycle.status },
          configSnapshotId: event.configSnapshotId ?? null,
        }))
        return { outcome: 'QUARANTINED', event, lifecycle }
      }
      if (event.status === 'DUPLICATE') {
        lifecycle = applyEventLifecycleEvents(lifecycle, ['PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'DROP'], startedAt, {
          reason: 'DUPLICATE',
        })
        tx.putEvent(event)
        tx.putEventLifecycle(lifecycle)
        tx.insertAuditRecord(eventAuditRecord({
          auditId: `audit-${event.eventId}-duplicate`,
          action: 'event.duplicate',
          eventId: event.eventId,
          at: startedAt,
          actor: input.actor,
          afterState: { status: event.status, lifecycleStatus: lifecycle.status },
          configSnapshotId: event.configSnapshotId ?? null,
        }))
        return { outcome: 'DUPLICATE', event, lifecycle }
      }
      if (event.status !== 'ACCEPTED') {
        throw new RiskMonitorEventError(
          `Event ${event.eventId} cannot start ingestion with status ${event.status}`,
          'RISK_MONITOR_EVENT_TRANSITION',
        )
      }
      let currentEvent = event
      let recalculation: LateDataRecalculation | undefined
      let alert: LateDataAlert | undefined
      if (lateData !== undefined) {
        const thresholdMs = parseDurationMs(lateData.threshold)
        const assessment = assessLateData({ eventTime: event.eventTime, ingestedAt: event.ingestedAt, thresholdMs })
        if (assessment.decision === 'DROP') {
          const dropped = eventSchema.parse({ ...event, status: 'REJECTED', statusReason: 'LATE_DATA_BEYOND_THRESHOLD' })
          lifecycle = applyEventLifecycleEvents(lifecycle, ['PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'DROP'], startedAt, {
            reason: 'LATE_DATA_BEYOND_THRESHOLD',
          })
          alert = {
            type: 'LATE_DATA_DROPPED',
            severity: 'MEDIUM',
            eventId: dropped.eventId,
            sourceId: dropped.sourceId,
            eventTime: dropped.eventTime,
            ingestedAt: dropped.ingestedAt,
            latenessMs: assessment.latenessMs,
            thresholdMs,
            message: `Late event ${dropped.eventId} exceeded the ${thresholdMs}ms threshold by ${assessment.latenessMs - thresholdMs}ms`,
          }
          tx.putEvent(dropped)
          tx.putEventLifecycle(lifecycle)
          tx.insertAuditRecord(eventAuditRecord({
            auditId: `audit-${dropped.eventId}-late-dropped`,
            action: 'event.late_data.dropped',
            eventId: dropped.eventId,
            at: startedAt,
            actor: input.actor,
            beforeState: { status: event.status },
            afterState: { ...alert },
            configSnapshotId: dropped.configSnapshotId ?? null,
          }))
          if (this.alertSink !== undefined) await this.alertSink.alert(alert)
          return { outcome: 'DROPPED', event: dropped, lifecycle, alert }
        }
        if (assessment.decision === 'RECALCULATE') {
          const window = this.resolveRecalculationWindow(input, event)
          const prior = tx.listAuditRecords('event.late_data.recalculation').filter((record) => {
            const state = record.afterState
            if (state === null || state === undefined) return false
            const stateWindow = state.window
            if (typeof stateWindow !== 'object' || stateWindow === null) return false
            const bounds = stateWindow as Readonly<Record<string, unknown>>
            return state.sourceId === event.sourceId && bounds.start === window.start && bounds.end === window.end
          })
          const version = prior.length + 1
          const retention = lateData.recalcVersionRetention ?? 2
          const retainedVersions: number[] = []
          for (let candidate = Math.max(1, version - retention); candidate <= version; candidate += 1) retainedVersions.push(candidate)
          recalculation = {
            eventId: event.eventId,
            sourceId: event.sourceId,
            eventType: event.eventType,
            window,
            version,
            latenessMs: assessment.latenessMs,
            thresholdMs,
            recalcVersionRetention: retention,
            retainedVersions,
          }
          const tags = currentEvent.tags ?? []
          if (!tags.includes(EVENT_LATE_DATA_RECALCULATION_TAG)) {
            currentEvent = eventSchema.parse({ ...currentEvent, tags: [...tags, EVENT_LATE_DATA_RECALCULATION_TAG] })
          }
          tx.insertAuditRecord(eventAuditRecord({
            auditId: `audit-${event.eventId}-recalc-${version}`,
            action: 'event.late_data.recalculation',
            eventId: event.eventId,
            at: startedAt,
            actor: input.actor,
            afterState: { ...recalculation },
            configSnapshotId: currentEvent.configSnapshotId ?? null,
          }))
        }
      }
      const currentVersion = sourceVersionOf(currentEvent)
      const supersedeCandidates = tx.listEventsBySource(currentEvent.sourceId)
        .filter(candidate => candidate.eventId !== currentEvent.eventId
          && candidate.status === 'ACCEPTED'
          && logicalSourceKey(candidate) === logicalKey
          && sourceVersionOf(candidate) !== currentVersion)
        .sort((left, right) => left.ingestedAt.localeCompare(right.ingestedAt) || left.eventId.localeCompare(right.eventId))
      let supersededEventId: string | undefined
      for (const old of supersedeCandidates) {
        const transition = applyTransition(EVENT_TRANSITIONS, old.status, 'SUPERSEDE')
        if (!transition.ok) {
          throw new RiskMonitorEventError(transition.message, 'RISK_MONITOR_EVENT_TRANSITION')
        }
        const superseded = eventSchema.parse({
          ...old,
          status: transition.to,
          statusReason: `SUPERSEDED_BY:${currentEvent.eventId}`,
          supersededByEventId: currentEvent.eventId,
        })
        tx.putEvent(superseded)
        supersededEventId = old.eventId
      }
      if (supersededEventId !== undefined) {
        currentEvent = eventSchema.parse({ ...currentEvent, supersedesEventId: supersededEventId })
      }
      lifecycle = applyEventLifecycleEvents(lifecycle, ['PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'STORED'], startedAt, {
        reason: recalculation !== undefined ? 'LATE_DATA_RECALCULATION' : null,
      })
      tx.putEvent(currentEvent)
      tx.putEventLifecycle(lifecycle)
      tx.insertAuditRecord(eventAuditRecord({
        auditId: `audit-${currentEvent.eventId}-stored`,
        action: 'event.stored',
        eventId: currentEvent.eventId,
        at: startedAt,
        actor: input.actor,
        afterState: {
          status: currentEvent.status,
          sourceId: currentEvent.sourceId,
          eventType: currentEvent.eventType,
          eventTime: currentEvent.eventTime,
          ingestedAt: currentEvent.ingestedAt,
          idempotencyKeyHash: currentEvent.idempotencyKeyHash,
          supersedesEventId: currentEvent.supersedesEventId ?? null,
          recalculationVersion: recalculation?.version ?? null,
        },
        configSnapshotId: currentEvent.configSnapshotId ?? null,
      }))
      return {
        outcome: 'STORED',
        event: currentEvent,
        lifecycle,
        ...(supersededEventId !== undefined ? { supersededEventId } : {}),
        ...(recalculation !== undefined ? { recalculation } : {}),
      }
    })
  }

  /**
   * Resolve a quarantined event by accepting it into the stored pipeline or
   * rejecting it. Accepting retries the lifecycle from FAILED to STORED;
   * rejecting drops the lifecycle. Any other status or decision is rejected.
   * @param eventId - quarantined event identifier.
   * @param decision - ACCEPT or REJECT.
   * @param options - resolution time, reason, and actor.
   * @returns resolved event and lifecycle.
   */
  async resolveQuarantinedEvent(
    eventId: string,
    decision: 'ACCEPT' | 'REJECT',
    options: ResolveQuarantineOptions = {},
  ): Promise<EventResolutionResult> {
    const at = options.at ?? this.now()
    return this.persistence.runWriteTransaction((tx) => {
      const event = tx.getEvent(eventId)
      if (event === null) {
        throw new RiskMonitorEventError(`Event ${eventId} was not found`, 'RISK_MONITOR_EVENT_NOT_FOUND')
      }
      if (event.status !== 'QUARANTINED') {
        throw new RiskMonitorEventError(`Event ${eventId} is ${event.status}, not QUARANTINED`, 'RISK_MONITOR_EVENT_TRANSITION')
      }
      const eventTransition: EventTransitionEvent = decision === 'ACCEPT' ? 'ACCEPT' : 'REJECT'
      const transition = applyTransition(EVENT_TRANSITIONS, event.status, eventTransition)
      if (!transition.ok) {
        throw new RiskMonitorEventError(transition.message, 'RISK_MONITOR_EVENT_TRANSITION')
      }
      const resolved = eventSchema.parse({
        ...event,
        status: transition.to,
        statusReason: options.reason ?? (decision === 'ACCEPT' ? null : 'MANUAL_REJECTED'),
      })
      let lifecycle = tx.getEventLifecycle(event.lifecycleRef) ?? createEventLifecycle(event, { startedAt: at })
      if (decision === 'ACCEPT') {
        if (lifecycle.status === 'FAILED') {
          lifecycle = applyEventLifecycleEvents(lifecycle, ['RETRY'], at, {
            attempt: lifecycle.attempt + 1,
            reason: options.reason ?? null,
          })
          lifecycle = { ...lifecycle, startedAt: at, finishedAt: null }
        } else if (lifecycle.status !== 'RECEIVED') {
          throw new RiskMonitorEventError(`Lifecycle ${lifecycle.status} cannot accept a quarantined event`, 'RISK_MONITOR_EVENT_TRANSITION')
        }
        lifecycle = applyEventLifecycleEvents(lifecycle, ['PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'STORED'], at, {
          reason: options.reason ?? null,
        })
      } else {
        lifecycle = applyEventLifecycleEvents(lifecycle, ['DROP'], at, { reason: options.reason ?? 'MANUAL_REJECTED' })
      }
      tx.putEvent(resolved)
      tx.putEventLifecycle(lifecycle)
      tx.insertAuditRecord(eventAuditRecord({
        auditId: `audit-${eventId}-quarantine-${decision.toLowerCase()}`,
        action: decision === 'ACCEPT' ? 'event.quarantine.accepted' : 'event.quarantine.rejected',
        eventId,
        at,
        actor: options.actor,
        beforeState: { status: event.status },
        afterState: { status: resolved.status, statusReason: resolved.statusReason, lifecycleStatus: lifecycle.status },
        configSnapshotId: event.configSnapshotId ?? null,
      }))
      return { event: resolved, lifecycle }
    })
  }

  /** Derive the recalculation window for a late event. */
  private resolveRecalculationWindow(input: EventIngestInput, event: RiskMonitorEvent): { start: string; end: string } {
    if (input.recalculationWindow !== undefined) {
      if (!windowSchema.safeParse(input.recalculationWindow).success) {
        throw new RiskMonitorEventError('Invalid recalculation window', 'RISK_MONITOR_EVENT_INVALID')
      }
      return { start: input.recalculationWindow.start, end: input.recalculationWindow.end }
    }
    if (event.eventType === 'SYSTEM_METRIC') {
      const payload = event.payload
      const window = payload.window
      if (windowSchema.safeParse(window).success) return { start: window.start, end: window.end }
    }
    if (this.businessSchedule === undefined) {
      throw new RiskMonitorEventError(
        'Late-data recalculation requires a recalculation window or business schedule',
        'RISK_MONITOR_EVENT_INVALID',
      )
    }
    return businessWindowFor(event.eventTime, this.businessSchedule.timezone, parseDurationMs(this.businessSchedule.window))
  }
}

/** Re-export data-quality construction for lifecycle callers. */
export { createDataQuality }
