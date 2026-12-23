/**
 * Read-only risk query service: bounded filters over risk events, risk cycles,
 * attack events, and evidence references, whitelist sorting, keyset cursor
 * pagination, evidence summary redaction, and audit. Queries never advance
 * risk, cycle, evidence, outbox, or task state.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { assertNever } from '@deepseek-ai/dsh-util-values'
import {
  canonicalizeJson,
  queryRisksInputSchema,
  queryRisksOutputSchema,
  type AttackEvent,
  type AuditRecord,
  type BusinessConfig,
  type Evidence,
  type QueryRisksInput,
  type QueryRisksOutput,
  type RiskCycle,
  type RiskEvent,
  type Severity,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { redactApplicationLogMessage, redactGenericSensitiveValues } from './application-log.ts'
import type { BusinessConfigPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'

const AUDIT_ACTION = 'risk.query'
const EVIDENCE_SUMMARY_MAX_CHARS = 512
const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
}

type QuerySort = QueryRisksInput['sort']
type QueryOutputItem = QueryRisksOutput['items'][number]
type EvidenceSummaryItem = NonNullable<QueryRisksOutput['evidenceSummaries']>[number]
type RedactionLevel = QueryRisksOutput['redactionLevel']

/** Narrow persistence surface used by risk queries. */
export interface RiskQueryPersistence {
  /** Run one read callback against a pinned snapshot of risk data. */
  runReadSnapshot<T>(action: (reader: {
    listAllRiskEvents(): RiskEvent[]
    listAllRiskCycles(): RiskCycle[]
    listAllAttackEvents(): AttackEvent[]
    listAllEvidence(): Evidence[]
  }) => T | Promise<T>): Promise<T>
  /** Run one write transaction exposing audit insertion. */
  runWriteTransaction<T>(action: (tx: { insertAuditRecord(record: AuditRecord): void }) => T | Promise<T>): Promise<T>
}

/** Dependencies of the risk query service. */
export interface RiskQueryServiceDeps {
  /** Persistence used to read risk data and append query audit records. */
  readonly persistence: RiskQueryPersistence
  /** Business configuration loader. */
  readonly businessConfig: BusinessConfigPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Optional structured logger. */
  readonly logger?: LoggerPort | undefined
}

/** Tool invocation context recorded in query audit. */
export interface RiskQueryContext {
  /** Agent session identifier. */
  readonly sessionId: string
  /** Request identifier. */
  readonly requestId: string
  /** Trace identifier. */
  readonly traceId: string
}

/** Opaque keyset pagination cursor payload. */
interface QueryCursorPayload {
  readonly v: 1
  readonly q: QueryRisksInput['queryType']
  readonly s: QuerySort
  readonly f: string
  readonly k: (string | number)[]
  readonly i: string
}

/** Normalized query row before filtering, sorting, and pagination. */
interface QueryRow {
  readonly id: string
  readonly createdAt: string
  readonly updatedAt: string
  readonly severityRank: number
  readonly severity: Severity | null
  readonly status: string | null
  readonly subjects: readonly { readonly subjectType: string; readonly subjectId: string }[]
  readonly time: string
  readonly item: QueryOutputItem
  readonly redaction: RedactionLevel
}

/** Snapshot data loaded for one query. */
interface RiskQueryData {
  readonly events: readonly RiskEvent[]
  readonly cycles: readonly RiskCycle[]
  readonly attackEvents: readonly AttackEvent[]
  readonly evidence: readonly Evidence[]
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Map a nullable severity to a sortable rank; null sorts lowest. */
function severityRankOf(severity: Severity | null): number {
  return severity === null ? -1 : SEVERITY_RANK[severity]
}

/** Encode a cursor as base64url JSON. */
function encodeCursor(cursor: QueryCursorPayload): string {
  return Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url')
}

/** Decode and validate a cursor against the current query scope and sort. */
function decodeCursor(
  raw: string,
  expected: { readonly queryType: QueryRisksInput['queryType']; readonly sort: QuerySort; readonly filterHash: string },
): { readonly k: (string | number)[]; readonly i: string } {
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'))
  } catch (error) {
    if (error instanceof SyntaxError) throw new HarnessError('Query cursor is invalid', 'CURSOR_INVALID')
    throw error
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new HarnessError('Query cursor is invalid', 'CURSOR_INVALID')
  }
  const record = parsed as Record<string, unknown>
  if (
    record.v !== 1 ||
    record.q !== expected.queryType ||
    record.s !== expected.sort ||
    record.f !== expected.filterHash
  ) {
    throw new HarnessError('Query cursor is invalid for this query', 'CURSOR_INVALID')
  }
  if (typeof record.i !== 'string' || record.i.length === 0 || !Array.isArray(record.k)) {
    throw new HarnessError('Query cursor is invalid for this query', 'CURSOR_INVALID')
  }
  const key = record.k as unknown[]
  if (!key.every(value => typeof value === 'string' || typeof value === 'number')) {
    throw new HarnessError('Query cursor is invalid for this query', 'CURSOR_INVALID')
  }
  const validKey = expected.sort === 'SEVERITY_DESC'
    ? key.length === 2 && typeof key[0] === 'number' && typeof key[1] === 'string'
    : key.length === 1 && typeof key[0] === 'string'
  if (!validKey) throw new HarnessError('Query cursor is invalid for this query', 'CURSOR_INVALID')
  return { k: key, i: record.i }
}

/** Compute the canonical filter signature stored in cursors and audit params. */
function filterHashOf(input: QueryRisksInput): string {
  return sha256Hex(canonicalizeJson({
    queryType: input.queryType,
    status: input.status ?? null,
    severity: input.severity ?? null,
    timeRange: input.timeRange ?? null,
    subjectType: input.subjectType ?? null,
    subjectId: input.subjectId ?? null,
    sort: input.sort,
  }))
}

/** Return the descending sort tuple for one row. */
function sortTuple(row: Pick<QueryRow, 'severityRank' | 'updatedAt' | 'createdAt'>, sort: QuerySort): (string | number)[] {
  if (sort === 'SEVERITY_DESC') return [row.severityRank, row.updatedAt]
  if (sort === 'CREATED_DESC') return [row.createdAt]
  return [row.updatedAt]
}

/** Compare two rows in descending tuple order with descending id tiebreak. */
function compareKeys(
  left: readonly (string | number)[],
  leftId: string,
  right: readonly (string | number)[],
  rightId: string,
): number {
  for (let index = 0; index < left.length; index += 1) {
    const a = left[index]
    const b = right[index]
    if (a === b) continue
    return a !== undefined && b !== undefined && a > b ? -1 : 1
  }
  if (leftId === rightId) return 0
  return leftId > rightId ? -1 : 1
}

/** Test one row against the query filters. */
function matchesFilters(
  row: QueryRow,
  input: QueryRisksInput,
  range: { readonly startMs: number; readonly endMs: number } | null,
): boolean {
  if (input.status !== undefined && (row.status === null || !input.status.includes(row.status))) return false
  if (input.severity !== undefined && (row.severity === null || !input.severity.includes(row.severity))) return false
  if (input.subjectType !== undefined || input.subjectId !== undefined) {
    const matched = row.subjects.some(subject =>
      (input.subjectType === undefined || subject.subjectType === input.subjectType) &&
      (input.subjectId === undefined || subject.subjectId === input.subjectId))
    if (!matched) return false
  }
  if (range !== null) {
    const time = Date.parse(row.time)
    if (time < range.startMs || time >= range.endMs) return false
  }
  return true
}

/** Return the newest stored cycle referenced by a risk event. */
function latestCycleOf(event: RiskEvent, cycles: ReadonlyMap<string, RiskCycle>): RiskCycle | undefined {
  for (let index = event.riskCycleIds.length - 1; index >= 0; index -= 1) {
    const cycleId = event.riskCycleIds[index]
    if (cycleId === undefined) continue
    const cycle = cycles.get(cycleId)
    if (cycle !== undefined) return cycle
  }
  return undefined
}

/** Build one row for a risk event. */
function riskEventRow(event: RiskEvent, cycles: ReadonlyMap<string, RiskCycle>): QueryRow {
  const activeCycle = event.activeRiskCycleId == null ? undefined : cycles.get(event.activeRiskCycleId)
  const cycle = activeCycle ?? latestCycleOf(event, cycles)
  const severity = event.currentSeverity ?? cycle?.severity ?? null
  return {
    id: event.riskEventId,
    createdAt: event.createdAt,
    updatedAt: event.updatedAt,
    severityRank: severityRankOf(severity),
    severity,
    status: cycle?.status ?? null,
    subjects: [{ subjectType: event.subjectType, subjectId: event.subjectId }],
    time: event.updatedAt,
    item: event,
    redaction: 'NONE',
  }
}

/** Build one row for a risk cycle. */
function riskCycleRow(cycle: RiskCycle, events: ReadonlyMap<string, RiskEvent>): QueryRow {
  const event = events.get(cycle.riskEventId)
  const severity = cycle.severity ?? null
  return {
    id: cycle.riskCycleId,
    createdAt: cycle.createdAt,
    updatedAt: cycle.updatedAt,
    severityRank: severityRankOf(severity),
    severity,
    status: cycle.status,
    subjects: event === undefined ? [] : [{ subjectType: event.subjectType, subjectId: event.subjectId }],
    time: cycle.updatedAt,
    item: cycle,
    redaction: 'NONE',
  }
}

/** Build one row for an attack event. */
function attackEventRow(attackEvent: AttackEvent, events: ReadonlyMap<string, RiskEvent>): QueryRow {
  const severity = attackEvent.severity ?? null
  const subjects: { subjectType: string; subjectId: string }[] = []
  for (const riskEventId of attackEvent.riskEventIds) {
    const event = events.get(riskEventId)
    if (event !== undefined) subjects.push({ subjectType: event.subjectType, subjectId: event.subjectId })
  }
  return {
    id: attackEvent.attackEventId,
    createdAt: attackEvent.createdAt,
    updatedAt: attackEvent.updatedAt,
    severityRank: severityRankOf(severity),
    severity,
    status: attackEvent.status,
    subjects,
    time: attackEvent.updatedAt,
    item: attackEvent,
    redaction: 'NONE',
  }
}

/** Build one row for an evidence reference without exposing its body. */
function evidenceRow(
  evidence: Evidence,
  config: BusinessConfig,
  events: ReadonlyMap<string, RiskEvent>,
  cycles: ReadonlyMap<string, RiskCycle>,
): QueryRow {
  const event = events.get(evidence.riskEventId)
  const cycle = cycles.get(evidence.riskCycleId)
  const severity = cycle?.severity ?? event?.currentSeverity ?? null
  const configured = redactApplicationLogMessage(evidence.summary, config.pii)
  const redacted = redactGenericSensitiveValues(configured)
  const summary = redacted.length > EVIDENCE_SUMMARY_MAX_CHARS
    ? redacted.slice(0, EVIDENCE_SUMMARY_MAX_CHARS)
    : redacted
  const piiTokenized = evidence.piiLevel === 'TOKENIZED'
  let redaction: RedactionLevel = 'NONE'
  if (piiTokenized) redaction = 'TOKENIZED'
  else if (evidence.piiLevel === 'MASKED' || redacted !== evidence.summary) redaction = 'PARTIAL'
  const item: EvidenceSummaryItem = {
    evidenceId: evidence.evidenceId,
    riskEventId: evidence.riskEventId,
    riskCycleId: evidence.riskCycleId,
    summary,
    severity,
    dataQuality: evidence.dataQuality,
    computedAt: evidence.computedAt,
    hash: evidence.contentHash,
    piiTokenized,
  }
  return {
    id: evidence.evidenceId,
    createdAt: evidence.createdAt,
    updatedAt: evidence.updatedAt,
    severityRank: severityRankOf(severity),
    severity,
    status: cycle?.status ?? null,
    subjects: event === undefined ? [] : [{ subjectType: event.subjectType, subjectId: event.subjectId }],
    time: evidence.computedAt,
    item,
    redaction,
  }
}

/** Build normalized rows for the selected query type. */
function buildRows(
  input: QueryRisksInput,
  config: BusinessConfig,
  data: RiskQueryData,
): QueryRow[] {
  const events = new Map(data.events.map(event => [event.riskEventId, event]))
  const cycles = new Map(data.cycles.map(cycle => [cycle.riskCycleId, cycle]))
  switch (input.queryType) {
    case 'RISK_EVENT':
      return data.events.map(event => riskEventRow(event, cycles))
    case 'RISK_CYCLE':
      return data.cycles.map(cycle => riskCycleRow(cycle, events))
    case 'ATTACK_EVENT':
      return data.attackEvents.map(attackEvent => attackEventRow(attackEvent, events))
    case 'EVIDENCE_REF':
      return data.evidence.map(evidence => evidenceRow(evidence, config, events, cycles))
    default:
      return assertNever(input.queryType)
  }
}

/** Aggregate the strongest redaction applied to the returned page. */
function aggregateRedaction(rows: readonly QueryRow[]): RedactionLevel {
  if (rows.some(row => row.redaction === 'TOKENIZED')) return 'TOKENIZED'
  if (rows.some(row => row.redaction === 'PARTIAL')) return 'PARTIAL'
  return 'NONE'
}

/**
 * Read-only risk query service. All filters are logical values; callers never
 * supply SQL, file paths, or field selections.
 */
export class RiskQueryService {
  private readonly deps: RiskQueryServiceDeps

  /**
   * Create the service.
   * @param deps - persistence, configuration, clock, ids, and optional logger.
   */
  constructor(deps: RiskQueryServiceDeps) {
    this.deps = deps
  }

  /**
   * Query risk events, risk cycles, attack events, or evidence references.
   * @param rawInput - untrusted tool input matching queryRisksInputSchema.
   * @param context - tool invocation identifiers for audit.
   * @returns bounded items, optional evidence summaries, cursor, and redaction level.
   */
  async query(rawInput: unknown, context: RiskQueryContext): Promise<QueryRisksOutput> {
    const rawRecord = typeof rawInput === 'object' && rawInput !== null && !Array.isArray(rawInput)
      ? rawInput as Record<string, unknown>
      : null
    const hasExplicitLimit = rawRecord !== null && 'limit' in rawRecord
    const parsed = queryRisksInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      const overLimit = parsed.error.issues.some(issue => issue.path[0] === 'limit' && issue.code === 'too_big')
      throw new HarnessError(
        parsed.error.issues.map(issue => issue.message).join('; '),
        overLimit ? 'LIMIT_EXCEEDED' : 'VALIDATION_ERROR',
      )
    }
    const input = parsed.data
    try {
      const config = await this.deps.businessConfig.loadAndValidate()
      const effectiveLimit = hasExplicitLimit ? input.limit : config.queries.limits.risksDefault
      if (effectiveLimit > config.queries.limits.risksMax) {
        throw new HarnessError(
          `Risk query limit exceeds the configured maximum of ${config.queries.limits.risksMax}`,
          'LIMIT_EXCEEDED',
        )
      }
      if (!config.queries.sortWhitelist.includes(input.sort)) {
        throw new HarnessError(`Sort ${input.sort} is not enabled for risk queries`, 'VALIDATION_ERROR')
      }
      const filterHash = filterHashOf(input)
      const cursor = input.cursor === undefined
        ? null
        : decodeCursor(input.cursor, { queryType: input.queryType, sort: input.sort, filterHash })
      const data = await this.deps.persistence.runReadSnapshot(reader => ({
        events: reader.listAllRiskEvents(),
        cycles: reader.listAllRiskCycles(),
        attackEvents: reader.listAllAttackEvents(),
        evidence: reader.listAllEvidence(),
      }))
      const range = input.timeRange === undefined
        ? null
        : { startMs: Date.parse(input.timeRange.start), endMs: Date.parse(input.timeRange.end) }
      const rows = buildRows(input, config, data)
        .filter(row => matchesFilters(row, input, range))
        .sort((left, right) => compareKeys(
          sortTuple(left, input.sort),
          left.id,
          sortTuple(right, input.sort),
          right.id,
        ))
      const remaining = cursor === null
        ? rows
        : rows.filter(row => compareKeys(sortTuple(row, input.sort), row.id, cursor.k, cursor.i) > 0)
      const page = remaining.slice(0, effectiveLimit + 1)
      const hasMore = page.length > effectiveLimit
      const selected = hasMore ? page.slice(0, effectiveLimit) : page
      const last = selected[selected.length - 1]
      const nextCursor = hasMore && last !== undefined
        ? encodeCursor({
          v: 1,
          q: input.queryType,
          s: input.sort,
          f: filterHash,
          k: sortTuple(last, input.sort),
          i: last.id,
        })
        : null
      const redactionLevel = aggregateRedaction(selected)
      const items = selected.map(row => row.item)
      const output: QueryRisksOutput = input.queryType === 'EVIDENCE_REF'
        ? {
          items,
          evidenceSummaries: selected.map(row => row.item as EvidenceSummaryItem),
          nextCursor,
          redactionLevel,
        }
        : { items, nextCursor, redactionLevel }
      const validated = queryRisksOutputSchema.parse(output)
      await this.appendAudit(context, input, effectiveLimit, validated, 'SUCCESS')
      return validated
    } catch (error) {
      const failure = error instanceof HarnessError
        ? error
        : new HarnessError('Risk query failed', 'INTERNAL_ERROR', { cause: error })
      try {
        await this.appendAudit(context, input, null, null, 'REJECTED', failure.code)
      } catch (auditError) {
        this.deps.logger?.warn('Risk query failure audit could not be written', { error: String(auditError) })
      }
      throw failure
    }
  }

  /** Append one query audit record without raw filters, cursors, evidence bodies, or PII. */
  private async appendAudit(
    context: RiskQueryContext,
    input: QueryRisksInput,
    limit: number | null,
    output: QueryRisksOutput | null,
    resultStatus: 'SUCCESS' | 'REJECTED',
    errorCode?: string,
  ): Promise<void> {
    const at = this.deps.clock.now()
    const auditId = this.deps.idGenerator.nextId('audit')
    const params = {
      queryType: input.queryType,
      status: input.status ?? null,
      severity: input.severity ?? null,
      timeRange: input.timeRange ?? null,
      subjectType: input.subjectType ?? null,
      subjectId: input.subjectId ?? null,
      limit,
      sort: input.sort,
      cursorHash: input.cursor === undefined ? null : sha256Hex(input.cursor),
    }
    const afterState = {
      queryType: input.queryType,
      resultCount: output?.items.length ?? null,
      nextCursor: output === null ? null : output.nextCursor !== null,
      redactionLevel: output?.redactionLevel ?? null,
      errorCode: errorCode ?? null,
    }
    const record = buildAuditRecord({
      auditId,
      actorType: 'AGENT',
      actorId: context.sessionId,
      action: AUDIT_ACTION,
      objectRefs: [{ type: 'risk_query', id: input.queryType }],
      paramsHash: sha256Hex(canonicalizeJson(params)),
      resultStatus,
      at,
      traceId: context.traceId,
      requestId: context.requestId,
      configSnapshotId: null,
      beforeState: null,
      afterState,
    })
    await this.deps.persistence.runWriteTransaction((tx) => {
      tx.insertAuditRecord(record)
    })
  }
}
