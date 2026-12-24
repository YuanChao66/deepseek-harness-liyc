/**
 * In-memory PersistencePort for application-layer risk lifecycle tests.
 */
import {
  RISK_AGGREGATE_JOURNAL_ACTION,
  type AuditQueryFilter,
  type PersistencePort,
  type PersistenceSnapshotReader,
  type PersistenceWriteTransaction,
  type RecoverySummary,
  type RiskAggregateJournalRecord,
  type RiskCycleTransitionRecord,
  type TaskLeaseClaimRequest,
  type TaskLeaseClaimResult,
  type TaskLeaseHeartbeatRequest,
  type TaskLeaseHeartbeatResult,
  type TaskCancelRequest,
  type TaskCancellationCheckpoint,
  type InboxReceiveInput,
  type InboxReceiveResult,
  type OutboxClaimResult,
  type OutboxFailureOptions,
  type ExportOptions,
  type ExportDocument,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { canonicalizeJson } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type {
  AuditRecord,
  AttackEvent,
  AttackEventLink,
  Evidence,
  Evaluation,
  Metric,
  Outbox,
  Proposal,
  ProposalReviewRecord,
  RiskCycle,
  RiskEvent,
  RiskEventHistory,
  RiskMonitorEvent,
  Window,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

interface State {
  events: Map<string, RiskEvent>
  cycles: Map<string, RiskCycle>
  attackEvents: Map<string, AttackEvent>
  attackLinks: Map<string, AttackEventLink>
  outbox: Map<string, Outbox>
  proposals: Map<string, Proposal>
  proposalReviews: ProposalReviewRecord[]
  transitions: RiskCycleTransitionRecord[]
  evidence: Evidence[]
  history: RiskEventHistory[]
  audits: AuditRecord[]
  journals: RiskAggregateJournalRecord[]
  evaluations: Map<string, Evaluation>
  metrics: Map<string, Metric>
  cycleVersions: Map<string, number>
}

function emptyState(): State {
  return {
    events: new Map(),
    cycles: new Map(),
    attackEvents: new Map(),
    attackLinks: new Map(),
    outbox: new Map(),
    proposals: new Map(),
    proposalReviews: [],
    transitions: [],
    evidence: [],
    history: [],
    audits: [],
    journals: [],
    evaluations: new Map(),
    metrics: new Map(),
    cycleVersions: new Map(),
  }
}

function putOutbox(state: State, outbox: Outbox): void {
  if (state.outbox.has(outbox.outboxId)) {
    throw new Error(`Outbox row ${outbox.outboxId} already exists`)
  }
  state.outbox.set(outbox.outboxId, outbox)
}

function isJournalRecord(value: unknown): value is RiskAggregateJournalRecord {
  return typeof value === 'object' && value !== null && 'journalId' in value && 'aggregateId' in value && 'hash' in value
}

function notUsed(): never {
  throw new Error('operation is not used in risk lifecycle tests')
}

function findEventByScope(state: State, subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): RiskEvent | null {
  for (const event of state.events.values()) {
    if (event.subjectType === subjectType && event.subjectId === subjectId && event.riskType === riskType) return event
  }
  return null
}

function listEvidenceFor(state: State, riskEventId: string, riskCycleId?: string): Evidence[] {
  return state.evidence.filter(item => item.riskEventId === riskEventId
    && (riskCycleId === undefined || item.riskCycleId === riskCycleId))
}

function listCyclesFor(state: State, riskEventId: string): RiskCycle[] {
  return [...state.cycles.values()].filter(cycle => cycle.riskEventId === riskEventId)
}

function listHistoryFor(state: State, riskEventId: string): RiskEventHistory[] {
  return state.history.filter(record => record.riskEventId === riskEventId)
}

function listAuditsFor(state: State, action?: string): AuditRecord[] {
  return action === undefined ? [...state.audits] : state.audits.filter(record => record.action === action)
}

function listAttackLinksFor(state: State, attackEventId: string): AttackEventLink[] {
  return [...state.attackLinks.values()].filter(link => link.attackEventId === attackEventId)
}

function listAttackLinksForRiskEvent(state: State, riskEventId: string): AttackEventLink[] {
  return [...state.attackLinks.values()].filter(link => link.riskEventId === riskEventId)
}

function listAttackEventsByType(state: State, attackType: string): AttackEvent[] {
  return [...state.attackEvents.values()]
    .filter(event => event.attackType === attackType)
    .sort((left, right) => Date.parse(left.lastSeenAt) - Date.parse(right.lastSeenAt)
      || left.attackEventId.localeCompare(right.attackEventId))
}

function listProposalsByRiskEvent(state: State, riskEventId: string): Proposal[] {
  return [...state.proposals.values()].filter(proposal => proposal.riskEventId === riskEventId)
}

function listProposalsByRiskCycle(state: State, riskCycleId: string): Proposal[] {
  return [...state.proposals.values()].filter(proposal => proposal.riskCycleId === riskCycleId)
}

function listExpirableProposals(state: State, now: string): Proposal[] {
  return [...state.proposals.values()].filter(proposal =>
    proposal.status === 'SUBMITTED' && proposal.expiresAt !== null && proposal.expiresAt !== undefined
      && Date.parse(proposal.expiresAt) <= Date.parse(now))
}

function listProposalReviews(state: State, proposalId: string): ProposalReviewRecord[] {
  return state.proposalReviews.filter(review => review.proposalId === proposalId)
}

function listRiskCyclesForSubject(state: State, subjectType: string, subjectId: string): RiskCycle[] {
  const eventIds = new Set<string>()
  for (const event of state.events.values()) {
    if (event.subjectType === subjectType && event.subjectId === subjectId) eventIds.add(event.riskEventId)
  }
  return [...state.cycles.values()]
    .filter(cycle => eventIds.has(cycle.riskEventId))
    .sort((left, right) => left.createdAt.localeCompare(right.createdAt) || left.riskCycleId.localeCompare(right.riskCycleId))
}

function listMetricsBySeries(
  state: State,
  metricKey: string,
  subjectType: string,
  subjectId: string,
  window: Window,
  dimensions: Readonly<Record<string, string>>,
): Metric[] {
  const expected = canonicalizeJson(dimensions)
  return [...state.metrics.values()]
    .filter(metric => metric.metricKey === metricKey && metric.subjectType === subjectType && metric.subjectId === subjectId
      && metric.window.start === window.start && metric.window.end === window.end
      && canonicalizeJson(metric.dimensions) === expected)
    .sort((left, right) => left.computedAt.localeCompare(right.computedAt) || left.metricId.localeCompare(right.metricId))
}

function listMetricsInWindowRange(
  state: State,
  metricKey: string,
  subjectType: string,
  subjectId: string,
  range: Window,
  dimensions: Readonly<Record<string, string>>,
): Metric[] {
  const expected = canonicalizeJson(dimensions)
  return [...state.metrics.values()]
    .filter(metric => metric.metricKey === metricKey && metric.subjectType === subjectType && metric.subjectId === subjectId
      && metric.window.start >= range.start && metric.window.end <= range.end
      && canonicalizeJson(metric.dimensions) === expected)
    .sort((left, right) => left.window.start.localeCompare(right.window.start)
      || left.computedAt.localeCompare(right.computedAt)
      || left.metricId.localeCompare(right.metricId))
}

function listEvidenceOlderThan(state: State, cutoff: string, limit?: number): Evidence[] {
  const rows = state.evidence
    .filter(item => item.appendedAt < cutoff)
    .sort((left, right) => left.appendedAt.localeCompare(right.appendedAt)
      || left.evidenceId.localeCompare(right.evidenceId)
      || left.version - right.version)
  return limit === undefined ? rows : rows.slice(0, limit)
}

function insertAudit(state: State, record: AuditRecord): void {
  state.audits.push(record)
  if (record.action === RISK_AGGREGATE_JOURNAL_ACTION) {
    const afterState = record.afterState
    if (afterState !== null && afterState !== undefined && isJournalRecord(afterState.journal)) {
      state.journals.push(afterState.journal)
    }
  }
}

function queryAudits(state: State, filter: AuditQueryFilter = {}): AuditRecord[] {
  const rows = state.audits.filter(record =>
    (filter.action === undefined || record.action === filter.action)
    && (filter.actorType === undefined || record.actorType === filter.actorType)
    && (filter.actorId === undefined || record.actorId === filter.actorId)
    && (filter.from === undefined || record.at >= filter.from)
    && (filter.to === undefined || record.at < filter.to))
  const sorted = [...rows].sort((left, right) => left.at.localeCompare(right.at))
  return filter.limit === undefined ? sorted : sorted.slice(0, filter.limit)
}

/** Transaction and snapshot view over the in-memory state. */
class MemoryTransaction implements PersistenceWriteTransaction, PersistenceSnapshotReader {
  constructor(private readonly state: State) {}

  getRiskEvent(riskEventId: string): RiskEvent | null {
    return this.state.events.get(riskEventId) ?? null
  }
  putRiskEvent(riskEvent: RiskEvent): void {
    this.state.events.set(riskEvent.riskEventId, riskEvent)
  }
  getRiskCycle(riskCycleId: string): RiskCycle | null {
    return this.state.cycles.get(riskCycleId) ?? null
  }
  putRiskCycle(riskCycle: RiskCycle): void {
    const current = this.state.cycleVersions.get(riskCycle.riskCycleId)
    this.state.cycleVersions.set(riskCycle.riskCycleId, current === undefined ? 0 : current + 1)
    this.state.cycles.set(riskCycle.riskCycleId, riskCycle)
  }
  getRiskCycleVersion(riskCycleId: string): number | null {
    return this.state.cycleVersions.get(riskCycleId) ?? null
  }
  insertRiskCycleTransition(transition: RiskCycleTransitionRecord): void {
    this.state.transitions.push(transition)
  }
  getEvaluation(evaluationId: string): Evaluation | null {
    return this.state.evaluations.get(evaluationId) ?? null
  }
  putEvaluation(evaluation: Evaluation): void {
    this.state.evaluations.set(evaluation.evaluationId, evaluation)
  }
  insertEvidence(evidence: Evidence): void {
    const index = this.state.evidence.findIndex(item => item.evidenceId === evidence.evidenceId && item.version === evidence.version)
    if (index >= 0) this.state.evidence[index] = evidence
    else this.state.evidence.push(evidence)
  }
  deleteEvidence(evidenceId: string, version: number): void {
    const index = this.state.evidence.findIndex(item => item.evidenceId === evidenceId && item.version === version)
    if (index >= 0) this.state.evidence.splice(index, 1)
  }
  insertRiskEventHistory(history: RiskEventHistory): void {
    this.state.history.push(history)
  }
  listRiskCycles(riskEventId: string): RiskCycle[] {
    return listCyclesFor(this.state, riskEventId)
  }
  listAllRiskEvents(): RiskEvent[] {
    return [...this.state.events.values()]
  }
  listAllRiskCycles(): RiskCycle[] {
    return [...this.state.cycles.values()]
  }
  listRiskEventHistory(riskEventId: string): RiskEventHistory[] {
    return listHistoryFor(this.state, riskEventId)
  }
  findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): RiskEvent | null {
    return findEventByScope(this.state, subjectType, subjectId, riskType)
  }
  listEvidence(riskEventId: string, riskCycleId?: string): Evidence[] {
    return listEvidenceFor(this.state, riskEventId, riskCycleId)
  }
  listEvidenceOlderThan(cutoff: string, limit?: number): Evidence[] {
    return listEvidenceOlderThan(this.state, cutoff, limit)
  }
  insertAuditRecord(record: AuditRecord): void {
    insertAudit(this.state, record)
  }
  listAuditRecords(action?: string): AuditRecord[] {
    return listAuditsFor(this.state, action)
  }
  listJournalRecords(aggregateId?: string): RiskAggregateJournalRecord[] {
    return aggregateId === undefined ? [...this.state.journals] : this.state.journals.filter(record => record.aggregateId === aggregateId)
  }

  getAttackEvent(attackEventId: string): AttackEvent | null {
    return this.state.attackEvents.get(attackEventId) ?? null
  }
  putAttackEvent(attackEvent: AttackEvent): void {
    this.state.attackEvents.set(attackEvent.attackEventId, attackEvent)
  }
  insertAttackEventLink(link: AttackEventLink): void {
    if (this.state.attackLinks.has(link.linkId)) {
      throw new Error(`Attack-event link ${link.linkId} already exists`)
    }
    this.state.attackLinks.set(link.linkId, link)
  }
  getAttackEventLink(linkId: string): AttackEventLink | null {
    return this.state.attackLinks.get(linkId) ?? null
  }
  listAttackEventLinks(attackEventId: string): AttackEventLink[] {
    return listAttackLinksFor(this.state, attackEventId)
  }
  listAttackEventLinksForRiskEvent(riskEventId: string): AttackEventLink[] {
    return listAttackLinksForRiskEvent(this.state, riskEventId)
  }
  putAttackEventLink(link: AttackEventLink): void {
    if (!this.state.attackLinks.has(link.linkId)) {
      throw new Error(`Attack-event link ${link.linkId} not found`)
    }
    this.state.attackLinks.set(link.linkId, link)
  }
  listAttackEventsByType(attackType: string): AttackEvent[] {
    return listAttackEventsByType(this.state, attackType)
  }
  listAllAttackEvents(): AttackEvent[] {
    return [...this.state.attackEvents.values()]
  }
  listAllEvidence(): Evidence[] {
    return [...this.state.evidence]
  }
  getMetric(metricId: string): Metric | null {
    return this.state.metrics.get(metricId) ?? null
  }
  listMetricsBySeries(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    window: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Metric[] {
    return listMetricsBySeries(this.state, metricKey, subjectType, subjectId, window, dimensions)
  }
  listMetricsInWindowRange(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    range: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Metric[] {
    return listMetricsInWindowRange(this.state, metricKey, subjectType, subjectId, range, dimensions)
  }
  listRiskCyclesForSubject(subjectType: string, subjectId: string): RiskCycle[] {
    return listRiskCyclesForSubject(this.state, subjectType, subjectId)
  }
  putMetric(metric: Metric): void {
    this.state.metrics.set(metric.metricId, metric)
  }
  deleteMetric(metricId: string): void {
    this.state.metrics.delete(metricId)
  }
  listEventsInWindow(_window: Window): RiskMonitorEvent[] {
    return []
  }
  getProposal(proposalId: string): Proposal | null {
    return this.state.proposals.get(proposalId) ?? null
  }
  putProposal(proposal: Proposal): void {
    this.state.proposals.set(proposal.proposalId, proposal)
  }
  listProposalsByRiskEvent(riskEventId: string): Proposal[] {
    return listProposalsByRiskEvent(this.state, riskEventId)
  }
  listProposalsByRiskCycle(riskCycleId: string): Proposal[] {
    return listProposalsByRiskCycle(this.state, riskCycleId)
  }
  listExpirableProposals(now: string): Proposal[] {
    return listExpirableProposals(this.state, now)
  }
  insertProposalReview(review: ProposalReviewRecord): void {
    if (this.state.proposalReviews.some(item => item.reviewId === review.reviewId)) {
      throw new Error(`Proposal review ${review.reviewId} already exists`)
    }
    this.state.proposalReviews.push(review)
  }
  listProposalReviews(proposalId: string): ProposalReviewRecord[] {
    return listProposalReviews(this.state, proposalId)
  }
  getOutbox(outboxId: string): Outbox | null {
    return this.state.outbox.get(outboxId) ?? null
  }
  insertOutbox(outbox: Outbox): void {
    putOutbox(this.state, outbox)
  }
  getTask(): never { return notUsed() }
  putTask(): never { return notUsed() }
  getTaskByIdempotencyKeyHash(): never { return notUsed() }
  listTasksByStatus(): never { return notUsed() }
  getTaskLease(): never { return notUsed() }
  putTaskLease(): never { return notUsed() }
  deleteTaskLease(): never { return notUsed() }
  getInspectionCycle(): never { return notUsed() }
  putInspectionCycle(): never { return notUsed() }
  getInspectionCycleByIdempotencyKey(): never { return notUsed() }
  getEvent(): never { return notUsed() }
  getEventByIdempotencyKeyHash(): never { return notUsed() }
  listEventsBySource(): never { return notUsed() }
  putEvent(): never { return notUsed() }
  getEventLifecycle(): never { return notUsed() }
  listEventLifecycles(): never { return notUsed() }
  putEventLifecycle(): never { return notUsed() }
  getInbox(): never { return notUsed() }
}

/** Minimal in-memory persistence adapter covering risk aggregates, history, evidence, and audits. */
export class MemoryRiskPersistence implements PersistencePort {
  readonly lastBackupPath: string | null = null
  state: State = emptyState()

  async openAndMigrate(): Promise<void> {}
  async restore(): Promise<RecoverySummary> {
    return { pendingTaskIds: [], pendingOutboxIds: [], pendingInboxIds: [], pendingCycleIds: [], expiredLeaseTaskIds: [] }
  }
  async rebuildIndexes(): Promise<void> {}
  async coordinateRecovery(_summary: RecoverySummary): Promise<void> {}
  async flushOutbox(): Promise<void> {}
  async close(): Promise<void> {}

  async runWriteTransaction<T>(action: (tx: PersistenceWriteTransaction) => T | Promise<T>): Promise<T> {
    const snapshot = structuredClone(this.state)
    try {
      return await action(new MemoryTransaction(this.state))
    } catch (error) {
      this.state = snapshot
      throw error
    }
  }

  async runReadSnapshot<T>(action: (reader: PersistenceSnapshotReader) => T | Promise<T>): Promise<T> {
    return action(new MemoryTransaction(this.state))
  }

  async getRiskEvent(riskEventId: string): Promise<RiskEvent | null> {
    return this.state.events.get(riskEventId) ?? null
  }
  async getRiskCycle(riskCycleId: string): Promise<RiskCycle | null> {
    return this.state.cycles.get(riskCycleId) ?? null
  }
  async getRiskCycleVersion(riskCycleId: string): Promise<number | null> {
    return this.state.cycleVersions.get(riskCycleId) ?? null
  }
  async getEvaluation(evaluationId: string): Promise<Evaluation | null> {
    return this.state.evaluations.get(evaluationId) ?? null
  }
  async listEvidence(riskEventId: string, riskCycleId?: string): Promise<Evidence[]> {
    return listEvidenceFor(this.state, riskEventId, riskCycleId)
  }
  async listRiskCycleTransitions(riskCycleId: string): Promise<RiskCycleTransitionRecord[]> {
    return this.state.transitions.filter(item => item.riskCycleId === riskCycleId)
  }
  async listRiskCycles(riskEventId: string): Promise<RiskCycle[]> {
    return listCyclesFor(this.state, riskEventId)
  }
  async listAllRiskEvents(): Promise<RiskEvent[]> {
    return [...this.state.events.values()]
  }
  async listAllRiskCycles(): Promise<RiskCycle[]> {
    return [...this.state.cycles.values()]
  }
  async listRiskEventHistory(riskEventId: string): Promise<RiskEventHistory[]> {
    return listHistoryFor(this.state, riskEventId)
  }
  async findRiskEventByScope(subjectType: string, subjectId: string, riskType: RiskEvent['riskType']): Promise<RiskEvent | null> {
    return findEventByScope(this.state, subjectType, subjectId, riskType)
  }
  async getAttackEvent(attackEventId: string): Promise<AttackEvent | null> {
    return this.state.attackEvents.get(attackEventId) ?? null
  }
  async getAttackEventLink(linkId: string): Promise<AttackEventLink | null> {
    return this.state.attackLinks.get(linkId) ?? null
  }
  async listAttackEventLinks(attackEventId: string): Promise<AttackEventLink[]> {
    return listAttackLinksFor(this.state, attackEventId)
  }
  async listAttackEventLinksForRiskEvent(riskEventId: string): Promise<AttackEventLink[]> {
    return listAttackLinksForRiskEvent(this.state, riskEventId)
  }
  async listAttackEventsByType(attackType: string): Promise<AttackEvent[]> {
    return listAttackEventsByType(this.state, attackType)
  }
  async listAllAttackEvents(): Promise<AttackEvent[]> {
    return [...this.state.attackEvents.values()]
  }
  async listAllEvidence(): Promise<Evidence[]> {
    return [...this.state.evidence]
  }
  async getProposal(proposalId: string): Promise<Proposal | null> {
    return this.state.proposals.get(proposalId) ?? null
  }
  async listProposalsByRiskEvent(riskEventId: string): Promise<Proposal[]> {
    return listProposalsByRiskEvent(this.state, riskEventId)
  }
  async listProposalsByRiskCycle(riskCycleId: string): Promise<Proposal[]> {
    return listProposalsByRiskCycle(this.state, riskCycleId)
  }
  async listExpirableProposals(now: string): Promise<Proposal[]> {
    return listExpirableProposals(this.state, now)
  }
  async listProposalReviews(proposalId: string): Promise<ProposalReviewRecord[]> {
    return listProposalReviews(this.state, proposalId)
  }
  async listAuditRecords(action?: string): Promise<AuditRecord[]> {
    return listAuditsFor(this.state, action)
  }
  async appendAuditRecord(record: AuditRecord): Promise<void> {
    const existing = this.state.audits.find(item => item.auditId === record.auditId)
    if (existing !== undefined) {
      if (JSON.stringify(existing) !== JSON.stringify(record)) {
        throw new Error(`Audit record ${record.auditId} already exists with different content`)
      }
      return
    }
    insertAudit(this.state, record)
  }
  async queryAuditRecords(filter?: AuditQueryFilter): Promise<AuditRecord[]> {
    return queryAudits(this.state, filter)
  }
  async listEvidenceOlderThan(cutoff: string, limit?: number): Promise<Evidence[]> {
    return listEvidenceOlderThan(this.state, cutoff, limit)
  }
  async deleteEvidenceWithAudit(evidenceId: string, version: number, audit: AuditRecord): Promise<boolean> {
    const index = this.state.evidence.findIndex(item => item.evidenceId === evidenceId && item.version === version)
    if (index < 0) return false
    this.state.evidence.splice(index, 1)
    insertAudit(this.state, audit)
    return true
  }
  async getMetric(metricId: string): Promise<Metric | null> {
    return this.state.metrics.get(metricId) ?? null
  }
  async listMetricsBySeries(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    window: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Promise<Metric[]> {
    return listMetricsBySeries(this.state, metricKey, subjectType, subjectId, window, dimensions)
  }
  async listMetricsInWindowRange(
    metricKey: string,
    subjectType: string,
    subjectId: string,
    range: Window,
    dimensions: Readonly<Record<string, string>>,
  ): Promise<Metric[]> {
    return listMetricsInWindowRange(this.state, metricKey, subjectType, subjectId, range, dimensions)
  }
  async listRiskCyclesForSubject(subjectType: string, subjectId: string): Promise<RiskCycle[]> {
    return listRiskCyclesForSubject(this.state, subjectType, subjectId)
  }
  async putMetric(metric: Metric): Promise<void> {
    this.state.metrics.set(metric.metricId, metric)
  }
  async deleteMetric(metricId: string): Promise<void> {
    this.state.metrics.delete(metricId)
  }
  async listEventsInWindow(_window: Window): Promise<RiskMonitorEvent[]> {
    return []
  }
  async replayJournal(): Promise<RiskAggregateJournalRecord[]> {
    return [...this.state.journals]
  }
  async exportData(_options?: ExportOptions): Promise<ExportDocument> {
    return notUsed()
  }
  async getTask(): Promise<never> { return notUsed() }
  async putTask(): Promise<never> { return notUsed() }
  async getInspectionCycle(): Promise<never> { return notUsed() }
  async putInspectionCycle(): Promise<never> { return notUsed() }
  async getOutbox(outboxId: string): Promise<Outbox | null> {
    return this.state.outbox.get(outboxId) ?? null
  }
  async listOutbox(aggregateId?: string): Promise<Outbox[]> {
    const rows = [...this.state.outbox.values()]
    return aggregateId === undefined ? rows : rows.filter(row => row.aggregateId === aggregateId)
  }
  async enqueueOutbox(outbox: Outbox): Promise<void> {
    putOutbox(this.state, outbox)
  }
  async getInbox(): Promise<never> { return notUsed() }
  async receiveInbox(_input: InboxReceiveInput): Promise<InboxReceiveResult> { return notUsed() }
  async markInboxProcessed(): Promise<never> { return notUsed() }
  async markInboxFailed(): Promise<never> { return notUsed() }
  async getEvent(): Promise<never> { return notUsed() }
  async getEventByIdempotencyKeyHash(): Promise<never> { return notUsed() }
  async listEventsBySource(): Promise<never> { return notUsed() }
  async putEvent(): Promise<never> { return notUsed() }
  async listEventLifecycles(): Promise<never> { return notUsed() }
  async claimTaskLease(_request: TaskLeaseClaimRequest): Promise<TaskLeaseClaimResult> { return notUsed() }
  async heartbeatTaskLease(_request: TaskLeaseHeartbeatRequest): Promise<TaskLeaseHeartbeatResult> { return notUsed() }
  async expireTaskLeases(): Promise<never> { return notUsed() }
  async releaseTaskLease(): Promise<never> { return notUsed() }
  async requestTaskCancel(_request: TaskCancelRequest): Promise<never> { return notUsed() }
  async checkpointTaskCancellation(_request: TaskCancellationCheckpoint): Promise<never> { return notUsed() }
  async claimOutbox(): Promise<OutboxClaimResult> { return notUsed() }
  async markOutboxSent(): Promise<never> { return notUsed() }
  async markOutboxFailed(outboxId: string, options: OutboxFailureOptions = {}): Promise<Outbox> {
    const outbox = this.state.outbox.get(outboxId)
    if (outbox === undefined) throw new Error(`Outbox row not found: ${outboxId}`)
    if (outbox.status === 'SENT') throw new Error(`Sent outbox row cannot fail: ${outboxId}`)
    const updated: Outbox = {
      ...outbox,
      status: 'FAILED',
      nextAttemptAt: options.nextAttemptAt ?? outbox.nextAttemptAt,
    }
    this.state.outbox.set(outboxId, updated)
    return updated
  }
  async markOutboxUnknown(): Promise<never> { return notUsed() }
  async retryOutbox(): Promise<never> { return notUsed() }
}
