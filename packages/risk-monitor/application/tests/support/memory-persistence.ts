/**
 * In-memory PersistencePort for application-layer risk lifecycle tests.
 */
import {
  RISK_AGGREGATE_JOURNAL_ACTION,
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
import type {
  AuditRecord,
  AttackEvent,
  AttackEventLink,
  Evidence,
  Outbox,
  Proposal,
  ProposalReviewRecord,
  RiskCycle,
  RiskEvent,
  RiskEventHistory,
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
    this.state.cycles.set(riskCycle.riskCycleId, riskCycle)
  }
  insertRiskCycleTransition(transition: RiskCycleTransitionRecord): void {
    this.state.transitions.push(transition)
  }
  insertEvidence(evidence: Evidence): void {
    const index = this.state.evidence.findIndex(item => item.evidenceId === evidence.evidenceId && item.version === evidence.version)
    if (index >= 0) this.state.evidence[index] = evidence
    else this.state.evidence.push(evidence)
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
  insertAuditRecord(record: AuditRecord): void {
    this.state.audits.push(record)
    if (record.action === RISK_AGGREGATE_JOURNAL_ACTION) {
      const state = record.afterState
      if (state !== null && state !== undefined && isJournalRecord(state.journal)) {
        this.state.journals.push(state.journal)
      }
    }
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
  async markOutboxFailed(_options?: OutboxFailureOptions): Promise<never> { return notUsed() }
  async markOutboxUnknown(): Promise<never> { return notUsed() }
  async retryOutbox(): Promise<never> { return notUsed() }
}
