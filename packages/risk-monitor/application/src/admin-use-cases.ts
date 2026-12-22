/** Application-layer administrator command use cases and the nine-operation dispatch registry. */
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  RISK_CYCLE_TRANSITIONS,
  TASK_TRANSITIONS,
  applyTransition,
  computeIdempotencyKeyHash,
  cycleCatchupPayloadSchema,
  inspectionCycleSchema,
  proposalReviewRecordPayloadSchema,
  proposalReviewRecordSchema,
  riskCycleObserveStartPayloadSchema,
  riskCycleReasonPayloadSchema,
  riskCycleSchema,
  riskEventSchema,
  taskCancelPayloadSchema,
  taskErrorSchema,
  taskSchema,
  unknownResolvePayloadSchema,
  configReloadPayloadSchema,
  configRollbackPayloadSchema,
  type AdminCommandFile,
  type AdminOperationType,
  type AuditRecord,
  type BusinessConfig,
  type InspectionCycle,
  type ObjectRef,
  type RiskCycleEvent,
  type RiskCycleStatus,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import type { ConfigChangeResult, ConfigService } from './config-service.ts'
import type { ConfigStorePort } from './config-store.ts'
import type { PersistencePort, PersistenceWriteTransaction, RiskCycleTransitionRecord } from './persistence.ts'
import type { ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'

/** Context supplied to one administrator command use case. */
export interface AdminUseCaseContext {
  /** Parsed command envelope and payload. */
  readonly command: AdminCommandFile
  /** Authoritative persistence port for state and audit writes; null when persistence is unavailable. */
  readonly persistence: PersistencePort | null
  /** Configuration store for active snapshot and cycle lookups. */
  readonly store: ConfigStorePort
  /** Configuration service for snapshot binding and config operations. */
  readonly configService: ConfigService
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger. */
  readonly logger: LoggerPort
}

/** Outcome of one administrator command use case. */
export interface AdminUseCaseOutcome {
  /** Terminal command status. */
  readonly status: 'COMPLETED' | 'REJECTED'
  /** Operation result, or null when rejected. */
  readonly result: Record<string, unknown> | null
  /** Structured failure, or null on success. */
  readonly error: AdminUseCaseOutcomeError | null
  /** Audit identifier recorded for this command. */
  readonly auditRef: string
}

/** Structured error shape recorded on rejected administrator commands. */
export type AdminUseCaseOutcomeError = ReturnType<typeof taskErrorSchema.parse>

/** One administrator command handler. */
export type AdminCommandHandler = (context: AdminUseCaseContext) => Promise<AdminUseCaseOutcome>

function requirePersistence(context: AdminUseCaseContext): PersistencePort {
  if (context.persistence === null) {
    throw new HarnessError('Risk-monitor persistence is unavailable', 'RISK_MONITOR_STORAGE_ERROR')
  }
  return context.persistence
}

function toolError(code: string, message: string): AdminUseCaseOutcomeError {
  return taskErrorSchema.parse({ code, message, reasons: [] })
}

function isActiveRiskCycleStatus(status: RiskCycleStatus): boolean {
  return status === 'PENDING' || status === 'NORMAL' || status === 'TRIGGERED' || status === 'ONGOING' || status === 'UNKNOWN'
}

function observationWindow(at: string): { readonly windowStart: string; readonly windowEnd: string } {
  const startMs = Date.parse(at)
  return { windowStart: at, windowEnd: new Date(startMs + 60_000).toISOString() }
}

interface RejectionInput {
  readonly tx: PersistenceWriteTransaction
  readonly command: AdminCommandFile
  readonly auditId: string
  readonly action: string
  readonly objectRefs: readonly ObjectRef[]
  readonly beforeState: Record<string, unknown> | null
  readonly code: string
  readonly message: string
  readonly at: string
  readonly configSnapshotId: string | null
}

function rejectInTransaction(input: RejectionInput): AdminUseCaseOutcome {
  const error = toolError(input.code, input.message)
  const record = buildAuditRecord({
    auditId: input.auditId,
    actorType: 'ADMIN',
    actorId: input.command.operator,
    action: input.action,
    objectRefs: input.objectRefs,
    paramsHash: input.command.payloadHash,
    resultStatus: 'REJECTED',
    at: input.at,
    traceId: input.command.commandId,
    requestId: input.command.commandId,
    configSnapshotId: input.configSnapshotId,
    beforeState: input.beforeState,
    afterState: { result: 'REJECTED', code: input.code },
  })
  input.tx.insertAuditRecord(record)
  return { status: 'REJECTED', result: null, error, auditRef: input.auditId }
}

interface SuccessInput {
  readonly tx: PersistenceWriteTransaction
  readonly command: AdminCommandFile
  readonly auditId: string
  readonly action: string
  readonly objectRefs: readonly ObjectRef[]
  readonly beforeState: Record<string, unknown> | null
  readonly afterState: Record<string, unknown>
  readonly result: Record<string, unknown>
  readonly at: string
  readonly configSnapshotId: string | null
}

function succeedInTransaction(input: SuccessInput): AdminUseCaseOutcome {
  const record = buildAuditRecord({
    auditId: input.auditId,
    actorType: 'ADMIN',
    actorId: input.command.operator,
    action: input.action,
    objectRefs: input.objectRefs,
    paramsHash: input.command.payloadHash,
    resultStatus: 'SUCCESS',
    at: input.at,
    traceId: input.command.commandId,
    requestId: input.command.commandId,
    configSnapshotId: input.configSnapshotId,
    beforeState: input.beforeState,
    afterState: input.afterState,
  })
  input.tx.insertAuditRecord(record)
  return { status: 'COMPLETED', result: input.result, error: null, auditRef: input.auditId }
}

function configOutcome(outcome: ConfigChangeResult): AdminUseCaseOutcome {
  const status = outcome.error === null ? 'COMPLETED' : 'REJECTED'
  const result = outcome.snapshot === null
    ? null
    : { configSnapshotId: outcome.snapshot.configSnapshotId, version: outcome.snapshot.version }
  const error = outcome.error === null ? null : toolError(outcome.error.code, outcome.error.message)
  return { status, result, error, auditRef: outcome.auditRef }
}

const handleConfigReload: AdminCommandHandler = async (context) => {
  const payload = configReloadPayloadSchema.parse(context.command.payload)
  const outcome = await context.configService.reload({
    expectedVersion: payload.expectedVersion,
    reason: payload.reason,
    operator: context.command.operator,
    commandId: context.command.commandId,
  })
  return configOutcome(outcome)
}

const handleConfigRollback: AdminCommandHandler = async (context) => {
  const payload = configRollbackPayloadSchema.parse(context.command.payload)
  const outcome = await context.configService.rollback({
    expectedVersion: context.command.expectedVersion,
    targetVersion: payload.targetVersion,
    reason: payload.reason,
    operator: context.command.operator,
    commandId: context.command.commandId,
  })
  return configOutcome(outcome)
}

const handleProposalReviewRecord: AdminCommandHandler = async (context) => {
  const { command, clock, idGenerator } = context
  const persistence = requirePersistence(context)
  const payload = proposalReviewRecordPayloadSchema.parse(command.payload)
  const active = await context.configService.getActiveSnapshot()
  const configSnapshotId = active?.configSnapshotId ?? null
  return persistence.runWriteTransaction((tx) => {
    const at = clock.now()
    const auditId = idGenerator.nextId('audit')
    const action = 'proposal.review_record'
    const objectRefs: ObjectRef[] = [{ type: 'proposal', id: command.targetId }]
    const proposal = tx.getProposal(command.targetId)
    if (proposal === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState: null, code: 'NOT_FOUND', message: `Proposal not found: ${command.targetId}`, at, configSnapshotId })
    }
    const beforeState = { status: proposal.status, version: proposal.version }
    if (proposal.version !== payload.proposalVersion) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Expected proposal version ${payload.proposalVersion} but found ${proposal.version}`, at, configSnapshotId })
    }
    if (proposal.status !== 'SUBMITTED') {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Proposal in status ${proposal.status} cannot be reviewed`, at, configSnapshotId })
    }
    const reviewId = idGenerator.nextId('review')
    const review = proposalReviewRecordSchema.parse({
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: auditId,
      ...(configSnapshotId === null ? {} : { configSnapshotId }),
      reviewId,
      proposalId: proposal.proposalId,
      proposalVersion: payload.proposalVersion,
      reviewer: command.operator,
      outcome: payload.outcome,
      ...(payload.note === undefined ? {} : { note: payload.note }),
      recordedAt: at,
    })
    tx.insertProposalReview(review)
    return succeedInTransaction({
      tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
      afterState: {
        reviewId, proposalId: proposal.proposalId, proposalVersion: payload.proposalVersion,
        outcome: payload.outcome, note: payload.note,
      },
      result: { reviewId, proposalId: proposal.proposalId, proposalVersion: payload.proposalVersion, outcome: payload.outcome },
    })
  })
}

const handleRiskCycleClose: AdminCommandHandler = async (context) => {
  const { command, clock, idGenerator } = context
  const persistence = requirePersistence(context)
  const payload = riskCycleReasonPayloadSchema.parse(command.payload)
  const active = await context.configService.getActiveSnapshot()
  const configSnapshotId = active?.configSnapshotId ?? null
  return persistence.runWriteTransaction((tx) => {
    const at = clock.now()
    const auditId = idGenerator.nextId('audit')
    const action = 'risk_cycle.close'
    const objectRefs: ObjectRef[] = [{ type: 'risk_cycle', id: command.targetId }]
    const cycle = tx.getRiskCycle(command.targetId)
    if (cycle === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState: null, code: 'NOT_FOUND', message: `Risk cycle not found: ${command.targetId}`, at, configSnapshotId })
    }
    const beforeState = { status: cycle.status, version: tx.getRiskCycleVersion(cycle.riskCycleId) }
    const version = tx.getRiskCycleVersion(cycle.riskCycleId)
    if (version === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'NOT_FOUND', message: `Risk cycle not found: ${command.targetId}`, at, configSnapshotId })
    }
    if (version !== command.expectedVersion) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Expected risk cycle version ${command.expectedVersion} but found ${version}`, at, configSnapshotId })
    }
    const transition = applyTransition(RISK_CYCLE_TRANSITIONS, cycle.status, 'MANUAL_CLOSE')
    if (!transition.ok) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Illegal risk cycle transition: ${transition.message}`, at, configSnapshotId })
    }
    const closureSource = transition.row.closureSource ?? 'MANUAL_CLOSE'
    const updated = riskCycleSchema.parse({
      ...cycle,
      status: transition.to,
      closureSource,
      closedAt: at,
      updatedAt: at,
      auditRef: auditId,
      ...(configSnapshotId === null ? {} : { configSnapshotId }),
    })
    tx.putRiskCycle(updated)
    const event = tx.getRiskEvent(cycle.riskEventId)
    if (event !== null && event.activeRiskCycleId === cycle.riskCycleId) {
      tx.putRiskEvent(riskEventSchema.parse({ ...event, activeRiskCycleId: null, updatedAt: at, auditRef: auditId }))
    }
    const transitionRecord: RiskCycleTransitionRecord = {
      transitionId: idGenerator.nextId('transition'),
      riskCycleId: cycle.riskCycleId,
      fromStatus: cycle.status,
      toStatus: transition.to,
      trigger: 'MANUAL_CLOSE',
      closureSource,
      reopenSource: null,
      reason: payload.reason,
      actor: command.operator,
      auditRef: auditId,
      occurredAt: at,
    }
    tx.insertRiskCycleTransition(transitionRecord)
    return succeedInTransaction({
      tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
      afterState: {
        status: updated.status, closureSource: updated.closureSource,
        closedAt: updated.closedAt, version: version + 1, reason: payload.reason,
      },
      result: { riskCycleId: cycle.riskCycleId, status: updated.status, closureSource },
    })
  })
}

const handleRiskCycleReopen: AdminCommandHandler = async (context) => {
  const { command, clock, idGenerator } = context
  const persistence = requirePersistence(context)
  const payload = riskCycleReasonPayloadSchema.parse(command.payload)
  const active = await context.configService.getActiveSnapshot()
  const configSnapshotId = active?.configSnapshotId ?? null
  return persistence.runWriteTransaction((tx) => {
    const at = clock.now()
    const auditId = idGenerator.nextId('audit')
    const action = 'risk_cycle.reopen'
    const objectRefs: ObjectRef[] = [{ type: 'risk_event', id: command.targetId }]
    const event = tx.getRiskEvent(command.targetId)
    if (event === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState: null, code: 'NOT_FOUND', message: `Risk event not found: ${command.targetId}`, at, configSnapshotId })
    }
    const version = event.riskCycleIds.length
    const beforeState = { riskCycleCount: version, activeRiskCycleId: event.activeRiskCycleId ?? null }
    if (version !== command.expectedVersion) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Expected risk event version ${command.expectedVersion} but found ${version}`, at, configSnapshotId })
    }
    const activeCycle = event.activeRiskCycleId === null || event.activeRiskCycleId === undefined
      ? null
      : tx.getRiskCycle(event.activeRiskCycleId)
    if (activeCycle !== null && isActiveRiskCycleStatus(activeCycle.status)) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Risk event already has an active risk cycle: ${activeCycle.riskCycleId}`, at, configSnapshotId })
    }
    const previousId = event.riskCycleIds[event.riskCycleIds.length - 1]
    if (previousId === undefined) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Risk event has no risk cycle to reopen: ${command.targetId}`, at, configSnapshotId })
    }
    const previous = tx.getRiskCycle(previousId)
    if (previous === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'NOT_FOUND', message: `Risk cycle not found: ${previousId}`, at, configSnapshotId })
    }
    const transition = applyTransition(RISK_CYCLE_TRANSITIONS, previous.status, 'MANUAL_REOPEN')
    if (!transition.ok) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Illegal risk cycle transition: ${transition.message}`, at, configSnapshotId })
    }
    const snapshotId = configSnapshotId ?? previous.snapshotId
    const newCycleId = idGenerator.nextId('risk-cycle')
    const window = observationWindow(at)
    const newCycle = riskCycleSchema.parse({
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: auditId,
      ...(configSnapshotId === null ? {} : { configSnapshotId }),
      riskCycleId: newCycleId,
      riskEventId: event.riskEventId,
      windowStart: window.windowStart,
      windowEnd: window.windowEnd,
      status: transition.to,
      reopenSource: transition.row.reopenSource ?? 'MANUAL_REOPEN',
      previousCycleId: previous.riskCycleId,
      consecutiveNoHitWindows: 0,
      requiredNoHitWindows: previous.requiredNoHitWindows,
      dataQualityStreak: [],
      snapshotId,
      closedAt: null,
    })
    tx.putRiskCycle(newCycle)
    tx.insertRiskCycleTransition({
      transitionId: idGenerator.nextId('transition'),
      riskCycleId: newCycleId,
      fromStatus: previous.status,
      toStatus: transition.to,
      trigger: 'MANUAL_REOPEN',
      closureSource: null,
      reopenSource: transition.row.reopenSource ?? 'MANUAL_REOPEN',
      reason: payload.reason,
      actor: command.operator,
      auditRef: auditId,
      occurredAt: at,
    })
    tx.putRiskEvent(riskEventSchema.parse({
      ...event,
      riskCycleIds: [...event.riskCycleIds, newCycleId],
      activeRiskCycleId: newCycleId,
      updatedAt: at,
      auditRef: auditId,
    }))
    return succeedInTransaction({
      tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
      afterState: {
        riskCycleId: newCycleId, status: newCycle.status, previousCycleId: previous.riskCycleId,
        riskCycleCount: version + 1, reason: payload.reason,
      },
      result: { riskEventId: event.riskEventId, riskCycleId: newCycleId, status: newCycle.status, previousCycleId: previous.riskCycleId },
    })
  })
}

const handleRiskCycleObserveStart: AdminCommandHandler = async (context) => {
  const { command, clock, idGenerator } = context
  const persistence = requirePersistence(context)
  const payload = riskCycleObserveStartPayloadSchema.parse(command.payload)
  const active = await context.configService.getActiveSnapshot()
  const configSnapshotId = active?.configSnapshotId ?? null
  return persistence.runWriteTransaction((tx) => {
    const at = clock.now()
    const auditId = idGenerator.nextId('audit')
    const action = 'risk_cycle.observe_start'
    const objectRefs: ObjectRef[] = [{ type: 'risk_event', id: command.targetId }]
    const event = tx.getRiskEvent(command.targetId)
    if (event === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState: null, code: 'NOT_FOUND', message: `Risk event not found: ${command.targetId}`, at, configSnapshotId })
    }
    const version = event.riskCycleIds.length
    const beforeState = { riskCycleCount: version, activeRiskCycleId: event.activeRiskCycleId ?? null }
    if (version !== command.expectedVersion) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Expected risk event version ${command.expectedVersion} but found ${version}`, at, configSnapshotId })
    }
    const activeCycle = event.activeRiskCycleId === null || event.activeRiskCycleId === undefined
      ? null
      : tx.getRiskCycle(event.activeRiskCycleId)
    if (activeCycle !== null && isActiveRiskCycleStatus(activeCycle.status)) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Risk event already has an active risk cycle: ${activeCycle.riskCycleId}`, at, configSnapshotId })
    }
    const previousId = event.riskCycleIds[event.riskCycleIds.length - 1]
    const previous = previousId === undefined ? null : tx.getRiskCycle(previousId)
    const snapshotId = configSnapshotId ?? previous?.snapshotId ?? null
    if (snapshotId === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: 'Active configuration snapshot is unavailable', at, configSnapshotId })
    }
    const newCycleId = idGenerator.nextId('risk-cycle')
    const window = observationWindow(at)
    const newCycle = riskCycleSchema.parse({
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: auditId,
      ...(configSnapshotId === null ? {} : { configSnapshotId }),
      riskCycleId: newCycleId,
      riskEventId: event.riskEventId,
      windowStart: window.windowStart,
      windowEnd: window.windowEnd,
      status: payload.initialStatus,
      consecutiveNoHitWindows: 0,
      requiredNoHitWindows: previous?.requiredNoHitWindows ?? 2,
      dataQualityStreak: [],
      snapshotId,
      closedAt: null,
    })
    tx.putRiskCycle(newCycle)
    tx.putRiskEvent(riskEventSchema.parse({
      ...event,
      riskCycleIds: [...event.riskCycleIds, newCycleId],
      activeRiskCycleId: newCycleId,
      updatedAt: at,
      auditRef: auditId,
    }))
    return succeedInTransaction({
      tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
      afterState: { riskCycleId: newCycleId, status: payload.initialStatus, riskCycleCount: version + 1, reason: payload.reason },
      result: { riskEventId: event.riskEventId, riskCycleId: newCycleId, status: payload.initialStatus },
    })
  })
}

const handleUnknownResolve: AdminCommandHandler = async (context) => {
  const { command, clock, idGenerator } = context
  const persistence = requirePersistence(context)
  const payload = unknownResolvePayloadSchema.parse(command.payload)
  const active = await context.configService.getActiveSnapshot()
  const configSnapshotId = active?.configSnapshotId ?? null
  return persistence.runWriteTransaction((tx) => {
    const at = clock.now()
    const auditId = idGenerator.nextId('audit')
    const action = 'risk_cycle.unknown_resolve'
    const objectRefs: ObjectRef[] = [{ type: 'risk_cycle', id: command.targetId }]
    const cycle = tx.getRiskCycle(command.targetId)
    if (cycle === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState: null, code: 'NOT_FOUND', message: `Risk cycle not found: ${command.targetId}`, at, configSnapshotId })
    }
    const version = tx.getRiskCycleVersion(cycle.riskCycleId)
    const beforeState = { status: cycle.status, version }
    if (version === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'NOT_FOUND', message: `Risk cycle not found: ${command.targetId}`, at, configSnapshotId })
    }
    if (version !== command.expectedVersion) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Expected risk cycle version ${command.expectedVersion} but found ${version}`, at, configSnapshotId })
    }
    const eventName = `UNKNOWN_RESOLVE_${payload.resolution}` as RiskCycleEvent
    const transition = applyTransition(RISK_CYCLE_TRANSITIONS, cycle.status, eventName)
    if (!transition.ok) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Illegal risk cycle transition: ${transition.message}`, at, configSnapshotId })
    }
    const resolved = transition.to
    const updated = riskCycleSchema.parse({
      ...cycle,
      status: resolved,
      ...(resolved === 'RECOVERED'
        ? { closureSource: transition.row.closureSource ?? 'UNKNOWN_RESOLVE', closedAt: at }
        : {}),
      updatedAt: at,
      auditRef: auditId,
      ...(configSnapshotId === null ? {} : { configSnapshotId }),
    })
    tx.putRiskCycle(updated)
    const event = tx.getRiskEvent(cycle.riskEventId)
    if (event !== null) {
      const activeRiskCycleId = resolved === 'RECOVERED' && event.activeRiskCycleId === cycle.riskCycleId
        ? null
        : event.activeRiskCycleId === null || event.activeRiskCycleId === undefined
          ? cycle.riskCycleId
          : event.activeRiskCycleId
      tx.putRiskEvent(riskEventSchema.parse({ ...event, activeRiskCycleId, updatedAt: at, auditRef: auditId }))
    }
    tx.insertRiskCycleTransition({
      transitionId: idGenerator.nextId('transition'),
      riskCycleId: cycle.riskCycleId,
      fromStatus: cycle.status,
      toStatus: resolved,
      trigger: eventName,
      closureSource: resolved === 'RECOVERED' ? (transition.row.closureSource ?? 'UNKNOWN_RESOLVE') : null,
      reopenSource: null,
      reason: payload.basis,
      actor: command.operator,
      auditRef: auditId,
      occurredAt: at,
    })
    return succeedInTransaction({
      tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
      afterState: { status: resolved, resolution: payload.resolution, basis: payload.basis, version: version + 1 },
      result: { riskCycleId: cycle.riskCycleId, status: resolved, resolution: payload.resolution },
    })
  })
}

const handleCycleCatchup: AdminCommandHandler = async (context) => {
  const { command, clock, idGenerator } = context
  const persistence = requirePersistence(context)
  const payload = cycleCatchupPayloadSchema.parse(command.payload)
  const active = await context.configService.getActiveSnapshot()
  const configSnapshotId = active?.configSnapshotId ?? null
  const businessConfig: BusinessConfig | null = context.configService.getActiveBusinessConfig()
  return persistence.runWriteTransaction((tx) => {
    const at = clock.now()
    const auditId = idGenerator.nextId('audit')
    const action = 'inspection_cycle.catchup'
    const objectRefs: ObjectRef[] = [{ type: 'schedule', id: command.targetId }]
    const beforeState = { activeConfigVersion: active?.version ?? null }
    if (active === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: 'Active configuration snapshot is unavailable', at, configSnapshotId })
    }
    if (active.version !== command.expectedVersion) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Expected configuration version ${command.expectedVersion} but found ${active.version}`, at, configSnapshotId })
    }
    if (businessConfig === null || businessConfig.schedule.scheduleId !== command.targetId) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'NOT_FOUND', message: `Schedule not found: ${command.targetId}`, at, configSnapshotId })
    }
    const startMs = Date.parse(payload.windowStart)
    const endMs = Date.parse(payload.windowEnd)
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'VALIDATION_ERROR', message: 'windowEnd must be after windowStart', at, configSnapshotId })
    }
    const idempotencyKeyHash = computeIdempotencyKeyHash('inspection_cycle', {
      scheduleId: command.targetId,
      windowStart: payload.windowStart,
      windowEnd: payload.windowEnd,
    })
    const existing = tx.getInspectionCycleByIdempotencyKey(idempotencyKeyHash)
    if (existing !== null) {
      return succeedInTransaction({
        tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
        afterState: { cycleId: existing.cycleId, created: false, snapshotId: existing.snapshotId },
        result: {
          cycleId: existing.cycleId,
          scheduleId: existing.scheduleId,
          windowStart: existing.windowStart,
          windowEnd: existing.windowEnd,
          status: existing.status,
          snapshotId: existing.snapshotId,
          idempotencyKeyHash,
          created: false,
        },
      })
    }
    const cycleId = idGenerator.nextId('inspection-cycle')
    const expectedComponents = [...new Set(businessConfig.targets.flatMap(target => target.components))]
    const cycle: InspectionCycle = inspectionCycleSchema.parse({
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: auditId,
      configSnapshotId: active.configSnapshotId,
      cycleId,
      scheduleId: command.targetId,
      windowStart: payload.windowStart,
      windowEnd: payload.windowEnd,
      triggerType: 'BACKFILL',
      status: 'PENDING',
      snapshotId: active.configSnapshotId,
      scheduleSnapshotHash: active.scheduleSnapshotHash,
      expectedComponents,
      taskIds: [],
      createdBy: 'ADMIN',
      idempotencyKeyHash,
      catchUp: true,
      missedReason: payload.reason,
    })
    tx.putInspectionCycle(cycle)
    return succeedInTransaction({
      tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
      afterState: { cycleId, scheduleId: command.targetId, windowStart: payload.windowStart, windowEnd: payload.windowEnd, status: 'PENDING', created: true, snapshotId: active.configSnapshotId, reason: payload.reason },
      result: {
        cycleId,
        scheduleId: command.targetId,
        windowStart: payload.windowStart,
        windowEnd: payload.windowEnd,
        status: 'PENDING',
        snapshotId: active.configSnapshotId,
        idempotencyKeyHash,
        created: true,
      },
    })
  })
}

const handleTaskCancel: AdminCommandHandler = async (context) => {
  const { command, clock, idGenerator } = context
  const persistence = requirePersistence(context)
  const payload = taskCancelPayloadSchema.parse(command.payload)
  const active = await context.configService.getActiveSnapshot()
  const configSnapshotId = active?.configSnapshotId ?? null
  return persistence.runWriteTransaction((tx) => {
    const at = clock.now()
    const auditId = idGenerator.nextId('audit')
    const action = 'task.cancel'
    const objectRefs: ObjectRef[] = [{ type: 'task', id: command.targetId }]
    const task = tx.getTask(command.targetId)
    if (task === null) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState: null, code: 'NOT_FOUND', message: `Task not found: ${command.targetId}`, at, configSnapshotId })
    }
    const beforeState = { status: task.status, version: task.version }
    if (task.version !== command.expectedVersion) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Expected task version ${command.expectedVersion} but found ${task.version}`, at, configSnapshotId })
    }
    if (task.status !== 'QUEUED' && task.status !== 'RUNNING') {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Task in status ${task.status} cannot be cancelled`, at, configSnapshotId })
    }
    const transition = applyTransition(TASK_TRANSITIONS, task.status, 'CANCEL')
    if (!transition.ok) {
      return rejectInTransaction({ tx, command, auditId, action, objectRefs, beforeState, code: 'CONFLICT', message: `Illegal task transition: ${transition.message}`, at, configSnapshotId })
    }
    const requested = taskSchema.parse({
      ...task,
      cancelRequestedAt: at,
      cancelReason: payload.reason,
      version: task.version + 1,
      updatedAt: at,
      auditRef: auditId,
      ...(configSnapshotId === null ? {} : { configSnapshotId }),
    })
    tx.putTask(requested)
    const requestAuditId = idGenerator.nextId('audit')
    const requestRecord: AuditRecord = buildAuditRecord({
      auditId: requestAuditId,
      actorType: 'ADMIN',
      actorId: command.operator,
      action: 'task.cancel_requested',
      objectRefs,
      paramsHash: command.payloadHash,
      resultStatus: 'SUCCESS',
      at,
      traceId: command.commandId,
      requestId: command.commandId,
      configSnapshotId,
      beforeState: { status: task.status },
      afterState: { cancelRequestedAt: at, cancelReason: payload.reason },
    })
    tx.insertAuditRecord(requestRecord)
    return succeedInTransaction({
      tx, command, auditId, action, objectRefs, beforeState, at, configSnapshotId,
      afterState: { status: requested.status, cancelRequestedAt: at, cancelReason: payload.reason, version: requested.version },
      result: {
        taskId: task.taskId,
        status: requested.status,
        cancelRequestedAt: at,
        cancelReason: payload.reason,
        version: requested.version,
      },
    })
  })
}

/** Dispatch registry mapping every administrator operation to its application-layer handler. */
export const ADMIN_COMMAND_HANDLERS: Readonly<Record<AdminOperationType, AdminCommandHandler>> = {
  PROPOSAL_REVIEW_RECORD: handleProposalReviewRecord,
  RISK_CYCLE_CLOSE: handleRiskCycleClose,
  RISK_CYCLE_REOPEN: handleRiskCycleReopen,
  RISK_CYCLE_OBSERVE_START: handleRiskCycleObserveStart,
  UNKNOWN_RESOLVE: handleUnknownResolve,
  CYCLE_CATCHUP: handleCycleCatchup,
  TASK_CANCEL: handleTaskCancel,
  CONFIG_RELOAD: handleConfigReload,
  CONFIG_ROLLBACK: handleConfigRollback,
}

/**
 * Resolve the handler for one administrator operation.
 * @param operationType - administrator operation type.
 * @returns handler registered for the operation.
 */
export function resolveAdminCommandHandler(operationType: AdminOperationType): AdminCommandHandler {
  return ADMIN_COMMAND_HANDLERS[operationType]
}
