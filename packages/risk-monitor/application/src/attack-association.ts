/**
 * Attack-event association service: creates or reuses AttackEvents from rule
 * hits, appends manual links, invalidates links, and derives AttackEvent state
 * from the linked risk events and cycles. AttackEvents never replace or
 * overwrite RiskEvents or RiskCycles.
 */
import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  activeAttackEventLinks,
  attackEventLinkSchema,
  attackEventSchema,
  canonicalizeJson,
  deriveLinkedAttackEventState,
  invalidateAttackEventLinkInputSchema,
  linkAttackEventInputSchema,
  linkedRiskEventIds,
  selectAttackAssociationCandidate,
  type AttackEvent,
  type AttackEventLink,
  type AuditRecord,
  type LinkedAttackEventState,
  type RiskCycle,
  type RiskEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { RiskMonitorRiskError } from './errors.ts'
import { PersistenceTransactionCoordinator, type PersistenceWriteTransaction } from './persistence.ts'
import type { AuditPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'

/** Dependencies of the attack-event association service. */
export interface AttackEventServiceDeps {
  /** Transactional persistence coordinator. */
  readonly persistence: PersistenceTransactionCoordinator
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Durable audit sink for rejected administrator operations. */
  readonly audit: AuditPort
  /** Structured logger. */
  readonly logger?: LoggerPort
}

/** Input for planning an automatic association from a rule-hit evaluation. */
export interface RuleHitAssociationInput {
  /** Risk event created or updated by the evaluation. */
  readonly riskEvent: RiskEvent
  /** Risk cycle created or updated by the evaluation. */
  readonly riskCycle: RiskCycle
  /** Configured attack type. */
  readonly attackType: string
  /** Configured link basis. */
  readonly basis: string
  /** Configured link confidence in [0, 1]. */
  readonly confidence: number
  /** Reuse window in milliseconds. */
  readonly windowMs: number
  /** Evidence id appended to the attack event, when the evaluation produced one. */
  readonly evidenceRef?: string | null
  /** Evaluation timestamp. */
  readonly at: string
  /** Canonical hash of the evaluation input. */
  readonly paramsHash: string
  /** Config snapshot pinned to the evaluation. */
  readonly configSnapshotId?: string | null
}

/** Planned automatic association: attack event, optional new link, and audit record. */
export interface RuleHitAssociationPlan {
  /** Attack event to write in the risk aggregate commit. */
  readonly attackEvent: AttackEvent
  /** New automatic link to append, or null when the risk event is already linked. */
  readonly link: AttackEventLink | null
  /** Audit record for the association. */
  readonly audit: AuditRecord
}

/** Result of a manual link or link invalidation operation. */
export interface AttackEventLinkResult {
  /** Attack event after recomputing derived state. */
  readonly attackEvent: AttackEvent
  /** Created or invalidated link. */
  readonly link: AttackEventLink
  /** Audit reference for the operation. */
  readonly auditRef: string
}

interface ParsedIssueSource {
  readonly issues: readonly { readonly path: readonly PropertyKey[]; readonly message: string }[]
}

function formatIssues(error: ParsedIssueSource): string {
  return error.issues.map(issue => `${issue.path.map(part => String(part)).join('.') || '$'}: ${issue.message}`).join('; ')
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value)).digest('hex')
}

function latestTimestamp(first: string, second: string): string {
  return Date.parse(first) >= Date.parse(second) ? first : second
}

function mergeUnique(existing: readonly string[], added: readonly string[]): string[] {
  return [...new Set([...existing, ...added])]
}

/**
 * Manage AttackEvents and their links. Automatic links come from configured
 * rule-hit association; manual links and invalidations require an operator
 * and reason and are audited.
 */
export class AttackEventService {
  private readonly persistence: PersistenceTransactionCoordinator
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort
  private readonly audit: AuditPort
  private readonly logger: LoggerPort | undefined

  /**
   * Create the attack-event association service.
   * @param deps - service dependencies.
   */
  constructor(deps: AttackEventServiceDeps) {
    this.persistence = deps.persistence
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
    this.audit = deps.audit
    this.logger = deps.logger
  }

  /**
   * Plan the automatic association for one rule-hit evaluation inside the
   * caller's write transaction. Reuses an open attack event of the same type
   * whose last-seen time is within the window, otherwise creates one. An
   * existing active link for the risk event is never duplicated, so automatic
   * association never overrides or replaces a manual link.
   * @param tx - write transaction shared with the risk aggregate commit.
   * @param input - evaluation facts and association config.
   * @returns attack event, optional new automatic link, and audit record.
   */
  planRuleHitAssociation(tx: PersistenceWriteTransaction, input: RuleHitAssociationInput): RuleHitAssociationPlan {
    const at = input.at
    const auditId = this.idGenerator.nextId('audit')
    const evidenceRefs = input.evidenceRef === null || input.evidenceRef === undefined ? [] : [input.evidenceRef]
    const linkedAttackEventIds = activeAttackEventLinks(
      tx.listAttackEventLinksForRiskEvent(input.riskEvent.riskEventId),
    ).map(link => link.attackEventId)
    const existing = selectAttackAssociationCandidate(
      tx.listAttackEventsByType(input.attackType),
      input.attackType,
      at,
      input.windowMs,
      linkedAttackEventIds,
    )
    if (existing === null) {
      const attackEventId = this.idGenerator.nextId('ae')
      const link = this.autoLink(attackEventId, input, auditId)
      const state = this.deriveState(tx, [link], { riskEvent: input.riskEvent, riskCycle: input.riskCycle })
      const fields = {
        schemaVersion: CONTRACT_SCHEMA_VERSION,
        createdAt: at,
        updatedAt: at,
        piiLevel: 'NONE' as const,
        auditRef: auditId,
        attackEventId,
        attackType: input.attackType,
        riskEventIds: [...state.riskEventIds],
        firstSeenAt: at,
        lastSeenAt: at,
        severity: state.severity,
        evidenceRefs,
        status: state.status,
        closedAt: state.closedAt,
      }
      const attackEvent = attackEventSchema.parse(
        input.configSnapshotId === null || input.configSnapshotId === undefined
          ? fields
          : { ...fields, configSnapshotId: input.configSnapshotId },
      )
      const audit = this.auditRecord({
        action: 'attack.association',
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-evaluator',
        auditId,
        at,
        paramsHash: input.paramsHash,
        configSnapshotId: input.configSnapshotId ?? null,
        beforeState: null,
        afterState: {
          attackEventId,
          attackType: input.attackType,
          riskEventId: input.riskEvent.riskEventId,
          linkId: link.linkId,
          linkSource: link.source,
          status: attackEvent.status,
          severity: attackEvent.severity,
          riskEventIds: attackEvent.riskEventIds,
        },
      })
      return { attackEvent, link, audit }
    }
    const links = tx.listAttackEventLinks(existing.attackEventId)
    const alreadyLinked = activeAttackEventLinks(links).some(link => link.riskEventId === input.riskEvent.riskEventId)
    const link = alreadyLinked ? null : this.autoLink(existing.attackEventId, input, auditId)
    const allLinks = link === null ? links : [...links, link]
    const state = this.deriveState(tx, allLinks, { riskEvent: input.riskEvent, riskCycle: input.riskCycle })
    const attackEvent = attackEventSchema.parse({
      ...existing,
      riskEventIds: [...state.riskEventIds],
      lastSeenAt: latestTimestamp(existing.lastSeenAt, at),
      severity: state.severity,
      evidenceRefs: mergeUnique(existing.evidenceRefs, evidenceRefs),
      status: state.status,
      closedAt: state.closedAt,
      updatedAt: at,
      auditRef: auditId,
    })
    const audit = this.auditRecord({
      action: 'attack.association',
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-evaluator',
      auditId,
      at,
      paramsHash: input.paramsHash,
      configSnapshotId: input.configSnapshotId ?? null,
      beforeState: {
        attackEventId: existing.attackEventId,
        lastSeenAt: existing.lastSeenAt,
        status: existing.status,
        riskEventIds: existing.riskEventIds,
      },
      afterState: {
        attackEventId: attackEvent.attackEventId,
        attackType: input.attackType,
        riskEventId: input.riskEvent.riskEventId,
        linkId: link?.linkId ?? null,
        linkSource: link?.source ?? null,
        status: attackEvent.status,
        severity: attackEvent.severity,
        riskEventIds: attackEvent.riskEventIds,
      },
    })
    return { attackEvent, link, audit }
  }

  /**
   * Manually link a risk event to an attack event with an operator and reason.
   * @param rawInput - manual link request validated against the contract schema.
   * @returns attack event after derivation, the manual link, and audit reference.
   */
  async linkRiskEvent(rawInput: unknown): Promise<AttackEventLinkResult> {
    const parsed = linkAttackEventInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      const at = this.clock.now()
      const auditId = this.idGenerator.nextId('audit')
      const message = formatIssues(parsed.error)
      await this.writeRejectedAudit('attack.link', 'unknown', at, auditId, rawInput, message)
      throw new RiskMonitorRiskError(`Invalid attack.link input: ${message}`, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const input = parsed.data
    const paramsHash = sha256Json(input)
    try {
      return await this.persistence.runWriteTransaction((tx) => {
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        const attackEvent = tx.getAttackEvent(input.attackEventId)
        if (attackEvent === null) {
          throw new RiskMonitorRiskError(
            `Attack event ${input.attackEventId} not found`,
            'RISK_MONITOR_ATTACK_EVENT_NOT_FOUND',
          )
        }
        const riskEvent = tx.getRiskEvent(input.riskEventId)
        if (riskEvent === null) {
          throw new RiskMonitorRiskError(`Risk event ${input.riskEventId} not found`, 'RISK_MONITOR_RISK_EVENT_NOT_FOUND')
        }
        const links = tx.listAttackEventLinks(attackEvent.attackEventId)
        if (links.some(item => !item.invalidated && item.source === 'MANUAL' && item.riskEventId === riskEvent.riskEventId)) {
          throw new RiskMonitorRiskError(
            `Attack event ${attackEvent.attackEventId} already has an active manual link to risk event ${riskEvent.riskEventId}`,
            'RISK_MONITOR_ATTACK_LINK_EXISTS',
          )
        }
        const link = attackEventLinkSchema.parse({
          schemaVersion: CONTRACT_SCHEMA_VERSION,
          createdAt: at,
          updatedAt: at,
          piiLevel: 'NONE',
          auditRef: auditId,
          linkId: this.idGenerator.nextId('ael'),
          attackEventId: attackEvent.attackEventId,
          riskEventId: riskEvent.riskEventId,
          basis: input.basis,
          confidence: input.confidence,
          validFrom: at,
          validTo: null,
          source: 'MANUAL',
          invalidated: false,
        })
        const state = this.deriveState(tx, [...links, link])
        const updated = attackEventSchema.parse({
          ...attackEvent,
          riskEventIds: [...state.riskEventIds],
          lastSeenAt: latestTimestamp(attackEvent.lastSeenAt, at),
          severity: state.severity,
          status: state.status,
          closedAt: state.closedAt,
          updatedAt: at,
          auditRef: auditId,
        })
        const audit = this.auditRecord({
          action: 'attack.link',
          actorType: 'ADMIN',
          actorId: input.operator,
          auditId,
          at,
          paramsHash,
          objectRefs: [
            { type: 'AttackEvent', id: attackEvent.attackEventId },
            { type: 'AttackEventLink', id: link.linkId },
          ],
          beforeState: {
            attackEventId: attackEvent.attackEventId,
            status: attackEvent.status,
            severity: attackEvent.severity,
            riskEventIds: attackEvent.riskEventIds,
          },
          afterState: {
            attackEventId: updated.attackEventId,
            riskEventId: riskEvent.riskEventId,
            linkId: link.linkId,
            linkSource: link.source,
            basis: input.basis,
            confidence: input.confidence,
            status: updated.status,
            severity: updated.severity,
            riskEventIds: updated.riskEventIds,
            reason: input.reason,
          },
        })
        tx.putAttackEvent(updated)
        tx.insertAttackEventLink(link)
        tx.insertAuditRecord(audit)
        return { attackEvent: updated, link, auditRef: auditId }
      })
    } catch (error) {
      if (error instanceof HarnessError && error.code.startsWith('RISK_MONITOR_')) {
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        await this.writeRejectedAudit('attack.link', input.operator, at, auditId, input, error.message)
      }
      throw error
    }
  }

  /**
   * Invalidate an existing attack-event link and recompute the attack event
   * state from the remaining active links.
   * @param rawInput - invalidation request validated against the contract schema.
   * @returns attack event after derivation, the invalidated link, and audit reference.
   */
  async invalidateLink(rawInput: unknown): Promise<AttackEventLinkResult> {
    const parsed = invalidateAttackEventLinkInputSchema.safeParse(rawInput)
    if (!parsed.success) {
      const at = this.clock.now()
      const auditId = this.idGenerator.nextId('audit')
      const message = formatIssues(parsed.error)
      await this.writeRejectedAudit('attack.link.invalidate', 'unknown', at, auditId, rawInput, message)
      throw new RiskMonitorRiskError(`Invalid attack.link.invalidate input: ${message}`, 'RISK_MONITOR_RISK_INPUT_INVALID')
    }
    const input = parsed.data
    const paramsHash = sha256Json(input)
    try {
      return await this.persistence.runWriteTransaction((tx) => {
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        const link = tx.getAttackEventLink(input.linkId)
        if (link === null) {
          throw new RiskMonitorRiskError(`Attack-event link ${input.linkId} not found`, 'RISK_MONITOR_ATTACK_LINK_NOT_FOUND')
        }
        if (link.invalidated) {
          throw new RiskMonitorRiskError(`Attack-event link ${link.linkId} is already invalidated`, 'RISK_MONITOR_ATTACK_LINK_STATE_INVALID')
        }
        const attackEvent = tx.getAttackEvent(link.attackEventId)
        if (attackEvent === null) {
          throw new RiskMonitorRiskError(
            `Attack event ${link.attackEventId} not found`,
            'RISK_MONITOR_ATTACK_EVENT_NOT_FOUND',
          )
        }
        const invalidated = attackEventLinkSchema.parse({
          ...link,
          invalidated: true,
          validTo: at,
          updatedAt: at,
          auditRef: auditId,
        })
        const links = tx.listAttackEventLinks(attackEvent.attackEventId).map(item => item.linkId === link.linkId ? invalidated : item)
        const state = this.deriveState(tx, links)
        const updated = attackEventSchema.parse({
          ...attackEvent,
          riskEventIds: [...state.riskEventIds],
          severity: state.severity,
          status: state.status,
          closedAt: state.closedAt,
          updatedAt: at,
          auditRef: auditId,
        })
        const audit = this.auditRecord({
          action: 'attack.link.invalidate',
          actorType: 'ADMIN',
          actorId: input.operator,
          auditId,
          at,
          paramsHash,
          objectRefs: [
            { type: 'AttackEvent', id: attackEvent.attackEventId },
            { type: 'AttackEventLink', id: link.linkId },
          ],
          beforeState: {
            attackEventId: attackEvent.attackEventId,
            status: attackEvent.status,
            severity: attackEvent.severity,
            riskEventIds: attackEvent.riskEventIds,
            linkInvalidated: link.invalidated,
          },
          afterState: {
            attackEventId: updated.attackEventId,
            linkId: link.linkId,
            linkInvalidated: true,
            validTo: at,
            status: updated.status,
            severity: updated.severity,
            riskEventIds: updated.riskEventIds,
            reason: input.reason,
          },
        })
        tx.putAttackEventLink(invalidated)
        tx.putAttackEvent(updated)
        tx.insertAuditRecord(audit)
        return { attackEvent: updated, link: invalidated, auditRef: auditId }
      })
    } catch (error) {
      if (error instanceof HarnessError && error.code.startsWith('RISK_MONITOR_')) {
        const at = this.clock.now()
        const auditId = this.idGenerator.nextId('audit')
        await this.writeRejectedAudit('attack.link.invalidate', input.operator, at, auditId, input, error.message)
      }
      throw error
    }
  }

  /** Build a new automatic link for the configured attack type. */
  private autoLink(attackEventId: string, input: RuleHitAssociationInput, auditId: string): AttackEventLink {
    return attackEventLinkSchema.parse({
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: input.at,
      updatedAt: input.at,
      piiLevel: 'NONE',
      auditRef: auditId,
      linkId: this.idGenerator.nextId('ael'),
      attackEventId,
      riskEventId: input.riskEvent.riskEventId,
      basis: input.basis,
      confidence: input.confidence,
      validFrom: input.at,
      validTo: null,
      source: 'AUTO',
      invalidated: false,
    })
  }

  /** Derive attack-event state from active links, reading risk events and cycles from the transaction. */
  private deriveState(
    tx: PersistenceWriteTransaction,
    links: readonly AttackEventLink[],
    overrides: { readonly riskEvent?: RiskEvent; readonly riskCycle?: RiskCycle } = {},
  ): LinkedAttackEventState {
    const riskEventIds = linkedRiskEventIds(links)
    const riskEvents: RiskEvent[] = []
    const cycles: RiskCycle[] = []
    for (const riskEventId of riskEventIds) {
      const overrideEvent = overrides.riskEvent !== undefined && overrides.riskEvent.riskEventId === riskEventId
        ? overrides.riskEvent
        : null
      const riskEvent = overrideEvent ?? tx.getRiskEvent(riskEventId)
      if (riskEvent !== null) riskEvents.push(riskEvent)
      const stored = tx.listRiskCycles(riskEventId)
      const overrideCycle = overrides.riskCycle !== undefined && overrides.riskCycle.riskEventId === riskEventId
        ? overrides.riskCycle
        : null
      const merged = stored.filter(cycle => cycle.riskCycleId !== overrideCycle?.riskCycleId)
      if (overrideCycle !== null) merged.push(overrideCycle)
      cycles.push(...merged)
    }
    return deriveLinkedAttackEventState(links, riskEvents, cycles)
  }

  /** Build and validate a contract audit record. */
  private auditRecord(input: {
    action: string
    actorType: 'AGENT' | 'ADMIN' | 'SYSTEM'
    actorId: string
    auditId: string
    at: string
    paramsHash: string
    resultStatus?: 'SUCCESS' | 'REJECTED'
    configSnapshotId?: string | null
    beforeState?: Record<string, unknown> | null
    afterState?: Record<string, unknown> | null
    objectRefs?: readonly { type: string; id: string; version?: number }[]
  }): AuditRecord {
    return buildAuditRecord({
      auditId: input.auditId,
      actorType: input.actorType,
      actorId: input.actorId,
      action: input.action,
      objectRefs: input.objectRefs ?? [],
      paramsHash: input.paramsHash,
      resultStatus: input.resultStatus ?? 'SUCCESS',
      at: input.at,
      traceId: input.auditId,
      requestId: input.auditId,
      configSnapshotId: input.configSnapshotId ?? null,
      beforeState: input.beforeState ?? null,
      afterState: input.afterState ?? null,
    })
  }

  /** Write a rejected-operation audit record without masking the rejection. */
  private async writeRejectedAudit(
    action: string,
    operator: string,
    at: string,
    auditId: string,
    params: unknown,
    message: string,
  ): Promise<void> {
    try {
      const record = this.auditRecord({
        action,
        actorType: 'ADMIN',
        actorId: operator,
        auditId,
        at,
        paramsHash: sha256Json(params ?? null),
        resultStatus: 'REJECTED',
        beforeState: null,
        afterState: { error: message },
      })
      await this.audit.write(record)
    } catch (auditError) {
      this.logger?.error('Failed to write rejected attack association audit', { action, error: errorMessage(auditError) })
    }
  }
}
