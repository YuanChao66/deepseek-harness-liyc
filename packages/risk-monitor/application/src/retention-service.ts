/** Retention enforcement: archives and deletes expired Evidence with audit records and purges expired PII tokens. */
import type { BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { buildAuditRecord, hashAuditParams } from './audit.ts'
import type { PersistencePort } from './persistence.ts'
import type {
  AuditPort,
  ClockPort,
  EvidenceArchivePort,
  IdGeneratorPort,
  LoggerPort,
  PiiVaultPort,
  RetentionPort,
  RetentionRunResult,
} from './ports.ts'

/** Dependencies for retention enforcement. */
export interface RetentionServiceOptions {
  /** Authoritative persistence port. */
  readonly persistence: Pick<PersistencePort, 'listEvidenceOlderThan' | 'deleteEvidenceWithAudit'>
  /** Audit sink used for retention audit records. */
  readonly audit: AuditPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger. */
  readonly logger: LoggerPort
  /** Archive sink written before physical deletion. */
  readonly archive: EvidenceArchivePort
  /** Current active business configuration, or null before activation. */
  readonly businessConfig: () => BusinessConfig | null
  /** PII vault for token expiry deletion. */
  readonly vault: PiiVaultPort
}

/** Retention service implementing Evidence expiry deletion, archiving, and PII token purge. */
export class RetentionService implements RetentionPort {
  private readonly options: RetentionServiceOptions

  /**
   * Create a retention service.
   * @param options - retention dependencies.
   */
  constructor(options: RetentionServiceOptions) {
    this.options = options
  }

  /**
   * Archive and delete expired Evidence versions with audit records, then purge expired PII vault tokens.
   * @returns counts, archive details, and purged token identifiers.
   */
  async run(): Promise<RetentionRunResult> {
    const config = this.options.businessConfig()
    if (config === null) throw new HarnessError('Business configuration is not active', 'PLUGIN_NOT_READY')
    const now = this.options.clock.now()
    const cutoff = new Date(Date.parse(now) - config.retention.evidenceDays * 86_400_000).toISOString()
    const expired = await this.options.persistence.listEvidenceOlderThan(cutoff)
    let archive: RetentionRunResult['archive'] = null
    let deleted = 0
    if (expired.length > 0) {
      archive = await this.options.archive.archiveEvidence(expired, now)
      for (const evidence of expired) {
        const auditId = this.options.idGenerator.nextId('audit')
        const paramsHash = hashAuditParams({
          evidenceId: evidence.evidenceId,
          version: evidence.version,
          cutoff,
          archiveHash: archive.hash,
        })
        const record = buildAuditRecord({
          auditId,
          actorType: 'SYSTEM',
          actorId: 'risk-monitor-retention',
          action: 'retention.evidence.delete',
          objectRefs: [{ type: 'evidence', id: `${evidence.evidenceId}:${evidence.version}` }],
          paramsHash,
          resultStatus: 'SUCCESS',
          at: now,
          traceId: auditId,
          requestId: auditId,
          configSnapshotId: null,
          beforeState: {
            evidenceId: evidence.evidenceId,
            version: evidence.version,
            riskEventId: evidence.riskEventId,
            riskCycleId: evidence.riskCycleId,
            appendedAt: evidence.appendedAt,
          },
          afterState: {
            evidenceId: evidence.evidenceId,
            version: evidence.version,
            riskEventId: evidence.riskEventId,
            riskCycleId: evidence.riskCycleId,
            reason: 'retention_expired',
            archiveHash: archive.hash,
          },
          piiLevel: evidence.piiLevel,
        })
        const removed = await this.options.persistence.deleteEvidenceWithAudit(evidence.evidenceId, evidence.version, record)
        if (removed) {
          deleted += 1
          await this.options.audit.write(record)
        }
      }
    }
    const expiredTokens = this.options.vault.listExpiredTokens(now)
    const purgedTokens: string[] = []
    if (expiredTokens.length > 0) {
      const auditId = this.options.idGenerator.nextId('audit')
      const record = buildAuditRecord({
        auditId,
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-retention',
        action: 'retention.pii_vault.purge',
        objectRefs: expiredTokens.map(token => ({ type: 'pii_token', id: token })),
        paramsHash: hashAuditParams({ purgedTokens: expiredTokens }),
        resultStatus: 'SUCCESS',
        at: now,
        traceId: auditId,
        requestId: auditId,
        configSnapshotId: null,
        beforeState: { tokenCount: expiredTokens.length },
        afterState: { purgedTokens: expiredTokens },
        piiLevel: 'TOKENIZED',
      })
      await this.options.audit.write(record)
      for (const token of expiredTokens) {
        if (this.options.vault.deleteToken(token)) purgedTokens.push(token)
      }
    }
    const result: RetentionRunResult = {
      expiredEvidence: expired.length,
      deletedEvidence: deleted,
      archive,
      purgedTokens,
    }
    this.options.logger.info('risk-monitor retention run completed', {
      traceId: null,
      correlationId: null,
      expiredEvidence: result.expiredEvidence,
      deletedEvidence: result.deletedEvidence,
      purgedTokenCount: result.purgedTokens.length,
      archiveHash: result.archive?.hash ?? null,
    })
    return result
  }
}
