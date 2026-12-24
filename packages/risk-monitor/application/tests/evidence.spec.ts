import { describe, expect, it } from 'vitest'
import type {
  Evidence,
  Outbox,
  PiiConfig,
  RiskCycle,
  RiskEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  EVIDENCE_APPEND_AUDIT_ACTION,
  EVIDENCE_OUTBOX_EVENT_TYPE,
  EVIDENCE_SUMMARY_MAX_LENGTH,
  InMemoryEvidenceVault,
  buildEvidenceAuditRecord,
  buildEvidenceOutbox,
  buildEvidenceVersion,
  computeEvidenceContentHash,
  prepareEvidence,
  prepareEvidenceSummary,
  validateEvidenceContentRef,
  type EvidenceDraft,
  type EvidencePrepareContext,
} from '../src/evidence.ts'
import { RiskMonitorEvidenceError } from '../src/errors.ts'

const T0 = '2026-01-01T00:00:00.000Z'
const T1 = '2026-01-01T00:05:00.000Z'

const PII: PiiConfig = {
  classes: [
    { piiClass: 'ACCOUNT', fields: ['accountId', 'email'], redaction: 'MASK', retentionDays: null },
    { piiClass: 'PHONE', fields: ['phone'], redaction: 'TOKENIZE', retentionDays: 30 },
  ],
}

const VAULT = new InMemoryEvidenceVault('test-secret')

function dataQuality(): Evidence['dataQuality'] {
  return {
    status: 'NORMAL',
    completeness: 1,
    freshness: null,
    parseErrorRate: 0,
    missingFields: [],
    reasons: [],
    sampledAt: T0,
  }
}

function riskEvent(): RiskEvent {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-risk-event-1',
    riskEventId: 'risk-event-1',
    subjectType: 'ACCOUNT',
    subjectId: 'account-1',
    riskType: 'BR-001',
    firstDetectedAt: T0,
    lastDetectedAt: T0,
    currentSeverity: 'HIGH',
    activeRiskCycleId: 'risk-cycle-1',
    riskCycleIds: ['risk-cycle-1'],
    dataQuality: dataQuality(),
    sourceRefs: ['source:mysql'],
  }
}

function riskCycle(): RiskCycle {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-risk-cycle-1',
    riskCycleId: 'risk-cycle-1',
    riskEventId: 'risk-event-1',
    windowStart: T0,
    windowEnd: T1,
    status: 'TRIGGERED',
    score: 80,
    severity: 'HIGH',
    consecutiveNoHitWindows: 0,
    requiredNoHitWindows: 2,
    dataQualityStreak: ['NORMAL'],
    snapshotId: 'snapshot-1',
  }
}

function draft(overrides: Partial<EvidenceDraft> = {}): EvidenceDraft {
  return {
    evidenceId: 'evidence-1',
    riskEventId: 'risk-event-1',
    riskCycleId: 'risk-cycle-1',
    evidenceType: 'RULE_HIT',
    ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
    metricRefs: [{ metricId: 'metric-1', metricVersion: '1', calculationVersion: '1' }],
    calculationVersion: '1',
    keyInputSnapshotRef: 'snapshot-input-1',
    relationRefs: [],
    sourceRefs: ['source:mysql'],
    summary: 'Rule hit summary',
    contentRef: 'content-1',
    content: 'evidence-content',
    dataQuality: dataQuality(),
    computedAt: T0,
    ruleSetVersion: '1',
    scoreFormulaVersion: '1',
    ...overrides,
  }
}

function context(overrides: Partial<EvidencePrepareContext> = {}): EvidencePrepareContext {
  return {
    pii: PII,
    vault: VAULT,
    existing: [],
    now: T0,
    actorId: 'system',
    ...overrides,
  }
}

function evidenceFixture(overrides: Partial<Evidence> = {}): Evidence {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-evidence-evidence-1-v1',
    evidenceId: 'evidence-1',
    riskEventId: 'risk-event-1',
    riskCycleId: 'risk-cycle-1',
    evidenceType: 'RULE_HIT',
    ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
    metricRefs: [{ metricId: 'metric-1', metricVersion: '1', calculationVersion: '1' }],
    calculationVersion: '1',
    keyInputSnapshotRef: 'snapshot-input-1',
    relationRefs: [],
    sourceRefs: ['source:mysql'],
    summary: 'Rule hit summary',
    contentRef: 'content-1',
    contentHash: computeEvidenceContentHash('evidence-content'),
    dataQuality: dataQuality(),
    computedAt: T0,
    ruleSetVersion: '1',
    scoreFormulaVersion: '1',
    version: 1,
    appendedAt: T0,
    ...overrides,
  }
}

describe('evidence content reference and hash', () => {
  it('accepts controlled references and rejects traversal, raw content, and unknown prefixes', () => {
    expect(() => validateEvidenceContentRef('content-1')).not.toThrow()
    expect(() => validateEvidenceContentRef('evidence/risk-event-1/1')).not.toThrow()
    expect(() => validateEvidenceContentRef('blobs/abc')).not.toThrow()
    for (const invalid of ['', '../secret', 'evidence/../x', 'unknown/x', 'content 1', 'content\n1', 'a'.repeat(257)]) {
      expect(() => validateEvidenceContentRef(invalid)).toThrow(RiskMonitorEvidenceError)
    }
  })

  it('computes content hashes and detects a mismatched precomputed hash', async () => {
    const hash = computeEvidenceContentHash('evidence-content')
    expect(hash).toMatch(/^[0-9a-f]{64}$/u)
    expect(computeEvidenceContentHash('other-content')).not.toBe(hash)

    const prepared = await prepareEvidence(draft({ contentHash: hash }), context())
    expect(prepared.evidence.contentHash).toBe(hash)
    expect(prepared.evidence.contentRef).toBe('content-1')
    expect('content' in prepared.evidence).toBe(false)

    await expect(prepareEvidence(draft({ contentHash: 'b'.repeat(64) }), context())).rejects.toThrow(RiskMonitorEvidenceError)
    const withoutContent: { -readonly [K in keyof EvidenceDraft]: EvidenceDraft[K] } = {
      ...draft({ contentHash: 'not-a-hash' }),
    }
    delete withoutContent.content
    await expect(prepareEvidence(withoutContent, context())).rejects.toThrow(
      RiskMonitorEvidenceError,
    )
  })

  it('treats a changed content hash as a new append rather than an overwrite', async () => {
    const first = await prepareEvidence(draft(), context())
    expect(first.replay).toBe(false)
    expect(first.evidence.version).toBe(1)

    const second = await prepareEvidence(
      draft({ content: 'changed-content', summary: 'Rule hit summary changed' }),
      context({ existing: [first.evidence], now: T1 }),
    )
    expect(second.replay).toBe(false)
    expect(second.evidence.version).toBe(2)
    expect(second.evidence.supersedes).toBe('evidence-1@1')
    expect(second.evidence.contentHash).not.toBe(first.evidence.contentHash)
    expect(second.evidence.appendedAt).toBe(T1)
  })
})

describe('evidence summary bounds, redaction, and raw-content rejection', () => {
  it('accepts a summary at the 512-character limit and rejects one above it', async () => {
    const atLimit = 'a'.repeat(EVIDENCE_SUMMARY_MAX_LENGTH)
    const prepared = await prepareEvidence(draft({ summary: atLimit }), context())
    expect(prepared.evidence.summary).toHaveLength(EVIDENCE_SUMMARY_MAX_LENGTH)
    expect(prepared.evidence.summary).toBe(atLimit)

    await expect(prepareEvidence(draft({ summary: 'a'.repeat(EVIDENCE_SUMMARY_MAX_LENGTH + 1) }), context())).rejects.toThrow(
      RiskMonitorEvidenceError,
    )
  })

  it('masks and tokenizes configured PII fields through the vault and never stores plaintext', async () => {
    const result = await prepareEvidenceSummary(
      'accountId=acct-123 email=alice@example.com phone=13800138000',
      PII,
      VAULT,
      'evidence-1',
    )
    expect(result.summary).not.toContain('acct-123')
    expect(result.summary).not.toContain('alice@example.com')
    expect(result.summary).not.toContain('13800138000')
    expect(result.summary).toContain('accountId=***')
    expect(result.summary).toContain('email=***')
    expect(result.summary).toMatch(/phone=tok_[0-9a-f]{24}/u)
    expect(result.piiLevel).toBe('TOKENIZED')
    expect(result.redactedFieldCount).toBe(3)
    expect(VAULT.tokenCount).toBe(1)
    expect(VAULT.maskCount).toBe(2)

    const token = result.summary.match(/tok_[0-9a-f]{24}/u)?.[0] ?? ''
    expect(VAULT.resolve(token)).toBe('13800138000')

    const maskedOnly = await prepareEvidenceSummary('accountId=acct-123', PII, VAULT, 'evidence-2')
    expect(maskedOnly.piiLevel).toBe('MASKED')
  })

  it('hashes configured PII fields through the vault without storing plaintext', async () => {
    const hashed: PiiConfig = {
      classes: [{ piiClass: 'ACCOUNT', fields: ['accountId'], redaction: 'HASH', retentionDays: null }],
    }
    const vault = new InMemoryEvidenceVault('test-secret')
    const result = await prepareEvidenceSummary('accountId=acct-123', hashed, vault, 'evidence-hash')
    expect(result.summary).toMatch(/accountId=h_[0-9a-f]{24}/u)
    expect(result.summary).not.toContain('acct-123')
    expect(result.piiLevel).toBe('MASKED')
    expect(result.redactedFieldCount).toBe(1)
    expect(vault.tokenCount).toBe(0)
  })

  it('rejects plaintext PII that survives when redaction is disabled', async () => {
    const noRedaction: PiiConfig = {
      classes: [{ piiClass: 'ACCOUNT', fields: ['email'], redaction: 'NONE', retentionDays: null }],
    }
    await expect(prepareEvidenceSummary('email=alice@example.com', noRedaction, VAULT, 'evidence-1')).rejects.toThrow(
      RiskMonitorEvidenceError,
    )
    await expect(prepareEvidence(draft({ summary: 'contact 13800138000' }), context())).rejects.toThrow(
      RiskMonitorEvidenceError,
    )
  })

  it('rejects raw log lines and raw SQL in summaries', async () => {
    const rejected = [
      'ERROR: connection refused',
      '[2026-01-01T00:00:00.000Z] login failed for account-1',
      'Traceback (most recent call last)',
      'at handler (server.ts:10:5)',
      'SELECT * FROM users WHERE id = 1',
      'INSERT INTO audit_log VALUES (1)',
      'UPDATE users SET admin = 1',
      'DELETE FROM sessions',
      'DROP TABLE users',
      'first line\nsecond line',
    ]
    for (const summary of rejected) {
      await expect(prepareEvidence(draft({ summary }), context())).rejects.toThrow(RiskMonitorEvidenceError)
    }
  })

  it('enforces the summary bound after redaction expands tokenized values', async () => {
    const tokenized = 'phone=13800138000'
    const raw = 'x'.repeat(EVIDENCE_SUMMARY_MAX_LENGTH - tokenized.length + 1) + tokenized
    await expect(prepareEvidence(draft({ summary: raw }), context())).rejects.toThrow(RiskMonitorEvidenceError)
  })
})

describe('evidence append-only versioning, audit, and outbox', () => {
  it('defaults the first version to 1 with no supersedes link and derives audit references', async () => {
    const prepared = await prepareEvidence(draft(), context({ actorId: 'collector', traceId: 'trace-9', requestId: 'request-9' }))
    expect(prepared.evidence.version).toBe(1)
    expect(prepared.evidence.supersedes).toBeUndefined()
    expect(prepared.evidence.auditRef).toBe('audit-evidence-evidence-1-v1')
    expect(prepared.audit.action).toBe(EVIDENCE_APPEND_AUDIT_ACTION)
    expect(prepared.audit.actorId).toBe('collector')
    expect(prepared.audit.actorType).toBe('AGENT')
    expect(prepared.audit.traceId).toBe('trace-9')
    expect(prepared.audit.requestId).toBe('request-9')
    expect(prepared.audit.objectRefs).toEqual([
      { type: 'evidence', id: 'evidence-1', version: 1 },
      { type: 'risk_event', id: 'risk-event-1' },
      { type: 'risk_cycle', id: 'risk-cycle-1' },
    ])
    expect(prepared.audit.afterState).toMatchObject({ evidenceId: 'evidence-1', version: 1, supersedes: null })
    expect(prepared.audit.beforeState).toBeNull()
    expect(prepared.audit.piiLevel).toBe('NONE')
    expect(prepared.audit.paramsHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(prepared.audit.traceId).not.toBe(prepared.audit.auditId)
  })

  it('replays an identical version instead of rewriting it', async () => {
    const first = await prepareEvidence(draft(), context())
    const replay = await prepareEvidence(draft({ appendedAt: T1 }), context({ existing: [first.evidence], now: T1 }))
    expect(replay.replay).toBe(true)
    expect(replay.evidence).toEqual(first.evidence)
    expect(replay.evidence.version).toBe(1)
  })

  it('rejects overwriting an existing version with different content', async () => {
    const first = await prepareEvidence(draft(), context())
    await expect(
      prepareEvidence(draft({ version: 1, summary: 'Different summary' }), context({ existing: [first.evidence], now: T1 })),
    ).rejects.toThrow(/cannot be overwritten in place/u)
  })

  it('requires contiguous versions and an accurate supersedes link', async () => {
    const first = await prepareEvidence(draft(), context())
    await expect(
      prepareEvidence(draft({ version: 3 }), context({ existing: [first.evidence], now: T1 })),
    ).rejects.toThrow(RiskMonitorEvidenceError)
    await expect(
      prepareEvidence(draft({ version: 2, supersedes: 'evidence-1@9' }), context({ existing: [first.evidence], now: T1 })),
    ).rejects.toThrow(RiskMonitorEvidenceError)
    await expect(
      prepareEvidence(draft({ version: 2, supersedes: 'other@1' }), context({ existing: [first.evidence], now: T1 })),
    ).rejects.toThrow(RiskMonitorEvidenceError)

    const second = await prepareEvidence(
      draft({ version: 2, supersedes: 'evidence-1@1', summary: 'corrected summary' }),
      context({ existing: [first.evidence], now: T1 }),
    )
    expect(second.evidence.supersedes).toBe('evidence-1@1')
    expect(second.audit.beforeState).toEqual({ evidenceId: 'evidence-1', version: 1 })
    expect(second.audit.afterState).toMatchObject({ version: 2, supersedes: 'evidence-1@1' })
  })

  it('projects evidence versions and pending notification outbox rows', async () => {
    const prepared = await prepareEvidence(draft(), context())
    const version = buildEvidenceVersion(prepared.evidence)
    expect(version).toMatchObject({
      evidenceId: 'evidence-1',
      version: 1,
      supersedesVersion: null,
      contentRef: 'content-1',
      contentHash: prepared.evidence.contentHash,
      auditRef: prepared.evidence.auditRef,
      appendedAt: T0,
    })

    const outbox = prepared.outbox as Outbox | null
    expect(outbox).not.toBeNull()
    expect(outbox).toMatchObject({
      outboxId: 'outbox-evidence-evidence-1-v1',
      aggregateType: 'RISK_EVENT',
      aggregateId: 'risk-event-1',
      eventType: EVIDENCE_OUTBOX_EVENT_TYPE,
      payloadRef: 'evidence:evidence-1:1',
      status: 'PENDING',
      attempts: 0,
      nextAttemptAt: T0,
      piiLevel: 'NONE',
      auditRef: 'outbox-evidence-evidence-1-v1',
    })
    expect(outbox?.payloadHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(buildEvidenceOutbox(evidenceFixture())).toEqual(outbox)

    const withoutNotify = await prepareEvidence(draft(), context({ notify: false }))
    expect(withoutNotify.outbox).toBeNull()
  })

  it('builds an audit record directly from an evidence row', () => {
    const record = buildEvidenceAuditRecord(evidenceFixture({ version: 2, supersedes: 'evidence-1@1', piiLevel: 'MASKED' }), {
      actorId: 'system',
      actorType: 'SYSTEM',
    })
    expect(record.auditId).toBe('audit-evidence-evidence-1-v1')
    expect(record.piiLevel).toBe('MASKED')
    expect(record.beforeState).toEqual({ evidenceId: 'evidence-1', version: 1 })
    expect(record.afterState).toMatchObject({ version: 2, supersedes: 'evidence-1@1', piiLevel: 'MASKED' })
    expect(record.traceId).toBe(record.auditId)
  })

  it('exposes fixture objects unchanged for callers composing a commit', () => {
    expect(riskEvent().riskEventId).toBe('risk-event-1')
    expect(riskCycle().riskCycleId).toBe('risk-cycle-1')
  })
})
