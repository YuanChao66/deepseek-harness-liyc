/**
 * Evidence append workflow: bounded and redacted summaries, controlled content
 * references, content-hash change detection, append-only versioning with
 * `supersedes` links, audit records, and same-transaction aggregate commits.
 */
import { createHash } from 'node:crypto'
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  auditRecordSchema,
  canonicalizeJson,
  evidenceSchema,
  evidenceVersionSchema,
  outboxSchema,
  type AttackEvent,
  type AttackEventLink,
  type AuditRecord,
  type Evidence,
  type EvidenceVersion,
  type MetricRef,
  type Outbox,
  type PiiConfig,
  type RiskCycle,
  type RiskEvent,
  type RuleRef,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { RiskMonitorEvidenceError } from './errors.ts'
import {
  PersistenceTransactionCoordinator,
  hashRiskAggregate,
  type PersistencePort,
  type RiskAggregateCommit,
  type RiskAggregateCommitResult,
  type RiskAggregateJournalRecord,
  type RiskCycleTransitionRecord,
} from './persistence.ts'
import type { ClockPort } from './ports.ts'

/** Audit action recorded for every appended evidence version. */
export const EVIDENCE_APPEND_AUDIT_ACTION = 'evidence.append'

/** Outbox event type enqueued for cross-aggregate evidence notifications. */
export const EVIDENCE_OUTBOX_EVENT_TYPE = 'evidence.appended'

/** Maximum length of an evidence summary, in characters. */
export const EVIDENCE_SUMMARY_MAX_LENGTH = 512

/** Maximum length of a controlled evidence content reference. */
export const EVIDENCE_CONTENT_REF_MAX_LENGTH = 256

const CONTENT_REF_PREFIXES: readonly string[] = ['evidence', 'snapshots', 'refs', 'content', 'blobs']
const CONTENT_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9._-]+)*$/u
const SHA256_PATTERN = /^[0-9a-f]{64}$/u
const MULTILINE_PATTERN = /[\r\n]/u
const RAW_LOG_PATTERNS: readonly RegExp[] = [
  /\b(?:DEBUG|INFO|WARN|WARNING|ERROR|FATAL|TRACE)\b\s*[:|-]/u,
  /\[\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\]]*\]/u,
  /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b[^\n]*\b(?:DEBUG|INFO|WARN|WARNING|ERROR|FATAL|TRACE)\b/u,
  /Traceback \(most recent call last\)/u,
  /\bat\s+[\w.$<>]+\s*\([^)]*:\d+(?::\d+)?\)/u,
]
const RAW_SQL_PATTERNS: readonly RegExp[] = [
  /\bSELECT\b[\s\S]+\bFROM\b/iu,
  /\bINSERT\s+INTO\b/iu,
  /\bUPDATE\s+[\w."`]+\s+SET\b/iu,
  /\bDELETE\s+FROM\b/iu,
  /\bDROP\s+(?:TABLE|DATABASE|INDEX)\b/iu,
  /\bALTER\s+TABLE\b/iu,
  /\bCREATE\s+(?:TABLE|INDEX|VIEW)\b/iu,
  /\bUNION\s+(?:ALL\s+)?SELECT\b/iu,
  /\bEXEC(?:UTE)?\s+\w+/iu,
]
const PLAINTEXT_PII_PATTERNS: readonly RegExp[] = [
  /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/u,
  /\b\d{17}[\dXx]\b/u,
  /\b1[3-9]\d{9}\b/u,
  /\b\d{16,19}\b/u,
]

/** Vault call metadata identifying the PII class, field, and evidence row. */
export interface EvidenceVaultContext {
  /** Evidence identifier whose summary is being redacted. */
  readonly evidenceId: string
  /** Configured PII class name. */
  readonly piiClass: string
  /** Configured field name. */
  readonly field: string
}

/** Injectable vault that masks or tokenizes PII values outside the evidence store. */
export interface EvidenceVault {
  /**
   * Replace a PII value with a non-reversible mask.
   * @param value - raw field value.
   * @param context - field and class metadata.
   * @returns masked replacement.
   */
  mask(value: string, context: EvidenceVaultContext): Promise<string>
  /**
   * Replace a PII value with a stable token stored in the vault.
   * @param value - raw field value.
   * @param context - field and class metadata.
   * @returns token replacement.
   */
  tokenize(value: string, context: EvidenceVaultContext): Promise<string>
  /**
   * Replace a PII value with a salted one-way hash for cross-record correlation.
   * @param value - raw field value.
   * @param context - field and class metadata.
   * @returns hash replacement.
   */
  hash(value: string, context: EvidenceVaultContext): Promise<string>
}

/**
 * In-memory reference vault for tests and single-process deployments. Tokens
 * are deterministic for one secret; masks are a fixed placeholder.
 */
export class InMemoryEvidenceVault implements EvidenceVault {
  private readonly secret: string
  private readonly tokens = new Map<string, string>()
  private readonly masks = new Map<string, string>()

  /**
   * Create an in-memory vault.
   * @param secret - non-empty secret used to derive stable tokens.
   */
  constructor(secret: string) {
    if (secret.length === 0) {
      throw new HarnessError('Evidence vault secret must not be empty', 'RISK_MONITOR_EVIDENCE_INVALID')
    }
    this.secret = secret
  }

  /**
   * Mask a PII value with a fixed placeholder and remember the mapping.
   * @param value - raw field value.
   * @param context - field and class metadata.
   * @returns masked replacement.
   */
  async mask(value: string, context: EvidenceVaultContext): Promise<string> {
    this.masks.set(this.vaultKey(context, value), '***')
    return '***'
  }

  /**
   * Tokenize a PII value with a deterministic vault token.
   * @param value - raw field value.
   * @param context - field and class metadata.
   * @returns token replacement.
   */
  async tokenize(value: string, context: EvidenceVaultContext): Promise<string> {
    const token = `tok_${createHash('sha256')
      .update(`${this.secret}:${this.vaultKey(context, value)}`, 'utf8')
      .digest('hex')
      .slice(0, 24)}`
    this.tokens.set(token, value)
    return token
  }

  /**
   * Hash a PII value with a deterministic salted digest.
   * @param value - raw field value.
   * @param context - field and class metadata.
   * @returns hash replacement.
   */
  hash(value: string, context: EvidenceVaultContext): Promise<string> {
    return Promise.resolve(`h_${createHash('sha256')
      .update(`${this.secret}:${this.vaultKey(context, value)}`, 'utf8')
      .digest('hex')
      .slice(0, 24)}`)
  }

  /**
   * Resolve a token previously issued by this vault.
   * @param token - token returned by `tokenize`.
   * @returns the original value, or `undefined` for an unknown token.
   */
  resolve(token: string): string | undefined {
    return this.tokens.get(token)
  }

  /** Number of token mappings currently held by the vault. */
  get tokenCount(): number {
    return this.tokens.size
  }

  /** Number of mask mappings currently held by the vault. */
  get maskCount(): number {
    return this.masks.size
  }

  private vaultKey(context: EvidenceVaultContext, value: string): string {
    return `${context.piiClass}:${context.field}:${value}`
  }
}

/** Caller-supplied evidence fields before summary redaction and version resolution. */
export interface EvidenceDraft {
  /** Evidence identifier; versions share one identifier. */
  readonly evidenceId: string
  /** Owning risk event. */
  readonly riskEventId: string
  /** Owning risk cycle. */
  readonly riskCycleId: string
  /** Evidence kind. */
  readonly evidenceType: Evidence['evidenceType']
  /** Rules that produced the evidence. */
  readonly ruleRefs: readonly RuleRef[]
  /** Metrics referenced by the evidence. */
  readonly metricRefs: readonly MetricRef[]
  /** Calculation version of the producing evaluation. */
  readonly calculationVersion: string
  /** Reference to the bounded key-input snapshot. */
  readonly keyInputSnapshotRef: string
  /** Related objects, such as proposals or attack events. */
  readonly relationRefs: readonly string[]
  /** Source references backing the evidence. */
  readonly sourceRefs: readonly string[]
  /** Raw summary; redacted and bounded before persistence. */
  readonly summary: string
  /** Controlled content reference; raw content never enters the evidence row. */
  readonly contentRef: string
  /** Precomputed SHA-256 of the referenced content, when the caller knows it. */
  readonly contentHash?: string
  /** Referenced content supplied for hashing; never persisted in the evidence row. */
  readonly content?: string
  /** Declared PII level; combined with the level derived from redaction. */
  readonly piiLevel?: Evidence['piiLevel']
  /** Data-quality record for the evidence. */
  readonly dataQuality: Evidence['dataQuality']
  /** Evaluation time. */
  readonly computedAt: string
  /** Rule-set version used by the evaluation. */
  readonly ruleSetVersion: string
  /** Score-formula version used by the evaluation. */
  readonly scoreFormulaVersion: string
  /** Explicit append version; must be contiguous and never overwrite an existing version. */
  readonly version?: number
  /** Append time; defaults to the service clock. */
  readonly appendedAt?: string
  /** Identifier of the version this row supersedes; defaults to the previous version. */
  readonly supersedes?: string | null
  /** Config snapshot in effect, when known. */
  readonly configSnapshotId?: string | null
  /** Source versions in effect, when known. */
  readonly sourceVersions?: Readonly<Record<string, string>>
}

/** Context used to prepare one evidence version before commit. */
export interface EvidencePrepareContext {
  /** PII classification and redaction configuration. */
  readonly pii: PiiConfig
  /** Vault used for masking and tokenization. */
  readonly vault: EvidenceVault
  /** Existing evidence versions for the risk event. */
  readonly existing: readonly Evidence[]
  /** Current UTC time used for `appendedAt`. */
  readonly now: string
  /** Actor identifier recorded in the append audit. */
  readonly actorId: string
  /** Actor class recorded in the append audit; defaults to `AGENT`. */
  readonly actorType?: AuditRecord['actorType']
  /** Trace identifier; defaults to the append audit identifier. */
  readonly traceId?: string
  /** Request identifier; defaults to the append audit identifier. */
  readonly requestId?: string
  /** Whether to enqueue the evidence notification outbox row; defaults to true. */
  readonly notify?: boolean
}

/** Prepared evidence rows and related records ready for one aggregate commit. */
export interface PreparedEvidence {
  /** Evidence row to persist, or the existing row when replayed. */
  readonly evidence: Evidence
  /** Evidence-version projection of `evidence`. */
  readonly evidenceVersion: EvidenceVersion
  /** Append audit record for `evidence`. */
  readonly audit: AuditRecord
  /** Notification outbox row, or `null` when notifications are disabled. */
  readonly outbox: Outbox | null
  /** True when the same version already exists and is not rewritten. */
  readonly replay: boolean
  /** Previous evidence version, when one exists. */
  readonly previous: Evidence | null
}

/** Request to append one evidence version in a risk-aggregate transaction. */
export interface EvidenceAppendRequest {
  /** Risk event root of the aggregate. */
  readonly riskEvent: RiskEvent
  /** Risk cycle updated by the aggregate commit. */
  readonly riskCycle: RiskCycle
  /** Evidence draft to append. */
  readonly evidence: EvidenceDraft
  /** Status transitions committed with the evidence. */
  readonly transitions?: readonly RiskCycleTransitionRecord[]
  /** Attack events upserted with the evidence. */
  readonly attackEvents?: readonly AttackEvent[]
  /** Attack-event links written with the evidence. */
  readonly attackEventLinks?: readonly AttackEventLink[]
  /** Additional outbox rows enqueued by the caller. */
  readonly outbox?: readonly Outbox[]
  /** Actor identifier recorded in audit and Journal records. */
  readonly actor: string
  /** Actor class recorded in the append audit; defaults to `AGENT`. */
  readonly actorType?: AuditRecord['actorType']
  /** Trace identifier; defaults to the append audit identifier. */
  readonly traceId?: string
  /** Request identifier; defaults to the append audit identifier. */
  readonly requestId?: string
  /** Whether to enqueue the evidence notification outbox row; defaults to true. */
  readonly notify?: boolean
}

/** Result of appending one evidence version. */
export interface EvidenceAppendResult {
  /** Evidence row persisted or replayed. */
  readonly evidence: Evidence
  /** Evidence-version projection. */
  readonly evidenceVersion: EvidenceVersion
  /** Append audit record persisted or replayed. */
  readonly audit: AuditRecord
  /** Notification outbox rows associated with this request. */
  readonly outbox: readonly Outbox[]
  /** Journal record of the commit or replay. */
  readonly journal: RiskAggregateJournalRecord
  /** True when the evidence version already existed and was not rewritten. */
  readonly replayed: boolean
}

/** Options for constructing an {@link EvidenceService}. */
export interface EvidenceServiceOptions {
  /** Authoritative persistence port. */
  readonly persistence: PersistencePort
  /** Vault used for masking and tokenization. */
  readonly vault: EvidenceVault
  /** PII classification and redaction configuration. */
  readonly pii: PiiConfig
  /** Clock used for append timestamps. */
  readonly clock: ClockPort
  /** Coordinator used for aggregate commits; defaults to one over `persistence`. */
  readonly coordinator?: PersistenceTransactionCoordinator
}

/**
 * Compute the lowercase SHA-256 hex digest of evidence content.
 * @param content - referenced content bytes as UTF-8 text.
 * @returns lowercase SHA-256 hex digest.
 */
export function computeEvidenceContentHash(content: string): string {
  return sha256Hex(content)
}

/**
 * Validate a controlled evidence content reference.
 * @param contentRef - reference to validate.
 */
export function validateEvidenceContentRef(contentRef: string): void {
  if (
    contentRef.length === 0 ||
    contentRef.length > EVIDENCE_CONTENT_REF_MAX_LENGTH ||
    !CONTENT_REF_PATTERN.test(contentRef)
  ) {
    throw new RiskMonitorEvidenceError(
      `Evidence contentRef must be a controlled relative reference of at most ${EVIDENCE_CONTENT_REF_MAX_LENGTH} characters`,
      'RISK_MONITOR_EVIDENCE_CONTENT_REF',
    )
  }
  const segments = contentRef.split('/')
  if (segments.includes('..') || segments.includes('.')) {
    throw new RiskMonitorEvidenceError('Evidence contentRef must not contain relative path segments', 'RISK_MONITOR_EVIDENCE_CONTENT_REF')
  }
  if (segments.length > 1 && !CONTENT_REF_PREFIXES.includes(segments[0] ?? '')) {
    throw new RiskMonitorEvidenceError(
      `Evidence contentRef prefix must be one of: ${CONTENT_REF_PREFIXES.join(', ')}`,
      'RISK_MONITOR_EVIDENCE_CONTENT_REF',
    )
  }
}

/**
 * Resolve and verify the content hash of an evidence draft.
 * @param draft - evidence draft with `content`, `contentHash`, or both.
 * @returns lowercase SHA-256 hex digest of the referenced content.
 */
export function resolveEvidenceContentHash(draft: Pick<EvidenceDraft, 'content' | 'contentHash'>): string {
  if (draft.content !== undefined) {
    const computed = sha256Hex(draft.content)
    if (draft.contentHash !== undefined && draft.contentHash !== computed) {
      throw new RiskMonitorEvidenceError(
        `Evidence contentHash does not match the supplied content: expected ${computed}`,
        'RISK_MONITOR_EVIDENCE_HASH',
      )
    }
    return computed
  }
  if (draft.contentHash === undefined) {
    throw new RiskMonitorEvidenceError('Evidence requires contentHash or content', 'RISK_MONITOR_EVIDENCE_HASH')
  }
  if (!SHA256_PATTERN.test(draft.contentHash)) {
    throw new RiskMonitorEvidenceError('Evidence contentHash must be a lowercase SHA-256 hex digest', 'RISK_MONITOR_EVIDENCE_HASH')
  }
  return draft.contentHash
}

/**
 * Reject raw log lines, raw SQL statements, and plaintext PII in a summary.
 * @param summary - raw or redacted summary text.
 */
export function assertEvidenceSummaryHasNoRawContent(summary: string): void {
  if (MULTILINE_PATTERN.test(summary)) {
    throw new RiskMonitorEvidenceError('Evidence summary must be a single bounded line, not a raw log excerpt', 'RISK_MONITOR_EVIDENCE_RAW_CONTENT')
  }
  if (RAW_SQL_PATTERNS.some(pattern => pattern.test(summary))) {
    throw new RiskMonitorEvidenceError('Evidence summary must not contain raw SQL', 'RISK_MONITOR_EVIDENCE_RAW_CONTENT')
  }
  if (RAW_LOG_PATTERNS.some(pattern => pattern.test(summary))) {
    throw new RiskMonitorEvidenceError('Evidence summary must not contain raw log lines', 'RISK_MONITOR_EVIDENCE_RAW_CONTENT')
  }
}

/**
 * Reject plaintext PII patterns that survived configured redaction.
 * @param summary - redacted summary text.
 */
export function assertEvidenceSummaryHasNoPlaintextPii(summary: string): void {
  if (PLAINTEXT_PII_PATTERNS.some(pattern => pattern.test(summary))) {
    throw new RiskMonitorEvidenceError('Evidence summary still contains plaintext PII after redaction', 'RISK_MONITOR_EVIDENCE_PII')
  }
}

/**
 * Redact configured PII fields in an evidence summary and enforce its bounds.
 * @param summary - raw summary text.
 * @param pii - PII configuration.
 * @param vault - vault used for masking and tokenization.
 * @param evidenceId - evidence identifier used as vault context.
 * @returns redacted summary and derived PII level.
 */
export async function prepareEvidenceSummary(
  summary: string,
  pii: PiiConfig,
  vault: EvidenceVault,
  evidenceId: string,
): Promise<{ readonly summary: string; readonly piiLevel: Evidence['piiLevel']; readonly redactedFieldCount: number }> {
  if (summary.trim().length === 0) {
    throw new RiskMonitorEvidenceError('Evidence summary must not be empty', 'RISK_MONITOR_EVIDENCE_INVALID')
  }
  assertEvidenceSummaryHasNoRawContent(summary)
  let redacted = summary
  let hasMask = false
  let hasHash = false
  let hasTokenize = false
  let redactedFieldCount = 0
  for (const piiClass of pii.classes) {
    if (piiClass.redaction === 'NONE') continue
    for (const field of piiClass.fields) {
      const result = await redactFieldValues(redacted, field, piiClass.redaction, piiClass.piiClass, vault, evidenceId)
      redacted = result.text
      if (result.changed) {
        redactedFieldCount += result.replaced
        if (piiClass.redaction === 'MASK') hasMask = true
        if (piiClass.redaction === 'HASH') hasHash = true
        if (piiClass.redaction === 'TOKENIZE') hasTokenize = true
      }
    }
  }
  assertEvidenceSummaryHasNoPlaintextPii(redacted)
  if (redacted.length > EVIDENCE_SUMMARY_MAX_LENGTH) {
    throw new RiskMonitorEvidenceError(
      `Evidence summary exceeds ${EVIDENCE_SUMMARY_MAX_LENGTH} characters after redaction`,
      'RISK_MONITOR_EVIDENCE_INVALID',
    )
  }
  const derived: Evidence['piiLevel'] = hasTokenize ? 'TOKENIZED' : (hasMask || hasHash) ? 'MASKED' : 'NONE'
  return { summary: redacted, piiLevel: derived, redactedFieldCount }
}

/**
 * Prepare one evidence version without writing it: redaction, content hash,
 * append versioning, supersedes link, audit record, and notification outbox.
 * @param draft - evidence draft.
 * @param context - PII config, vault, existing versions, and actor metadata.
 * @returns prepared rows and the replay flag.
 */
export async function prepareEvidence(draft: EvidenceDraft, context: EvidencePrepareContext): Promise<PreparedEvidence> {
  validateEvidenceContentRef(draft.contentRef)
  const contentHash = resolveEvidenceContentHash(draft)
  const redaction = await prepareEvidenceSummary(draft.summary, context.pii, context.vault, draft.evidenceId)
  const piiLevel = higherPiiLevel(redaction.piiLevel, draft.piiLevel ?? 'NONE')
  const history = context.existing
    .filter(evidence => evidence.evidenceId === draft.evidenceId)
    .sort((left, right) => left.version - right.version)
  const latest = history.length === 0 ? null : history[history.length - 1] ?? null
  const actor = resolveActor(context)

  const buildEvidence = (version: number, supersedes: string | null, appendedAt: string): Evidence => {
    const auditId = evidenceAuditId(draft.evidenceId, version)
    const evidence: Evidence = {
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: appendedAt,
      updatedAt: appendedAt,
      piiLevel,
      auditRef: auditId,
      evidenceId: draft.evidenceId,
      riskEventId: draft.riskEventId,
      riskCycleId: draft.riskCycleId,
      evidenceType: draft.evidenceType,
      ruleRefs: draft.ruleRefs.map(ref => ({ ...ref })),
      metricRefs: draft.metricRefs.map(ref => ({ ...ref })),
      calculationVersion: draft.calculationVersion,
      keyInputSnapshotRef: draft.keyInputSnapshotRef,
      relationRefs: [...draft.relationRefs],
      sourceRefs: [...draft.sourceRefs],
      summary: redaction.summary,
      contentRef: draft.contentRef,
      contentHash,
      dataQuality: draft.dataQuality,
      computedAt: draft.computedAt,
      ruleSetVersion: draft.ruleSetVersion,
      scoreFormulaVersion: draft.scoreFormulaVersion,
      version,
      appendedAt,
      ...(supersedes === null ? {} : { supersedes }),
      ...(draft.configSnapshotId === undefined ? {} : { configSnapshotId: draft.configSnapshotId }),
      ...(draft.sourceVersions === undefined ? {} : { sourceVersions: { ...draft.sourceVersions } }),
    }
    return evidenceSchema.parse(evidence)
  }

  const buildAudit = (evidence: Evidence): AuditRecord => buildEvidenceAuditRecord(evidence, actor)

  if (draft.version !== undefined) {
    const explicitExisting = history.find(evidence => evidence.version === draft.version)
    if (explicitExisting !== undefined) {
      const candidate = buildEvidence(explicitExisting.version, explicitExisting.supersedes ?? null, context.now)
      if (!isSameEvidence(candidate, explicitExisting)) {
        throw new RiskMonitorEvidenceError(
          `Evidence ${draft.evidenceId}@${explicitExisting.version} already exists and cannot be overwritten in place`,
          'RISK_MONITOR_EVIDENCE_OVERWRITE',
        )
      }
      return {
        evidence: cloneEvidence(explicitExisting),
        evidenceVersion: buildEvidenceVersion(explicitExisting),
        audit: buildAudit(explicitExisting),
        outbox: context.notify === false ? null : buildEvidenceOutbox(explicitExisting),
        replay: true,
        previous: history.find(evidence => evidence.version === explicitExisting.version - 1) ?? null,
      }
    }
  } else if (latest !== null) {
    const candidate = buildEvidence(latest.version, latest.supersedes ?? null, context.now)
    if (isSameEvidence(candidate, latest)) {
      return {
        evidence: cloneEvidence(latest),
        evidenceVersion: buildEvidenceVersion(latest),
        audit: buildAudit(latest),
        outbox: context.notify === false ? null : buildEvidenceOutbox(latest),
        replay: true,
        previous: history.length > 1 ? history[history.length - 2] ?? null : null,
      }
    }
  }

  const version = resolveAppendVersion(draft.version, history, latest)
  const supersedes = resolveSupersedes(draft, version, history)
  const appendedAt = draft.appendedAt ?? context.now
  const evidence = buildEvidence(version, supersedes, appendedAt)
  return {
    evidence,
    evidenceVersion: buildEvidenceVersion(evidence),
    audit: buildAudit(evidence),
    outbox: context.notify === false ? null : buildEvidenceOutbox(evidence),
    replay: false,
    previous: latest,
  }
}

/**
 * Build the audit record appended with one evidence version.
 * @param evidence - evidence row being appended.
 * @param actor - actor metadata recorded in the audit.
 * @returns contract-valid audit record.
 */
export function buildEvidenceAuditRecord(
  evidence: Evidence,
  actor: { readonly actorId: string; readonly actorType?: AuditRecord['actorType']; readonly traceId?: string; readonly requestId?: string },
): AuditRecord {
  const auditId = evidence.auditRef
  const paramsHash = sha256Hex(
    canonicalizeJson({
      evidenceId: evidence.evidenceId,
      riskEventId: evidence.riskEventId,
      riskCycleId: evidence.riskCycleId,
      evidenceType: evidence.evidenceType,
      ruleRefs: evidence.ruleRefs,
      metricRefs: evidence.metricRefs,
      calculationVersion: evidence.calculationVersion,
      keyInputSnapshotRef: evidence.keyInputSnapshotRef,
      relationRefs: evidence.relationRefs,
      sourceRefs: evidence.sourceRefs,
      version: evidence.version,
      contentRef: evidence.contentRef,
      contentHash: evidence.contentHash,
      summary: evidence.summary,
      supersedes: evidence.supersedes ?? null,
      piiLevel: evidence.piiLevel,
      dataQuality: evidence.dataQuality,
      computedAt: evidence.computedAt,
      ruleSetVersion: evidence.ruleSetVersion,
      scoreFormulaVersion: evidence.scoreFormulaVersion,
      configSnapshotId: evidence.configSnapshotId ?? null,
      sourceVersions: evidence.sourceVersions ?? null,
    }),
  )
  const record = buildAuditRecord({
    auditId,
    actorType: actor.actorType ?? 'AGENT',
    actorId: actor.actorId,
    action: EVIDENCE_APPEND_AUDIT_ACTION,
    objectRefs: [
      { type: 'evidence', id: evidence.evidenceId, version: evidence.version },
      { type: 'risk_event', id: evidence.riskEventId },
      { type: 'risk_cycle', id: evidence.riskCycleId },
    ],
    paramsHash,
    resultStatus: 'SUCCESS',
    at: evidence.appendedAt,
    traceId: actor.traceId ?? auditId,
    requestId: actor.requestId ?? auditId,
    configSnapshotId: evidence.configSnapshotId ?? null,
    beforeState: evidence.version > 1 ? { evidenceId: evidence.evidenceId, version: evidence.version - 1 } : null,
    afterState: {
      evidenceId: evidence.evidenceId,
      version: evidence.version,
      contentRef: evidence.contentRef,
      contentHash: evidence.contentHash,
      supersedes: evidence.supersedes ?? null,
      piiLevel: evidence.piiLevel,
    },
  })
  return auditRecordSchema.parse({ ...record, piiLevel: evidence.piiLevel })
}

/**
 * Project an evidence row into its append-only version record.
 * @param evidence - evidence row.
 * @returns contract-valid evidence-version record.
 */
export function buildEvidenceVersion(evidence: Evidence): EvidenceVersion {
  const record: EvidenceVersion = {
    schemaVersion: evidence.schemaVersion,
    createdAt: evidence.createdAt,
    updatedAt: evidence.updatedAt,
    piiLevel: evidence.piiLevel,
    auditRef: evidence.auditRef,
    ...(evidence.configSnapshotId === undefined ? {} : { configSnapshotId: evidence.configSnapshotId }),
    ...(evidence.sourceVersions === undefined ? {} : { sourceVersions: evidence.sourceVersions }),
    ...(evidence.dataQuality === undefined ? {} : { dataQuality: evidence.dataQuality }),
    evidenceId: evidence.evidenceId,
    version: evidence.version,
    summary: evidence.summary,
    contentRef: evidence.contentRef,
    contentHash: evidence.contentHash,
    appendedAt: evidence.appendedAt,
    supersedesVersion: evidence.version > 1 ? evidence.version - 1 : null,
  }
  return evidenceVersionSchema.parse(record)
}

/**
 * Build the notification outbox row for one evidence version. Delivery is
 * tracked independently so a notification failure cannot lose the evidence.
 * @param evidence - appended evidence row.
 * @returns pending outbox row for the owning risk event.
 */
export function buildEvidenceOutbox(evidence: Evidence): Outbox {
  const outboxId = evidenceOutboxId(evidence.evidenceId, evidence.version)
  const payload = {
    evidenceId: evidence.evidenceId,
    version: evidence.version,
    riskEventId: evidence.riskEventId,
    riskCycleId: evidence.riskCycleId,
    contentRef: evidence.contentRef,
    contentHash: evidence.contentHash,
    auditRef: evidence.auditRef,
  }
  const record: Outbox = {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    createdAt: evidence.appendedAt,
    updatedAt: evidence.appendedAt,
    piiLevel: 'NONE',
    auditRef: outboxId,
    ...(evidence.configSnapshotId === undefined ? {} : { configSnapshotId: evidence.configSnapshotId }),
    outboxId,
    aggregateType: 'RISK_EVENT',
    aggregateId: evidence.riskEventId,
    eventType: EVIDENCE_OUTBOX_EVENT_TYPE,
    payloadRef: `evidence:${evidence.evidenceId}:${evidence.version}`,
    payloadHash: sha256Hex(canonicalizeJson(payload)),
    status: 'PENDING',
    attempts: 0,
    nextAttemptAt: evidence.appendedAt,
  }
  return outboxSchema.parse(record)
}

/**
 * Append evidence in one SQLite transaction together with risk-event, risk-cycle,
 * transition, audit, and outbox rows. A retried identical request is idempotent.
 */
export class EvidenceService {
  private readonly persistence: PersistencePort
  private readonly vault: EvidenceVault
  private readonly pii: PiiConfig
  private readonly clock: ClockPort
  private readonly coordinator: PersistenceTransactionCoordinator

  /**
   * Create an evidence service.
   * @param options - persistence, vault, PII config, clock, and optional coordinator.
   */
  constructor(options: EvidenceServiceOptions) {
    this.persistence = options.persistence
    this.vault = options.vault
    this.pii = options.pii
    this.clock = options.clock
    this.coordinator = options.coordinator ?? new PersistenceTransactionCoordinator(options.persistence)
  }

  /**
   * Append one evidence version with its risk aggregate changes.
   * @param request - aggregate state, evidence draft, transitions, and actor metadata.
   * @returns persisted or replayed evidence, audit, outbox, and Journal records.
   */
  async append(request: EvidenceAppendRequest): Promise<EvidenceAppendResult> {
    const now = this.clock.now()
    const existing = await this.persistence.listEvidence(request.evidence.riskEventId)
    const prepared = await prepareEvidence(request.evidence, {
      pii: this.pii,
      vault: this.vault,
      existing,
      now,
      actorId: request.actor,
      ...(request.actorType === undefined ? {} : { actorType: request.actorType }),
      ...(request.traceId === undefined ? {} : { traceId: request.traceId }),
      ...(request.requestId === undefined ? {} : { requestId: request.requestId }),
      ...(request.notify === undefined ? {} : { notify: request.notify }),
    })
    const outboxRows = [...(prepared.outbox === null ? [] : [prepared.outbox]), ...(request.outbox ?? [])]
    const fullCommit: RiskAggregateCommit = {
      riskEvent: request.riskEvent,
      riskCycle: request.riskCycle,
      ...(request.transitions === undefined ? {} : { transitions: request.transitions }),
      evidence: [prepared.evidence],
      ...(request.attackEvents === undefined ? {} : { attackEvents: request.attackEvents }),
      ...(request.attackEventLinks === undefined ? {} : { attackEventLinks: request.attackEventLinks }),
      ...(outboxRows.length === 0 ? {} : { outbox: outboxRows }),
      auditRecords: [prepared.audit],
      journal: { actor: request.actor, at: now },
    }

    if (prepared.replay) {
      const journals = await this.persistence.runReadSnapshot(reader => reader.listJournalRecords(request.riskEvent.riskEventId))
      if (journals.some(journal => journal.hash === hashRiskAggregate(fullCommit))) {
        const result = await this.coordinator.commitRiskAggregate(fullCommit)
        return this.replayResult(request, prepared, outboxRows, result)
      }
      const reduced = await this.buildReplayCommit(request, prepared, now)
      if (reduced === null) {
        const latest = journals.at(-1) ?? null
        if (latest === null) {
          throw new RiskMonitorEvidenceError(
            `Evidence ${prepared.evidence.evidenceId}@${prepared.evidence.version} exists without a Journal record`,
            'RISK_MONITOR_EVIDENCE_INVALID',
          )
        }
        return {
          evidence: prepared.evidence,
          evidenceVersion: prepared.evidenceVersion,
          audit: await this.persistedAudit(prepared.audit),
          outbox: await this.persistedEvidenceOutbox(prepared.evidence),
          journal: latest,
          replayed: true,
        }
      }
      const result = await this.coordinator.commitRiskAggregate(reduced)
      return this.replayResult(request, prepared, outboxRows, result)
    }

    const result = await this.coordinator.commitRiskAggregate(fullCommit)
    return {
      evidence: prepared.evidence,
      evidenceVersion: prepared.evidenceVersion,
      audit: prepared.audit,
      outbox: outboxRows,
      journal: result.journal,
      replayed: result.replayed,
    }
  }

  private async buildReplayCommit(
    request: EvidenceAppendRequest,
    prepared: PreparedEvidence,
    now: string,
  ): Promise<RiskAggregateCommit | null> {
    const [persistedEvent, persistedCycle, persistedTransitions, persistedOutbox] = await Promise.all([
      this.persistence.getRiskEvent(request.riskEvent.riskEventId),
      this.persistence.getRiskCycle(request.riskCycle.riskCycleId),
      this.persistence.listRiskCycleTransitions(request.riskCycle.riskCycleId),
      this.persistence.listOutbox(request.riskEvent.riskEventId),
    ])
    const newTransitions = (request.transitions ?? []).filter(
      transition => !persistedTransitions.some(persisted => persisted.transitionId === transition.transitionId),
    )
    const newOutbox = (request.outbox ?? []).filter(row => !persistedOutbox.some(persisted => persisted.outboxId === row.outboxId))
    const autoOutbox =
      prepared.outbox !== null && !persistedOutbox.some(persisted => persisted.outboxId === prepared.outbox?.outboxId)
        ? [prepared.outbox]
        : []
    const aggregateChanged =
      persistedEvent === null ||
      persistedCycle === null ||
      canonicalizeJson(persistedEvent) !== canonicalizeJson(request.riskEvent) ||
      canonicalizeJson(persistedCycle) !== canonicalizeJson(request.riskCycle)
    const attackChanged = (request.attackEvents?.length ?? 0) > 0 || (request.attackEventLinks?.length ?? 0) > 0
    if (!aggregateChanged && newTransitions.length === 0 && newOutbox.length === 0 && autoOutbox.length === 0 && !attackChanged) {
      return null
    }
    const outbox = [...autoOutbox, ...newOutbox]
    return {
      riskEvent: request.riskEvent,
      riskCycle: request.riskCycle,
      ...(newTransitions.length === 0 ? {} : { transitions: newTransitions }),
      ...(request.attackEvents === undefined ? {} : { attackEvents: request.attackEvents }),
      ...(request.attackEventLinks === undefined ? {} : { attackEventLinks: request.attackEventLinks }),
      ...(outbox.length === 0 ? {} : { outbox }),
      journal: { actor: request.actor, at: now },
    }
  }

  private async replayResult(
    request: EvidenceAppendRequest,
    prepared: PreparedEvidence,
    outboxRows: readonly Outbox[],
    result: RiskAggregateCommitResult,
  ): Promise<EvidenceAppendResult> {
    const persistedOutbox = await this.persistence.listOutbox(request.riskEvent.riskEventId)
    const outbox = outboxRows.filter(row => persistedOutbox.some(persisted => persisted.outboxId === row.outboxId))
    return {
      evidence: prepared.evidence,
      evidenceVersion: prepared.evidenceVersion,
      audit: await this.persistedAudit(prepared.audit),
      outbox,
      journal: result.journal,
      replayed: true,
    }
  }

  private async persistedAudit(audit: AuditRecord): Promise<AuditRecord> {
    const records = await this.persistence.listAuditRecords(EVIDENCE_APPEND_AUDIT_ACTION)
    return records.find(record => record.auditId === audit.auditId) ?? audit
  }

  private async persistedEvidenceOutbox(evidence: Evidence): Promise<Outbox[]> {
    const outboxId = evidenceOutboxId(evidence.evidenceId, evidence.version)
    const records = await this.persistence.listOutbox(evidence.riskEventId)
    return records.filter(record => record.outboxId === outboxId)
  }
}

interface ResolvedActor {
  readonly actorId: string
  readonly actorType: AuditRecord['actorType']
  readonly traceId?: string
  readonly requestId?: string
}

function resolveActor(context: EvidencePrepareContext): ResolvedActor {
  return {
    actorId: context.actorId,
    actorType: context.actorType ?? 'AGENT',
    ...(context.traceId === undefined ? {} : { traceId: context.traceId }),
    ...(context.requestId === undefined ? {} : { requestId: context.requestId }),
  }
}

function resolveAppendVersion(explicit: number | undefined, history: readonly Evidence[], latest: Evidence | null): number {
  if (explicit !== undefined) {
    if (!Number.isInteger(explicit) || explicit < 1) {
      throw new RiskMonitorEvidenceError('Evidence version must be a positive integer', 'RISK_MONITOR_EVIDENCE_VERSION')
    }
    if (latest === null) {
      if (explicit !== 1) {
        throw new RiskMonitorEvidenceError('The first evidence version must be version 1', 'RISK_MONITOR_EVIDENCE_VERSION')
      }
      return 1
    }
    if (explicit <= latest.version) {
      if (history.some(evidence => evidence.version === explicit)) {
        throw new RiskMonitorEvidenceError(
          `Evidence ${latest.evidenceId}@${explicit} already exists and cannot be overwritten in place`,
          'RISK_MONITOR_EVIDENCE_OVERWRITE',
        )
      }
      throw new RiskMonitorEvidenceError(
        `Evidence version ${explicit} must be greater than the latest version ${latest.version}`,
        'RISK_MONITOR_EVIDENCE_VERSION',
      )
    }
    if (explicit !== latest.version + 1) {
      throw new RiskMonitorEvidenceError(
        `Evidence versions must be contiguous: expected ${latest.version + 1}, received ${explicit}`,
        'RISK_MONITOR_EVIDENCE_VERSION',
      )
    }
    return explicit
  }
  return latest === null ? 1 : latest.version + 1
}

function resolveSupersedes(draft: EvidenceDraft, version: number, history: readonly Evidence[]): string | null {
  if (version === 1) {
    if (draft.supersedes !== undefined && draft.supersedes !== null) {
      throw new RiskMonitorEvidenceError('Evidence version 1 cannot supersede an earlier version', 'RISK_MONITOR_EVIDENCE_VERSION')
    }
    return null
  }
  const previous = history.find(evidence => evidence.version === version - 1)
  if (previous === undefined) {
    throw new RiskMonitorEvidenceError(
      `Evidence ${draft.evidenceId} version ${version} requires version ${version - 1} to exist`,
      'RISK_MONITOR_EVIDENCE_VERSION',
    )
  }
  const expected = `${draft.evidenceId}@${version - 1}`
  if (draft.supersedes !== undefined && draft.supersedes !== null && draft.supersedes !== expected) {
    throw new RiskMonitorEvidenceError(
      `Evidence version ${version} must supersede ${expected}, received ${draft.supersedes}`,
      'RISK_MONITOR_EVIDENCE_VERSION',
    )
  }
  return expected
}

function cloneEvidence(evidence: Evidence): Evidence {
  const { supersedes, configSnapshotId, sourceVersions, ...rest } = evidence
  return {
    ...rest,
    ...(supersedes === undefined ? {} : { supersedes }),
    ...(configSnapshotId === undefined ? {} : { configSnapshotId }),
    ...(sourceVersions === undefined ? {} : { sourceVersions }),
  }
}

function isSameEvidence(left: Evidence, right: Evidence): boolean {
  return substantiveEvidence(left) === substantiveEvidence(right)
}

function substantiveEvidence(evidence: Evidence): string {
  return canonicalizeJson({
    evidenceId: evidence.evidenceId,
    riskEventId: evidence.riskEventId,
    riskCycleId: evidence.riskCycleId,
    evidenceType: evidence.evidenceType,
    ruleRefs: evidence.ruleRefs,
    metricRefs: evidence.metricRefs,
    calculationVersion: evidence.calculationVersion,
    keyInputSnapshotRef: evidence.keyInputSnapshotRef,
    relationRefs: evidence.relationRefs,
    sourceRefs: evidence.sourceRefs,
    summary: evidence.summary,
    contentRef: evidence.contentRef,
    contentHash: evidence.contentHash,
    piiLevel: evidence.piiLevel,
    dataQuality: evidence.dataQuality,
    computedAt: evidence.computedAt,
    ruleSetVersion: evidence.ruleSetVersion,
    scoreFormulaVersion: evidence.scoreFormulaVersion,
    version: evidence.version,
    supersedes: evidence.supersedes ?? null,
    configSnapshotId: evidence.configSnapshotId ?? null,
    sourceVersions: evidence.sourceVersions ?? null,
  })
}

function higherPiiLevel(left: Evidence['piiLevel'], right: Evidence['piiLevel']): Evidence['piiLevel'] {
  const order: readonly Evidence['piiLevel'][] = ['NONE', 'MASKED', 'TOKENIZED']
  return order.indexOf(left) >= order.indexOf(right) ? left : right
}

function evidenceAuditId(evidenceId: string, version: number): string {
  return `audit-evidence-${evidenceId}-v${version}`
}

function evidenceOutboxId(evidenceId: string, version: number): string {
  return `outbox-evidence-${evidenceId}-v${version}`
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')
}

async function redactFieldValues(
  text: string,
  field: string,
  redaction: 'NONE' | 'MASK' | 'HASH' | 'TOKENIZE',
  piiClass: string,
  vault: EvidenceVault,
  evidenceId: string,
): Promise<{ readonly text: string; readonly changed: boolean; readonly replaced: number }> {
  const pattern = new RegExp(
    `(^|[^A-Za-z0-9_])(${escapeRegExp(field)})(\\s*[=:]\\s*)(?:"([^"]*)"|'([^']*)'|([^\\s,;|]+))`,
    'gu',
  )
  let output = ''
  let lastIndex = 0
  let replaced = 0
  for (const match of text.matchAll(pattern)) {
    const start = match.index ?? 0
    const full = match[0]
    const value = match[4] ?? match[5] ?? match[6] ?? ''
    const prefix = `${match[1] ?? ''}${match[2] ?? ''}${match[3] ?? ''}`
    output += text.slice(lastIndex, start)
    if (value.length === 0 || value === '***' || value.startsWith('tok_')) {
      output += full
    } else {
      const context: EvidenceVaultContext = { evidenceId, piiClass, field }
      output += prefix + (redaction === 'MASK'
        ? await vault.mask(value, context)
        : redaction === 'HASH'
          ? await vault.hash(value, context)
          : await vault.tokenize(value, context))
      replaced += 1
    }
    lastIndex = start + full.length
  }
  output += text.slice(lastIndex)
  return { text: output, changed: replaced > 0, replaced }
}
