import { HarnessError } from '@deepseek-ai/dsh-error'
import type { ConfigValidationIssue } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { LifecycleStep } from './ports.ts'

/** Owner metadata recorded in the data-directory lock file. */
export interface LockOwnerInfo {
  /** Operating-system process id that owns the lock. */
  readonly pid: number
  /** Unique identifier of the owning plugin instance. */
  readonly instanceId: string
  /** Time the lock was acquired. */
  readonly acquiredAt: string
  /** Last heartbeat time. */
  readonly heartbeatAt: string
  /** Time after which the lock is considered stale. */
  readonly leaseExpiresAt: string
}

/** One lifecycle step failure collected while shutting down. */
export interface LifecycleFailure {
  /** Step that failed. */
  readonly step: LifecycleStep
  /** Human-readable failure message. */
  readonly message: string
}

/** Invalid risk-monitor Host runtime configuration. */
export class RiskMonitorConfigError extends HarnessError {
  /** Validation issues describing why the configuration was rejected. */
  readonly issues: readonly string[]

  /**
   * Create a configuration error.
   * @param issues - validation issue messages.
   * @param options - optional error options.
   */
  constructor(issues: readonly string[], options?: ErrorOptions) {
    super(`Invalid risk-monitor runtime configuration: ${issues.join('; ')}`, 'RISK_MONITOR_CONFIG_INVALID', options)
    this.issues = issues
  }
}

/** Invalid risk-monitor business configuration. */
export class RiskMonitorBusinessConfigError extends HarnessError {
  /** Structured validation issues from the business configuration schema. */
  readonly issues: readonly ConfigValidationIssue[]

  /**
   * Create a business configuration error.
   * @param issues - structured validation issues.
   * @param options - optional error options.
   */
  constructor(issues: readonly ConfigValidationIssue[], options?: ErrorOptions) {
    const summary = issues.map(issue => `${issue.path}: ${issue.message}`).join('; ')
    super(`Invalid risk-monitor business configuration: ${summary}`, 'RISK_MONITOR_BUSINESS_CONFIG_INVALID', options)
    this.issues = issues
  }
}

/** Another live instance already owns the data-directory lock. */
export class RiskMonitorLockConflictError extends HarnessError {
  /** Path of the lock file that rejected this instance. */
  readonly lockPath: string
  /** Owner metadata read from the lock file, when it could be parsed. */
  readonly owner: LockOwnerInfo | null

  /**
   * Create a lock-conflict error.
   * @param lockPath - path of the lock file.
   * @param owner - owner metadata from the lock file, if available.
   * @param options - optional error options.
   */
  constructor(lockPath: string, owner: LockOwnerInfo | null, options?: ErrorOptions) {
    const ownerText = owner === null ? 'unknown owner' : `pid ${owner.pid}, instance ${owner.instanceId}`
    super(`Risk-monitor data directory is locked by another live instance (${ownerText}): ${lockPath}`, 'RISK_MONITOR_LOCK_CONFLICT', options)
    this.lockPath = lockPath
    this.owner = owner
  }
}

/** A lifecycle start or stop step failed. */
export class RiskMonitorLifecycleError extends HarnessError {
  /** Step at which the failure occurred. */
  readonly step: LifecycleStep
  /** All step failures collected for this operation. */
  readonly failures: readonly LifecycleFailure[]

  /**
   * Create a lifecycle error.
   * @param message - human-readable message.
   * @param code - structured error code.
   * @param step - step that failed.
   * @param failures - collected step failures.
   * @param options - optional error options.
   */
  constructor(
    message: string,
    code: 'RISK_MONITOR_LIFECYCLE_FAILED' | 'RISK_MONITOR_STOP_FAILED',
    step: LifecycleStep,
    failures: readonly LifecycleFailure[] = [],
    options?: ErrorOptions,
  ) {
    super(message, code, options)
    this.step = step
    this.failures = failures
  }
}

/** Structured failure code for event standardization, lifecycle, and storage. */
export type RiskMonitorEventErrorCode =
  | 'RISK_MONITOR_EVENT_INVALID'
  | 'RISK_MONITOR_EVENT_IMMUTABLE'
  | 'RISK_MONITOR_EVENT_TRANSITION'
  | 'RISK_MONITOR_EVENT_NOT_FOUND'
  | 'RISK_MONITOR_IDEMPOTENCY_CONFLICT'

/** An event failed validation, an illegal transition, immutability, or idempotency checks. */
export class RiskMonitorEventError extends HarnessError {
  /** Structured event failure code. */
  readonly eventCode: RiskMonitorEventErrorCode

  /**
   * Create an event error.
   * @param message - human-readable message.
   * @param eventCode - structured failure code.
   * @param options - optional error options.
   */
  constructor(message: string, eventCode: RiskMonitorEventErrorCode, options?: ErrorOptions) {
    super(message, eventCode, options)
    this.eventCode = eventCode
  }
}

/** Structured failure code for risk lifecycle, evaluation, and manual cycle operations. */
export type RiskMonitorRiskErrorCode =
  | 'RISK_MONITOR_RISK_INPUT_INVALID'
  | 'RISK_MONITOR_ILLEGAL_TRANSITION'
  | 'RISK_MONITOR_ACTIVE_CYCLE_EXISTS'
  | 'RISK_MONITOR_VERSION_CONFLICT'
  | 'RISK_MONITOR_RISK_EVENT_NOT_FOUND'
  | 'RISK_MONITOR_RISK_CYCLE_NOT_FOUND'
  | 'RISK_MONITOR_RISK_STATE_INVALID'
  | 'RISK_MONITOR_ATTACK_EVENT_NOT_FOUND'
  | 'RISK_MONITOR_ATTACK_LINK_NOT_FOUND'
  | 'RISK_MONITOR_ATTACK_LINK_EXISTS'
  | 'RISK_MONITOR_ATTACK_LINK_STATE_INVALID'
  | 'RISK_MONITOR_ATTACK_ASSOCIATION_UNAVAILABLE'
  | 'RISK_MONITOR_PROPOSAL_NOT_FOUND'
  | 'RISK_MONITOR_PROPOSAL_STATE_INVALID'
  | 'RISK_MONITOR_PROPOSAL_TYPE_NOT_ALLOWED'
  | 'RISK_MONITOR_PROPOSAL_TARGET_NOT_ALLOWED'
  | 'RISK_MONITOR_PROPOSAL_RULE_UNAVAILABLE'

/** A risk evaluation or manual risk-cycle operation failed a lifecycle or concurrency check. */
export class RiskMonitorRiskError extends HarnessError {
  /** Structured risk lifecycle failure code. */
  readonly riskCode: RiskMonitorRiskErrorCode

  /**
   * Create a risk lifecycle error.
   * @param message - human-readable message.
   * @param riskCode - structured failure code.
   * @param options - optional error options.
   */
  constructor(message: string, riskCode: RiskMonitorRiskErrorCode, options?: ErrorOptions) {
    super(message, riskCode, options)
    this.riskCode = riskCode
  }
}

/** Structured failure code for Evidence append, versioning, and redaction. */
export type RiskMonitorEvidenceErrorCode =
  | 'RISK_MONITOR_EVIDENCE_INVALID'
  | 'RISK_MONITOR_EVIDENCE_OVERWRITE'
  | 'RISK_MONITOR_EVIDENCE_PII'
  | 'RISK_MONITOR_EVIDENCE_RAW_CONTENT'
  | 'RISK_MONITOR_EVIDENCE_CONTENT_REF'
  | 'RISK_MONITOR_EVIDENCE_VERSION'
  | 'RISK_MONITOR_EVIDENCE_HASH'

/** Evidence failed validation, append-only, redaction, or content-hash checks. */
export class RiskMonitorEvidenceError extends HarnessError {
  /** Structured evidence failure code. */
  readonly evidenceCode: RiskMonitorEvidenceErrorCode

  /**
   * Create an evidence error.
   * @param message - human-readable message.
   * @param evidenceCode - structured failure code.
   * @param options - optional error options.
   */
  constructor(message: string, evidenceCode: RiskMonitorEvidenceErrorCode, options?: ErrorOptions) {
    super(message, evidenceCode, options)
    this.evidenceCode = evidenceCode
  }
}
