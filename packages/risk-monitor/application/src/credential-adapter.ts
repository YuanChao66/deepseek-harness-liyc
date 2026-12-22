/** Reference-based credential access, rotation auditing, and administrator signing-key resolution. */
import { createHash, createPublicKey } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  canonicalizeJson,
  credentialRefSchema,
  verifyAdminCommandSignature,
  type AdminCommandFile,
  type ConfigValidationIssue,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord, type AuditRecordInput } from './audit.ts'
import type { CredentialReferencePort } from './config-service.ts'
import type { AuditPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'

/** Resolved credential value and the provider source that supplied it. */
export interface ResolvedCredentialValue {
  /** Secret value; callers must not persist, log, or audit it. */
  readonly value: string
  /** Provider source label, such as `memory`. */
  readonly source: string
  /** Optional ISO expiry timestamp; an expired value is rejected on access. */
  readonly expiresAt?: string
}

/** Provider-reported credential status without the secret value. */
export interface CredentialDescription {
  /** Whether the reference currently resolves to a credential. */
  readonly configured: boolean
  /** Provider source label, when configured. */
  readonly source?: string
  /** Whether the provider permits writing this reference. */
  readonly writable: boolean
  /** Provider-masked display text, when available. */
  readonly masked?: string
}

/** Minimal credential provider consumed by the adapter; implemented over DSH `ctx.credentials`. */
export interface CredentialProviderPort {
  /**
   * Resolve the current value for a reference at the moment of access.
   * @param credentialRef - validated DSH credential reference name.
   * @returns the current value, or undefined when the reference is not configured.
   */
  resolve(credentialRef: string): Promise<ResolvedCredentialValue | undefined>
  /**
   * Describe whether a reference is configured without returning its value.
   * @param credentialRef - validated DSH credential reference name.
   * @returns presence and source metadata.
   */
  describe(credentialRef: string): Promise<CredentialDescription>
}

/** Resolves the optional credentials service on each operation; returns null when unavailable. */
export type CredentialProviderResolver = () => CredentialProviderPort | null

/** Purpose of a credential access, recorded in audit metadata. */
export type CredentialAccessPurpose = 'source' | 'target' | 'webhook' | 'admin-signing-key'

/** Credential failure codes returned in structured errors. */
export type CredentialErrorCode =
  | 'CREDENTIAL_REF_INVALID'
  | 'CREDENTIAL_REF_NOT_CONFIGURED'
  | 'CREDENTIAL_SERVICE_UNAVAILABLE'
  | 'CREDENTIAL_RESOLUTION_FAILED'
  | 'CREDENTIAL_VALUE_INVALID'
  | 'CREDENTIAL_EXPIRED'
  | 'SIGNING_KEYRING_INVALID'
  | 'SIGNING_KEY_NOT_FOUND'

/** Structured credential access failure; messages never contain resolved values. */
export class RiskMonitorCredentialError extends HarnessError {
  /** Structured credential failure code. */
  override readonly code: CredentialErrorCode
  /** Credential reference name involved in the failed access. */
  readonly credentialRef: string
  /** Administrator key id selected inside the signing keyring, when applicable. */
  readonly keyId: string | null

  /**
   * Create a credential access error.
   * @param code - structured failure code.
   * @param credentialRef - credential reference name.
   * @param message - secret-free failure message.
   * @param keyId - signing key id, when the failure concerns one key.
   */
  constructor(code: CredentialErrorCode, credentialRef: string, message: string, keyId: string | null = null) {
    super(message, code)
    this.code = code
    this.name = 'RiskMonitorCredentialError'
    this.credentialRef = credentialRef
    this.keyId = keyId
  }
}

/** Resolved administrator signing key selected by keyId from the referenced keyring. */
export interface ResolvedAdminSigningKey {
  /** Key id selected from the keyring; this is not a credential reference name. */
  readonly keyId: string
  /** Credential reference that stores the keyring. */
  readonly credentialRef: string
  /** Public key in SPKI PEM form, suitable for Ed25519 signature verification. */
  readonly publicKeyPem: string
  /** Provider source label of the keyring credential. */
  readonly source: string
}

/** Dependencies of the credential adapter. */
export interface CredentialAdapterDeps {
  /** Optional credentials service resolver, invoked on every operation. */
  readonly provider: CredentialProviderResolver
  /** Audit sink for failed resolution and rotation records. */
  readonly audit: AuditPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger. */
  readonly logger: LoggerPort
  /** Active configuration snapshot identifier for audit records. */
  readonly configSnapshotIdProvider?: () => string | null
}

interface KeyringParseResult {
  readonly keys: ReadonlyMap<string, string>
}

type KeyringChangeKind = 'added' | 'updated' | 'removed'

interface KeyringChange {
  readonly keyId: string
  readonly kind: KeyringChangeKind
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalizeJson(value), 'utf8').digest('hex')
}

function fingerprintKeyring(keys: ReadonlyMap<string, string>): Map<string, string> {
  const fingerprints = new Map<string, string>()
  for (const [keyId, publicKeyPem] of keys) {
    fingerprints.set(keyId, createHash('sha256').update(publicKeyPem, 'utf8').digest('hex'))
  }
  return fingerprints
}

function diffKeyringFingerprints(previous: ReadonlyMap<string, string>, current: ReadonlyMap<string, string>): KeyringChange[] {
  const keyIds = [...new Set([...previous.keys(), ...current.keys()])].sort()
  const changes: KeyringChange[] = []
  for (const keyId of keyIds) {
    const before = previous.get(keyId)
    const after = current.get(keyId)
    if (before === undefined && after !== undefined) changes.push({ keyId, kind: 'added' })
    else if (before !== undefined && after === undefined) changes.push({ keyId, kind: 'removed' })
    else if (before !== after) changes.push({ keyId, kind: 'updated' })
  }
  return changes
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Parse an administrator signing keyring credential value.
 * @param value - JSON keyring text with a single `keys` object.
 * @param credentialRef - credential reference name for error metadata.
 * @returns parsed public keys by key id.
 */
function parseSigningKeyring(value: string, credentialRef: string): KeyringParseResult {
  let parsed: unknown
  try {
    parsed = JSON.parse(value)
  } catch {
    throw new RiskMonitorCredentialError('SIGNING_KEYRING_INVALID', credentialRef, 'Administrator signing key credential is not a valid JSON keyring')
  }
  if (!isRecord(parsed) || Object.keys(parsed).length !== 1 || !isRecord(parsed.keys)) {
    throw new RiskMonitorCredentialError('SIGNING_KEYRING_INVALID', credentialRef, 'Administrator signing key credential must contain only a keys object')
  }
  const entries = Object.entries(parsed.keys)
  const keys = new Map<string, string>()
  for (const [keyId, pem] of entries) {
    if (keyId.trim().length === 0 || typeof pem !== 'string' || pem.trim().length === 0) {
      throw new RiskMonitorCredentialError('SIGNING_KEYRING_INVALID', credentialRef, 'Administrator signing keyring entries require a non-empty key id and PEM key')
    }
    if (pem.includes('PRIVATE KEY')) {
      throw new RiskMonitorCredentialError('SIGNING_KEYRING_INVALID', credentialRef, 'Administrator signing keyring entries must contain public keys only')
    }
    try {
      const publicKey = createPublicKey(pem)
      keys.set(keyId, String(publicKey.export({ type: 'spki', format: 'pem' })))
    } catch {
      throw new RiskMonitorCredentialError('SIGNING_KEYRING_INVALID', credentialRef, 'Administrator signing keyring entry is not a valid public key')
    }
  }
  return { keys }
}

/**
 * Adapter over the DSH credentials service. It validates references, resolves the
 * current value on every access without caching, fails closed with structured
 * errors and audit records, and audits rotation events with reference names and
 * key ids only.
 */
export class CredentialAdapter implements CredentialReferencePort {
  private readonly providerResolver: CredentialProviderResolver
  private readonly audit: AuditPort
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort
  private readonly logger: LoggerPort
  private readonly configSnapshotIdProvider: () => string | null
  private trackedRefs = new Set<string>()
  private adminSigningKeyRef: string | null = null
  private adminKeyFingerprints: Map<string, string> | null = null
  private operationQueue: Promise<void> = Promise.resolve()

  /**
   * Create an adapter over an optional credential provider.
   * @param deps - audit, clock, identifier, logger, and provider dependencies.
   */
  constructor(deps: CredentialAdapterDeps) {
    this.providerResolver = deps.provider
    this.audit = deps.audit
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
    this.logger = deps.logger
    this.configSnapshotIdProvider = deps.configSnapshotIdProvider ?? (() => null)
  }

  /**
   * Validate a credential reference without resolving its value.
   * @param credentialRef - credential reference name from configuration.
   * @returns a structured validation issue, or null when the reference is usable.
   */
  async validateReference(credentialRef: string): Promise<ConfigValidationIssue | null> {
    if (!credentialRefSchema.safeParse(credentialRef).success) {
      return {
        code: 'CREDENTIAL_REF_INVALID',
        path: 'credentialRef',
        message: 'Credential reference must be a DSH POSIX reference name',
      }
    }
    const provider = this.providerResolver()
    if (provider === null) {
      return {
        code: 'CREDENTIAL_REF_NOT_CONFIGURED',
        path: 'credentialRef',
        message: 'Credential service is not available; credential reference is not configured',
      }
    }
    try {
      const description = await provider.describe(credentialRef)
      if (description.configured) return null
      return {
        code: 'CREDENTIAL_REF_NOT_CONFIGURED',
        path: 'credentialRef',
        message: 'Credential reference is not configured',
      }
    } catch (error) {
      this.logger.warn('risk-monitor credential reference validation failed', {
        credentialRef,
        errorName: error instanceof Error ? error.name : 'unknown',
      })
      return {
        code: 'CREDENTIAL_RESOLUTION_FAILED',
        path: 'credentialRef',
        message: 'Credential reference could not be described',
      }
    }
  }

  /**
   * Check whether a credential reference is configured without returning its value.
   * @param credentialRef - credential reference name.
   * @returns true when the reference is valid and configured.
   */
  async isConfigured(credentialRef: string): Promise<boolean> {
    return (await this.validateReference(credentialRef)) === null
  }

  /**
   * Resolve the current value for one external access. Values are never cached
   * across operations; failures are audited and thrown as structured errors.
   * @param credentialRef - credential reference name.
   * @param purpose - access purpose for audit metadata.
   * @returns the current credential value and provider source.
   */
  async resolveForAccess(credentialRef: string, purpose: CredentialAccessPurpose): Promise<ResolvedCredentialValue> {
    return this.resolveValue(credentialRef, purpose, true)
  }

  private async resolveValue(
    credentialRef: string,
    purpose: CredentialAccessPurpose,
    auditFailure: boolean,
  ): Promise<ResolvedCredentialValue> {
    const reject = async (code: CredentialErrorCode, message: string): Promise<never> => {
      if (auditFailure) await this.auditResolutionFailure(credentialRef, purpose, code)
      throw new RiskMonitorCredentialError(code, credentialRef, message)
    }
    if (!credentialRefSchema.safeParse(credentialRef).success) {
      return reject('CREDENTIAL_REF_INVALID', 'Credential reference must be a DSH POSIX reference name')
    }
    const provider = this.providerResolver()
    if (provider === null) {
      return reject('CREDENTIAL_SERVICE_UNAVAILABLE', 'Credential service is not available; credential reference cannot be resolved')
    }
    let resolved: ResolvedCredentialValue | undefined
    try {
      resolved = await provider.resolve(credentialRef)
    } catch (error) {
      if (auditFailure) {
        this.logger.warn('risk-monitor credential resolution failed', {
          credentialRef,
          purpose,
          errorName: error instanceof Error ? error.name : 'unknown',
        })
      }
      return reject('CREDENTIAL_RESOLUTION_FAILED', 'Credential reference could not be resolved')
    }
    if (resolved === undefined || resolved.value.length === 0) {
      const code = resolved === undefined ? 'CREDENTIAL_REF_NOT_CONFIGURED' : 'CREDENTIAL_VALUE_INVALID'
      const message = resolved === undefined
        ? 'Credential reference is not configured'
        : 'Credential reference resolved to an empty value'
      return reject(code, message)
    }
    if (resolved.expiresAt !== undefined) {
      const expiresAt = Date.parse(resolved.expiresAt)
      if (Number.isNaN(expiresAt)) {
        return reject('CREDENTIAL_VALUE_INVALID', 'Credential reference has an invalid expiry timestamp')
      }
      if (expiresAt <= Date.parse(this.clock.now())) {
        return reject('CREDENTIAL_EXPIRED', 'Credential reference is expired')
      }
    }
    this.logger.debug('risk-monitor credential resolved', { credentialRef, purpose, source: resolved.source })
    return resolved
  }

  /**
   * Resolve the administrator signing key selected by keyId from the current
   * keyring value. This is the key-id selection base for P6 command
   * authentication; P6 owns full command validation, ACL, nonce checks, and the
   * watcher.
   * @param signingKeyRef - credential reference storing the JSON keyring.
   * @param keyId - key id selecting one key from the keyring.
   * @returns the selected public key and reference metadata.
   */
  async resolveAdminSigningKey(signingKeyRef: string, keyId: string): Promise<ResolvedAdminSigningKey> {
    if (keyId.trim().length === 0) {
      await this.auditSigningKeyFailure(signingKeyRef, keyId, 'SIGNING_KEY_NOT_FOUND')
      throw new RiskMonitorCredentialError(
        'SIGNING_KEY_NOT_FOUND',
        signingKeyRef,
        'Administrator signing key id must not be empty',
        keyId,
      )
    }
    let resolved: ResolvedCredentialValue
    try {
      resolved = await this.resolveForAccess(signingKeyRef, 'admin-signing-key')
    } catch (error) {
      if (error instanceof RiskMonitorCredentialError) {
        await this.auditSigningKeyFailure(signingKeyRef, keyId, error.code)
      }
      throw error
    }
    let keyring: KeyringParseResult
    try {
      keyring = parseSigningKeyring(resolved.value, signingKeyRef)
    } catch (error) {
      const code = error instanceof RiskMonitorCredentialError ? error.code : 'SIGNING_KEYRING_INVALID'
      await this.auditSigningKeyFailure(signingKeyRef, keyId, code)
      throw error
    }
    const publicKeyPem = keyring.keys.get(keyId)
    if (publicKeyPem === undefined) {
      await this.auditSigningKeyFailure(signingKeyRef, keyId, 'SIGNING_KEY_NOT_FOUND')
      throw new RiskMonitorCredentialError(
        'SIGNING_KEY_NOT_FOUND',
        signingKeyRef,
        'Administrator signing key id is not present in the current keyring',
        keyId,
      )
    }
    return { keyId, credentialRef: signingKeyRef, publicKeyPem, source: resolved.source }
  }

  /**
   * Verify an administrator command signature against the key selected by the
   * command's keyId. This is an adapter primitive for P6; it does not check
   * ACL, timestamps, nonces, or replay.
   * @param command - parsed administrator command file.
   * @param signingKeyRef - credential reference storing the JSON keyring.
   * @returns true when the signature verifies with the current key for keyId.
   */
  async verifyAdminCommand(command: AdminCommandFile, signingKeyRef: string): Promise<boolean> {
    const keyId = command.keyId
    if (keyId === null || keyId === undefined || keyId.trim().length === 0) return false
    try {
      const key = await this.resolveAdminSigningKey(signingKeyRef, keyId)
      try {
        return verifyAdminCommandSignature(command, key.publicKeyPem)
      } catch (error) {
        this.logger.warn('risk-monitor administrator signature verification failed', {
          credentialRef: signingKeyRef,
          keyId,
          errorName: error instanceof Error ? error.name : 'unknown',
        })
        return false
      }
    } catch (error) {
      if (error instanceof RiskMonitorCredentialError) return false
      throw error
    }
  }

  /**
   * Record the credential references owned by the active configuration snapshot.
   * References accumulate across snapshots so rotation of a reference removed
   * by a later reload is still audited. Changing the administrator signing key
   * reference resets its keyring baseline and resolves the current keyring
   * immediately without writing rotation records.
   * @param credentialRefs - credential reference names from the active snapshot.
   * @param adminSigningKeyRef - administrator signing key reference, when configured.
   * @returns completion after tracking and baseline resolution settle.
   */
  async trackActiveCredentials(credentialRefs: readonly string[], adminSigningKeyRef: string | null): Promise<void> {
    return this.enqueue(async () => {
      for (const credentialRef of credentialRefs) this.trackedRefs.add(credentialRef)
      if (adminSigningKeyRef !== null) this.trackedRefs.add(adminSigningKeyRef)
      const adminReferenceChanged = this.adminSigningKeyRef !== adminSigningKeyRef
      this.adminSigningKeyRef = adminSigningKeyRef
      if (!adminReferenceChanged) return
      this.adminKeyFingerprints = null
      if (adminSigningKeyRef === null) return
      await this.establishAdminSigningKeyBaseline(adminSigningKeyRef)
    })
  }

  /**
   * Handle a DSH `credentials/reference-updated` event. Only tracked references
   * are audited; audit state contains reference names and key ids, never values.
   * For the administrator signing keyring, only key ids whose fingerprint was
   * added, updated, or removed since the previous parsed keyring are audited;
   * the first parsed keyring establishes the baseline without rotation records.
   * @param credentialRef - reference whose stored value changed.
   * @returns completion after rotation audit records are written.
   */
  async handleReferenceUpdated(credentialRef: string): Promise<void> {
    return this.enqueue(async () => {
      if (!this.trackedRefs.has(credentialRef)) return
      await this.writeAudit({
        action: 'credential.rotate',
        resultStatus: 'SUCCESS',
        params: { credentialRef },
        afterState: { credentialRef },
      })
      if (credentialRef !== this.adminSigningKeyRef) return
      let resolved: ResolvedCredentialValue
      try {
        resolved = await this.resolveForAccess(credentialRef, 'admin-signing-key')
      } catch (error) {
        const code = error instanceof RiskMonitorCredentialError ? error.code : 'CREDENTIAL_RESOLUTION_FAILED'
        await this.writeAudit({
          action: 'admin.signing_key.rotate',
          resultStatus: 'FAILED',
          params: { credentialRef },
          afterState: { credentialRef, code },
        })
        return
      }
      let keyring: KeyringParseResult
      try {
        keyring = parseSigningKeyring(resolved.value, credentialRef)
      } catch (error) {
        const code = error instanceof RiskMonitorCredentialError ? error.code : 'SIGNING_KEYRING_INVALID'
        await this.writeAudit({
          action: 'admin.signing_key.rotate',
          resultStatus: 'FAILED',
          params: { credentialRef },
          afterState: { credentialRef, code },
        })
        return
      }
      const current = fingerprintKeyring(keyring.keys)
      const previous = this.adminKeyFingerprints ?? new Map<string, string>()
      this.adminKeyFingerprints = current
      for (const change of diffKeyringFingerprints(previous, current)) {
        await this.writeAudit({
          action: 'admin.signing_key.rotate',
          resultStatus: 'SUCCESS',
          params: { credentialRef, keyId: change.keyId, change: change.kind },
          afterState: {
            credentialRef,
            keyId: change.keyId,
            change: change.kind,
            ...(change.kind === 'removed' ? { revoked: true } : {}),
          },
        })
      }
    })
  }

  private enqueue(operation: () => Promise<void>): Promise<void> {
    const result = this.operationQueue.then(operation)
    this.operationQueue = result.then(
      () => undefined,
      (error: unknown) => {
        this.logger.error('risk-monitor credential rotation processing failed', {
          errorName: error instanceof Error ? error.name : 'unknown',
        })
      },
    )
    return result
  }

  private async establishAdminSigningKeyBaseline(credentialRef: string): Promise<void> {
    try {
      const resolved = await this.resolveValue(credentialRef, 'admin-signing-key', false)
      const keyring = parseSigningKeyring(resolved.value, credentialRef)
      this.adminKeyFingerprints = fingerprintKeyring(keyring.keys)
    } catch (error) {
      this.adminKeyFingerprints = null
      this.logger.warn('risk-monitor administrator signing key baseline unavailable', {
        credentialRef,
        errorName: error instanceof Error ? error.name : 'unknown',
      })
    }
  }

  private async auditResolutionFailure(
    credentialRef: string,
    purpose: CredentialAccessPurpose,
    code: CredentialErrorCode,
  ): Promise<void> {
    await this.writeAudit({
      action: 'credential.resolve',
      resultStatus: 'REJECTED',
      params: { credentialRef, purpose },
      beforeState: { credentialRef, purpose },
      afterState: { credentialRef, purpose, code },
    })
  }

  private async auditSigningKeyFailure(credentialRef: string, keyId: string, code: CredentialErrorCode): Promise<void> {
    await this.writeAudit({
      action: 'admin.signing_key.resolve',
      resultStatus: 'REJECTED',
      params: { credentialRef, keyId },
      beforeState: { credentialRef, keyId },
      afterState: { credentialRef, keyId, code },
    })
  }

  private async writeAudit(input: {
    readonly action: string
    readonly resultStatus: 'SUCCESS' | 'REJECTED' | 'FAILED'
    readonly params: Record<string, unknown>
    readonly beforeState?: Record<string, unknown> | null
    readonly afterState?: Record<string, unknown> | null
  }): Promise<void> {
    const auditId = this.idGenerator.nextId('audit')
    const at = this.clock.now()
    try {
      const recordInput: AuditRecordInput = {
        auditId,
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-host',
        action: input.action,
        objectRefs: [],
        paramsHash: sha256Json(input.params),
        resultStatus: input.resultStatus,
        at,
        traceId: auditId,
        requestId: auditId,
        configSnapshotId: this.configSnapshotIdProvider(),
        beforeState: input.beforeState ?? null,
        afterState: input.afterState ?? null,
      }
      const credentialRef = typeof input.params.credentialRef === 'string' ? input.params.credentialRef : null
      if (credentialRef !== null) {
        recordInput.objectRefs = [{ type: 'credential_reference', id: credentialRef }]
      }
      await this.audit.write(buildAuditRecord(recordInput))
    } catch (error) {
      this.logger.error('Failed to emit risk-monitor credential audit record', {
        action: input.action,
        auditId,
        error: errorMessage(error),
      })
    }
  }
}
