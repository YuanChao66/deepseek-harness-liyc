/** Configuration loading, validation, immutable snapshots, atomic switching, rollback, and work binding. */
import { createHash } from 'node:crypto'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  CONTRACT_SCHEMA_VERSION,
  bindConfigSnapshotId,
  businessConfigSchema,
  canonicalizeJson,
  normalizeConfigSnapshotIds,
  validateBusinessConfig,
  validateConfigSnapshotBinding,
  type AuditRecord,
  type BusinessConfig,
  type ConfigSnapshot,
  type ConfigValidationIssue,
  type DshRuntimeConfig,
  type ObjectRef,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord, type AuditRecordInput } from './audit.ts'
import {
  InMemoryConfigSnapshotContentPort,
  InMemoryConfigStore,
  type ConfigStorePort,
} from './config-store.ts'
import { validateProductionComponentMappings } from './component-mapping-gate.ts'
import { RiskMonitorBusinessConfigError } from './errors.ts'
import type {
  AuditPort,
  BusinessConfigPort,
  ClockPort,
  IdGeneratorPort,
  LoggerPort,
} from './ports.ts'

/** Validates credential references without resolving their secret values. */
export interface CredentialReferencePort {
  /**
   * Check whether a credential reference resolves to a configured credential.
   * @param credentialRef - opaque credential reference name.
   * @returns true when the reference is configured.
   */
  isConfigured(credentialRef: string): Promise<boolean>
  /**
   * Validate a credential reference and return a secret-free issue when unusable.
   * @param credentialRef - credential reference name.
   * @returns a structured issue, or null when the reference is usable.
   */
  validateReference?(credentialRef: string): Promise<ConfigValidationIssue | null>
  /**
   * Record the references owned by the active snapshot so rotation events can be audited.
   * @param credentialRefs - credential reference names from the active snapshot.
   * @param adminSigningKeyRef - administrator signing key reference, when configured.
   * @returns completion when asynchronous tracking is supported.
   */
  trackActiveCredentials?(credentialRefs: readonly string[], adminSigningKeyRef: string | null): void | Promise<void>
}

/** Snapshot content sidecar, immutable by snapshot identifier. */
export interface ConfigSnapshotContentPort {
  /**
   * Write parsed business configuration for a snapshot.
   * @param configSnapshotId - snapshot identifier.
   * @param config - parsed business configuration.
   * @returns completion after durable write.
   */
  write(configSnapshotId: string, config: BusinessConfig): Promise<void>
  /**
   * Read parsed business configuration for a snapshot.
   * @param configSnapshotId - snapshot identifier.
   * @returns parsed business configuration.
   */
  read(configSnapshotId: string): Promise<BusinessConfig>
}

/** Dependencies of the configuration service. */
export interface ConfigServiceDeps {
  /** Business configuration loader. */
  readonly loader: BusinessConfigPort
  /** Snapshot content store; defaults to an in-memory store. */
  readonly content?: ConfigSnapshotContentPort
  /** Current DSH runtime configuration, or null before resolution. */
  readonly runtimeConfig: () => DshRuntimeConfig | null
  /** Snapshot, command, audit, and cycle store, or a lazy resolver for it; defaults to an in-memory store. */
  readonly store?: ConfigStorePort | (() => ConfigStorePort)
  /** Audit sink. */
  readonly audit: AuditPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger. */
  readonly logger: LoggerPort
  /** Optional credential-reference validator; absent when the credential adapter is not wired. */
  readonly credentialReferences?: CredentialReferencePort
}

/** Input for a configuration reload or rollback. */
export interface ConfigChangeInput {
  /** Active version the operator expects to replace. */
  readonly expectedVersion: number
  /** Operator-provided reason. */
  readonly reason: string
  /** Operator identifier. */
  readonly operator: string
  /** Administrator command identifier, when invoked through the admin channel. */
  readonly commandId?: string
}

/** Input for a configuration rollback. */
export interface ConfigRollbackInput extends ConfigChangeInput {
  /** Historical snapshot version to reactivate as a new version. */
  readonly targetVersion: number
}

/** Error codes returned by reload and rollback outcomes. */
export type ConfigChangeErrorCode = 'VALIDATION_ERROR' | 'NOT_FOUND' | 'CONFLICT'

/** Structured failure of a reload or rollback. */
export interface ConfigChangeError {
  /** Tool-level error code. */
  readonly code: ConfigChangeErrorCode
  /** Human-readable failure message. */
  readonly message: string
  /** Structured configuration issues, when validation failed. */
  readonly issues?: readonly ConfigValidationIssue[]
}

/** Result of a reload or rollback. */
export interface ConfigChangeResult {
  /** New active snapshot on success, or null on failure. */
  readonly snapshot: ConfigSnapshot | null
  /** Audit record written for the attempt. */
  readonly auditRef: string
  /** Failure details, or null on success. */
  readonly error: ConfigChangeError | null
}

/** Fixed snapshot binding for a newly created task or cycle. */
export interface ConfigBinding {
  /** Snapshot row fixed at creation time. */
  readonly snapshot: ConfigSnapshot
  /** Parsed business configuration fixed at creation time. */
  readonly config: BusinessConfig
}

interface LoadedConfig {
  readonly config: BusinessConfig
  readonly credentialRefs: string[]
  readonly businessConfigHash: string
  readonly scheduleSnapshotHash: string
}

function sha256Text(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function sha256Json(value: unknown): string {
  return sha256Text(canonicalizeJson(value === undefined ? null : value))
}

function collectCredentialRefs(config: BusinessConfig, runtimeConfig: DshRuntimeConfig | null): string[] {
  const refs = new Set<string>()
  const sources = Array.isArray(config.sources) ? config.sources : []
  for (const source of sources) {
    if (typeof source.credentialRef === 'string') refs.add(source.credentialRef)
  }
  const targets = Array.isArray(config.targets) ? config.targets : []
  for (const target of targets) {
    if (typeof target.credentialRef === 'string' && target.credentialRef.length > 0) refs.add(target.credentialRef)
  }
  const webhookRef = config.notification.webhook.credentialRef
  if (typeof webhookRef === 'string' && webhookRef.length > 0) refs.add(webhookRef)
  const signingKeyRef = runtimeConfig?.admin.signingKeyRef
  if (typeof signingKeyRef === 'string' && signingKeyRef.length > 0) refs.add(signingKeyRef)
  return [...refs].sort()
}

function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index])
}

function snapshotState(snapshot: ConfigSnapshot | null): Record<string, unknown> | null {
  if (snapshot === null) return null
  return {
    configSnapshotId: snapshot.configSnapshotId,
    version: snapshot.version,
    dshConfigHash: snapshot.dshConfigHash,
    businessConfigHash: snapshot.businessConfigHash,
    scheduleSnapshotHash: snapshot.scheduleSnapshotHash,
    status: snapshot.status,
    rolledBackFrom: snapshot.rolledBackFrom ?? null,
  }
}

function errorCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const value = (error as { code?: unknown }).code
    return typeof value === 'string' ? value : undefined
  }
  return undefined
}

function schemaIssues(error: { issues: readonly { path: readonly PropertyKey[]; message: string }[] }): ConfigValidationIssue[] {
  return error.issues.map(issue => ({
    code: 'SCHEMA_INVALID',
    path: issue.path.map(part => String(part)).join('.'),
    message: issue.message,
  }))
}

/**
 * Configuration service owning snapshot validation, persistence, switching, rollback, and work binding.
 */
export class ConfigService {
  private readonly loader: BusinessConfigPort
  private readonly content: ConfigSnapshotContentPort
  private readonly runtimeConfig: () => DshRuntimeConfig | null
  private readonly storeProvider: ConfigStorePort | (() => ConfigStorePort)
  private readonly audit: AuditPort
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort
  private readonly logger: LoggerPort
  private readonly credentialReferences: CredentialReferencePort | undefined
  private pending: LoadedConfig | null = null
  private cachedActiveSnapshotId: string | null = null
  private activeBusinessConfig: BusinessConfig | null = null

  /**
   * Create a configuration service.
   * @param deps - configuration service dependencies.
   */
  constructor(deps: ConfigServiceDeps) {
    this.loader = deps.loader
    this.content = deps.content ?? new InMemoryConfigSnapshotContentPort()
    this.runtimeConfig = deps.runtimeConfig
    this.storeProvider = deps.store ?? new InMemoryConfigStore()
    this.audit = deps.audit
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
    this.logger = deps.logger
    this.credentialReferences = deps.credentialReferences
  }

  private get store(): ConfigStorePort {
    return typeof this.storeProvider === 'function' ? this.storeProvider() : this.storeProvider
  }

  /**
   * Load and fully validate the business configuration, including credential references when an adapter is wired.
   * @returns parsed business configuration.
   */
  async loadAndValidate(): Promise<BusinessConfig> {
    const config = await this.loader.loadAndValidate()
    const configIssues = [...validateBusinessConfig(config), ...validateProductionComponentMappings(config)]
    if (configIssues.length > 0) throw new RiskMonitorBusinessConfigError(configIssues)
    const issues = await this.validateCredentialReferences(config)
    if (issues.length > 0) throw new RiskMonitorBusinessConfigError(issues)
    const credentialRefs = collectCredentialRefs(config, this.runtimeConfig())
    this.pending = {
      config,
      credentialRefs,
      businessConfigHash: sha256Json(normalizeConfigSnapshotIds(config)),
      scheduleSnapshotHash: sha256Json(config.schedule),
    }
    return config
  }

  /**
   * Activate the loaded configuration as version 1 or reuse an equivalent active snapshot.
   * @returns active snapshot.
   */
  async activateInitialSnapshot(): Promise<ConfigSnapshot> {
    const loaded = this.pending ?? await this.loadAndValidateFromLoader()
    const dshHash = sha256Json(this.runtimeConfig())
    const active = await this.store.getActiveConfigSnapshot()
    if (active !== null
      && active.businessConfigHash === loaded.businessConfigHash
      && active.scheduleSnapshotHash === loaded.scheduleSnapshotHash
      && active.dshConfigHash === dshHash
      && sameStrings(active.credentialRefs, loaded.credentialRefs)) {
      this.activeBusinessConfig = await this.readValidatedContent(active.configSnapshotId)
      this.cachedActiveSnapshotId = active.configSnapshotId
      await this.trackActiveCredentials(active.credentialRefs)
      return active
    }
    const at = this.clock.now()
    const snapshotId = this.idGenerator.nextId('config')
    const version = active === null ? 1 : (await this.nextVersion())
    const snapshot = this.buildSnapshot({
      configSnapshotId: snapshotId,
      version,
      dshConfigHash: dshHash,
      businessConfigHash: loaded.businessConfigHash,
      scheduleSnapshotHash: loaded.scheduleSnapshotHash,
      credentialRefs: loaded.credentialRefs,
      at,
      status: 'ACTIVE',
      rolledBackFrom: null,
    })
    const auditId = this.idGenerator.nextId('audit')
    const audit = this.buildConfigAudit({
      auditId,
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-host',
      action: 'config.activate',
      snapshot,
      before: active,
      resultStatus: 'SUCCESS',
      at,
      traceId: auditId,
      requestId: auditId,
      paramsHash: sha256Json({
        operation: 'activate',
        version,
        businessConfigHash: loaded.businessConfigHash,
        scheduleSnapshotHash: loaded.scheduleSnapshotHash,
      }),
    })
    await this.content.write(snapshotId, bindConfigSnapshotId(loaded.config, snapshotId))
    await this.store.commitConfigSnapshot({
      next: snapshot,
      expectedActiveVersion: active?.version ?? null,
      previousActiveStatus: active === null ? null : 'SUPERSEDED',
      audit,
    })
    this.cachedActiveSnapshotId = snapshotId
    this.activeBusinessConfig = loaded.config
    await this.emitAudit(audit)
    await this.trackActiveCredentials(snapshot.credentialRefs)
    return snapshot
  }

  /**
   * Reload the business configuration, switching only when validation succeeds and the active version matches.
   * @param input - expected version, reason, operator, and optional command id.
   * @returns change outcome with the new snapshot or structured error.
   */
  async reload(input: ConfigChangeInput): Promise<ConfigChangeResult> {
    const active = await this.store.getActiveConfigSnapshot()
    let loaded: LoadedConfig
    try {
      loaded = await this.loadAndValidateFromLoader()
    } catch (error) {
      const issues = error instanceof RiskMonitorBusinessConfigError
        ? error.issues
        : [{
          code: errorCode(error) ?? 'BUSINESS_CONFIG_INVALID',
          path: 'businessConfig',
          message: errorMessage(error),
        }]
      this.logger.warn('risk-monitor configuration reload rejected; retaining active snapshot', {
        expectedVersion: input.expectedVersion,
        activeVersion: active?.version ?? null,
        issueCodes: issues.map(issue => issue.code),
      })
      const audit = await this.writeRejectedChangeAudit({
        action: 'config.reload',
        input,
        active,
        resultStatus: 'REJECTED',
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Business configuration validation failed',
          issues,
        },
        params: { operation: 'CONFIG_RELOAD', expectedVersion: input.expectedVersion, reason: input.reason, operator: input.operator },
      })
      return {
        snapshot: null,
        auditRef: audit,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Business configuration validation failed',
          issues,
        },
      }
    }
    if (active !== null && input.expectedVersion !== active.version) {
      return this.conflictResult('config.reload', input, active, input.expectedVersion)
    }
    if (active === null && input.expectedVersion !== 0) {
      return this.conflictResult('config.reload', input, active, input.expectedVersion)
    }
    const at = this.clock.now()
    const snapshotId = this.idGenerator.nextId('config')
    const version = await this.nextVersion()
    const dshHash = sha256Json(this.runtimeConfig())
    const snapshot = this.buildSnapshot({
      configSnapshotId: snapshotId,
      version,
      dshConfigHash: dshHash,
      businessConfigHash: loaded.businessConfigHash,
      scheduleSnapshotHash: loaded.scheduleSnapshotHash,
      credentialRefs: loaded.credentialRefs,
      at,
      status: 'ACTIVE',
      rolledBackFrom: null,
    })
    const auditId = this.idGenerator.nextId('audit')
    const audit = this.buildConfigAudit({
      auditId,
      actorType: 'ADMIN',
      actorId: input.operator,
      action: 'config.reload',
      snapshot,
      before: active,
      resultStatus: 'SUCCESS',
      at,
      traceId: input.commandId ?? auditId,
      requestId: input.commandId ?? auditId,
      paramsHash: sha256Json({
        operation: 'CONFIG_RELOAD',
        expectedVersion: input.expectedVersion,
        reason: input.reason,
        operator: input.operator,
      }),
    })
    try {
      await this.content.write(snapshotId, bindConfigSnapshotId(loaded.config, snapshotId))
      await this.store.commitConfigSnapshot({
        next: snapshot,
        expectedActiveVersion: active?.version ?? null,
        previousActiveStatus: active === null ? null : 'SUPERSEDED',
        audit,
      })
    } catch (error) {
      if (errorCode(error) === 'CONFLICT') {
        const current = await this.store.getActiveConfigSnapshot()
        return this.conflictResult('config.reload', input, current, input.expectedVersion)
      }
      throw error
    }
    this.cachedActiveSnapshotId = snapshotId
    this.activeBusinessConfig = loaded.config
    await this.emitAudit(audit)
    await this.trackActiveCredentials(snapshot.credentialRefs)
    return { snapshot, auditRef: auditId, error: null }
  }

  /**
   * Roll back to a historical snapshot by creating a new active version; historical rows stay unchanged.
   * @param input - expected version, target version, reason, operator, and optional command id.
   * @returns change outcome with the new snapshot or structured error.
   */
  async rollback(input: ConfigRollbackInput): Promise<ConfigChangeResult> {
    const active = await this.store.getActiveConfigSnapshot()
    if (active !== null && input.expectedVersion !== active.version) {
      return this.conflictResult('config.rollback', input, active, input.expectedVersion)
    }
    if (active === null && input.expectedVersion !== 0) {
      return this.conflictResult('config.rollback', input, active, input.expectedVersion)
    }
    const target = await this.store.getConfigSnapshotByVersion(input.targetVersion)
    if (target === null) {
      const error: ConfigChangeError = {
        code: 'NOT_FOUND',
        message: `Configuration snapshot version ${input.targetVersion} was not found`,
      }
      const audit = await this.writeRejectedChangeAudit({
        action: 'config.rollback',
        input,
        active,
        resultStatus: 'REJECTED',
        error,
        params: { operation: 'CONFIG_ROLLBACK', expectedVersion: input.expectedVersion, targetVersion: input.targetVersion, reason: input.reason, operator: input.operator },
      })
      return { snapshot: null, auditRef: audit, error }
    }
    if (active !== null && target.configSnapshotId === active.configSnapshotId) {
      const error: ConfigChangeError = {
        code: 'CONFLICT',
        message: 'Rollback target is already the active configuration snapshot',
      }
      const audit = await this.writeRejectedChangeAudit({
        action: 'config.rollback',
        input,
        active,
        resultStatus: 'REJECTED',
        error,
        params: { operation: 'CONFIG_ROLLBACK', expectedVersion: input.expectedVersion, targetVersion: input.targetVersion, reason: input.reason, operator: input.operator },
      })
      return { snapshot: null, auditRef: audit, error }
    }
    let targetConfig: BusinessConfig
    let rollbackCredentialRefs: string[]
    try {
      targetConfig = await this.readValidatedContent(target.configSnapshotId)
      const credentialIssues = await this.validateCredentialReferences(targetConfig)
      if (credentialIssues.length > 0) throw new RiskMonitorBusinessConfigError(credentialIssues)
      rollbackCredentialRefs = collectCredentialRefs(targetConfig, this.runtimeConfig())
    } catch (error) {
      const issues = error instanceof RiskMonitorBusinessConfigError
        ? error.issues
        : [{
          code: errorCode(error) ?? 'CONFIG_SNAPSHOT_CONTENT_INVALID',
          path: 'businessConfig',
          message: errorMessage(error),
        }]
      const failure: ConfigChangeError = {
        code: 'VALIDATION_ERROR',
        message: 'Rollback target configuration failed validation',
        issues,
      }
      const audit = await this.writeRejectedChangeAudit({
        action: 'config.rollback',
        input,
        active,
        resultStatus: 'REJECTED',
        error: failure,
        params: { operation: 'CONFIG_ROLLBACK', expectedVersion: input.expectedVersion, targetVersion: input.targetVersion, reason: input.reason, operator: input.operator },
      })
      return { snapshot: null, auditRef: audit, error: failure }
    }
    const at = this.clock.now()
    const snapshotId = this.idGenerator.nextId('config')
    const version = await this.nextVersion()
    const dshHash = sha256Json(this.runtimeConfig())
    const snapshot = this.buildSnapshot({
      configSnapshotId: snapshotId,
      version,
      dshConfigHash: dshHash,
      businessConfigHash: target.businessConfigHash,
      scheduleSnapshotHash: target.scheduleSnapshotHash,
      credentialRefs: rollbackCredentialRefs,
      at,
      status: 'ACTIVE',
      rolledBackFrom: active?.configSnapshotId ?? null,
    })
    const auditId = this.idGenerator.nextId('audit')
    const audit = this.buildConfigAudit({
      auditId,
      actorType: 'ADMIN',
      actorId: input.operator,
      action: 'config.rollback',
      snapshot,
      before: active,
      resultStatus: 'SUCCESS',
      at,
      traceId: input.commandId ?? auditId,
      requestId: input.commandId ?? auditId,
      paramsHash: sha256Json({
        operation: 'CONFIG_ROLLBACK',
        expectedVersion: input.expectedVersion,
        targetVersion: input.targetVersion,
        reason: input.reason,
        operator: input.operator,
      }),
      targetVersion: target.version,
    })
    try {
      await this.content.write(snapshotId, bindConfigSnapshotId(targetConfig, snapshotId))
      await this.store.commitConfigSnapshot({
        next: snapshot,
        expectedActiveVersion: active?.version ?? null,
        previousActiveStatus: active === null ? null : 'ROLLED_BACK',
        audit,
      })
    } catch (error) {
      if (errorCode(error) === 'CONFLICT') {
        const current = await this.store.getActiveConfigSnapshot()
        return this.conflictResult('config.rollback', input, current, input.expectedVersion)
      }
      throw error
    }
    this.cachedActiveSnapshotId = snapshotId
    this.activeBusinessConfig = targetConfig
    await this.emitAudit(audit)
    await this.trackActiveCredentials(snapshot.credentialRefs)
    return { snapshot, auditRef: auditId, error: null }
  }

  /**
   * Read the active parsed business configuration.
   * @returns active business configuration, or null before activation.
   */
  getActiveBusinessConfig(): BusinessConfig | null {
    return this.activeBusinessConfig
  }

  /**
   * Read the currently active configuration snapshot.
   * @returns active snapshot or null.
   */
  async getActiveSnapshot(): Promise<ConfigSnapshot | null> {
    const active = await this.store.getActiveConfigSnapshot()
    this.cachedActiveSnapshotId = active?.configSnapshotId ?? null
    return active
  }

  /**
   * Read the cached active configuration snapshot identifier.
   * @returns cached active configuration snapshot identifier, or null before activation.
   */
  getActiveSnapshotId(): string | null {
    return this.cachedActiveSnapshotId
  }

  /**
   * Read one configuration snapshot by identifier.
   * @param configSnapshotId - snapshot identifier.
   * @returns snapshot or null.
   */
  async getSnapshot(configSnapshotId: string): Promise<ConfigSnapshot | null> {
    return this.store.getConfigSnapshot(configSnapshotId)
  }

  /**
   * Read one configuration snapshot by version.
   * @param version - snapshot version.
   * @returns snapshot or null.
   */
  async getSnapshotByVersion(version: number): Promise<ConfigSnapshot | null> {
    return this.store.getConfigSnapshotByVersion(version)
  }

  /**
   * List all configuration snapshots ordered by version.
   * @returns snapshots ordered by version.
   */
  async listSnapshots(): Promise<ConfigSnapshot[]> {
    return this.store.listConfigSnapshots()
  }

  /**
   * Bind a newly created task or cycle to the current active snapshot.
   * @returns snapshot and parsed configuration fixed for the new work item.
   */
  async bindNewWork(): Promise<ConfigBinding> {
    const snapshot = await this.store.getActiveConfigSnapshot()
    if (snapshot === null) throw new HarnessError('No active risk-monitor configuration snapshot', 'PLUGIN_NOT_READY')
    const config = await this.readValidatedContent(snapshot.configSnapshotId)
    return { snapshot, config }
  }

  /**
   * Resolve the fixed snapshot binding for an existing task or cycle.
   * @param configSnapshotId - snapshot identifier stored on the work item.
   * @returns snapshot and parsed configuration.
   */
  async resolveBinding(configSnapshotId: string): Promise<ConfigBinding> {
    const snapshot = await this.store.getConfigSnapshot(configSnapshotId)
    if (snapshot === null) throw new HarnessError('Configuration snapshot not found', 'NOT_FOUND')
    const config = await this.readValidatedContent(snapshot.configSnapshotId)
    return { snapshot, config }
  }

  private async loadAndValidateFromLoader(): Promise<LoadedConfig> {
    await this.loadAndValidate()
    if (this.pending === null) throw new RiskMonitorBusinessConfigError([{ code: 'SCHEMA_INVALID', path: 'businessConfig', message: 'Loader returned without configuration' }])
    return this.pending
  }

  private async validateCredentialReferences(config: BusinessConfig): Promise<ConfigValidationIssue[]> {
    if (this.credentialReferences === undefined) return []
    const issues: ConfigValidationIssue[] = []
    const check = async (credentialRef: string, path: string): Promise<void> => {
      const issue = await this.validateCredentialReference(credentialRef)
      if (issue !== null) issues.push({ code: issue.code, path, message: issue.message })
    }
    const sources = Array.isArray(config.sources) ? config.sources : []
    for (const source of sources) {
      if (typeof source.credentialRef === 'string' && source.credentialRef.length > 0) {
        await check(source.credentialRef, `sources.${source.sourceId}.credentialRef`)
      }
    }
    const targets = Array.isArray(config.targets) ? config.targets : []
    for (const target of targets) {
      if (typeof target.credentialRef === 'string' && target.credentialRef.length > 0) {
        await check(target.credentialRef, `targets.${target.targetId}.credentialRef`)
      }
    }
    const webhookRef = config.notification.webhook.credentialRef
    if (typeof webhookRef === 'string' && webhookRef.length > 0) {
      await check(webhookRef, 'notification.webhook.credentialRef')
    }
    const signingKeyRef = this.runtimeConfig()?.admin.signingKeyRef
    if (typeof signingKeyRef === 'string' && signingKeyRef.length > 0) {
      await check(signingKeyRef, 'admin.signingKeyRef')
    }
    return issues
  }

  private async validateCredentialReference(credentialRef: string): Promise<ConfigValidationIssue | null> {
    if (this.credentialReferences === undefined) return null
    if (this.credentialReferences.validateReference !== undefined) {
      return this.credentialReferences.validateReference(credentialRef)
    }
    const configured = await this.credentialReferences.isConfigured(credentialRef)
    return configured
      ? null
      : { code: 'CREDENTIAL_REF_NOT_CONFIGURED', path: 'credentialRef', message: 'Credential reference is not configured' }
  }

  private async trackActiveCredentials(credentialRefs: readonly string[]): Promise<void> {
    const signingKeyRef = this.runtimeConfig()?.admin.signingKeyRef ?? null
    await this.credentialReferences?.trackActiveCredentials?.(credentialRefs, signingKeyRef)
  }

  private buildSnapshot(input: {
    configSnapshotId: string
    version: number
    dshConfigHash: string
    businessConfigHash: string
    scheduleSnapshotHash: string
    credentialRefs: readonly string[]
    at: string
    status: ConfigSnapshot['status']
    rolledBackFrom: string | null
  }): ConfigSnapshot {
    return {
      schemaVersion: CONTRACT_SCHEMA_VERSION,
      createdAt: input.at,
      updatedAt: input.at,
      piiLevel: 'NONE',
      auditRef: input.configSnapshotId,
      configSnapshotId: input.configSnapshotId,
      version: input.version,
      dshConfigHash: input.dshConfigHash,
      businessConfigHash: input.businessConfigHash,
      scheduleSnapshotHash: input.scheduleSnapshotHash,
      credentialRefs: [...input.credentialRefs],
      loadedAt: input.at,
      effectiveAt: input.at,
      status: input.status,
      validatedAt: input.at,
      rolledBackFrom: input.rolledBackFrom,
      validationErrors: [],
    }
  }

  private buildConfigAudit(input: {
    auditId: string
    actorType: 'ADMIN' | 'SYSTEM'
    actorId: string
    action: string
    snapshot: ConfigSnapshot | null
    before: ConfigSnapshot | null
    resultStatus: 'SUCCESS' | 'REJECTED' | 'FAILED'
    at: string
    traceId: string
    requestId: string
    paramsHash: string
    targetVersion?: number
  }): AuditRecord {
    const objectRefs: ObjectRef[] = []
    if (input.targetVersion !== undefined) {
      objectRefs.push({ type: 'config_snapshot', id: `version:${input.targetVersion}`, version: input.targetVersion })
    }
    if (input.snapshot !== null) {
      objectRefs.push({ type: 'config_snapshot', id: input.snapshot.configSnapshotId, version: input.snapshot.version })
    }
    const recordInput: AuditRecordInput = {
      auditId: input.auditId,
      actorType: input.actorType,
      actorId: input.actorId,
      action: input.action,
      objectRefs,
      paramsHash: input.paramsHash,
      resultStatus: input.resultStatus,
      at: input.at,
      traceId: input.traceId,
      requestId: input.requestId,
      configSnapshotId: input.snapshot?.configSnapshotId ?? input.before?.configSnapshotId ?? null,
      beforeState: snapshotState(input.before),
      afterState: snapshotState(input.snapshot),
    }
    return buildAuditRecord(recordInput)
  }

  private async writeRejectedChangeAudit(input: {
    action: 'config.reload' | 'config.rollback'
    input: ConfigChangeInput | ConfigRollbackInput
    active: ConfigSnapshot | null
    resultStatus: 'REJECTED' | 'FAILED'
    error: ConfigChangeError
    params: Record<string, unknown>
  }): Promise<string> {
    const at = this.clock.now()
    const auditId = this.idGenerator.nextId('audit')
    const record = buildAuditRecord({
      auditId,
      actorType: 'ADMIN',
      actorId: input.input.operator,
      action: input.action,
      objectRefs: input.active === null ? [] : [{ type: 'config_snapshot', id: input.active.configSnapshotId, version: input.active.version }],
      paramsHash: sha256Json(input.params),
      resultStatus: input.resultStatus,
      at,
      traceId: input.input.commandId ?? auditId,
      requestId: input.input.commandId ?? auditId,
      configSnapshotId: input.active?.configSnapshotId ?? null,
      beforeState: snapshotState(input.active),
      afterState: {
        result: input.resultStatus,
        code: input.error.code,
        issueCodes: input.error.issues?.map(issue => issue.code) ?? [],
      },
    })
    await this.store.recordConfigAudit(record)
    await this.emitAudit(record)
    return auditId
  }

  private async conflictResult(
    action: 'config.reload' | 'config.rollback',
    input: ConfigChangeInput | ConfigRollbackInput,
    active: ConfigSnapshot | null,
    expectedVersion: number,
  ): Promise<ConfigChangeResult> {
    const error: ConfigChangeError = {
      code: 'CONFLICT',
      message: `Configuration version conflict: expected ${expectedVersion}, active ${active?.version ?? 'none'}`,
    }
    const audit = await this.writeRejectedChangeAudit({
      action,
      input,
      active,
      resultStatus: 'REJECTED',
      error,
      params: {
        operation: action === 'config.reload' ? 'CONFIG_RELOAD' : 'CONFIG_ROLLBACK',
        expectedVersion,
        ...('targetVersion' in input ? { targetVersion: input.targetVersion } : {}),
        reason: input.reason,
        operator: input.operator,
      },
    })
    return { snapshot: null, auditRef: audit, error }
  }

  private async nextVersion(): Promise<number> {
    const snapshots = await this.store.listConfigSnapshots()
    return snapshots.reduce((maximum, snapshot) => Math.max(maximum, snapshot.version), 0) + 1
  }

  private async readValidatedContent(configSnapshotId: string): Promise<BusinessConfig> {
    const snapshot = await this.store.getConfigSnapshot(configSnapshotId)
    if (snapshot === null) throw new HarnessError('Configuration snapshot not found', 'NOT_FOUND')
    const raw = await this.content.read(configSnapshotId)
    const parsed = businessConfigSchema.safeParse(raw)
    if (!parsed.success) throw new RiskMonitorBusinessConfigError(schemaIssues(parsed.error))
    const issues = [...validateBusinessConfig(parsed.data), ...validateProductionComponentMappings(parsed.data)]
    if (issues.length > 0) throw new RiskMonitorBusinessConfigError(issues)
    const bindingIssues = validateConfigSnapshotBinding(parsed.data, configSnapshotId)
    if (bindingIssues.length > 0) throw new RiskMonitorBusinessConfigError(bindingIssues)
    if (sha256Json(normalizeConfigSnapshotIds(parsed.data)) !== snapshot.businessConfigHash) {
      throw new HarnessError(
        `Configuration snapshot content hash does not match snapshot ${configSnapshotId}`,
        'CONFIG_SNAPSHOT_CONTENT_INVALID',
      )
    }
    return parsed.data
  }

  private async emitAudit(record: AuditRecord): Promise<void> {
    try {
      await this.audit.write(record)
    } catch (error) {
      this.logger.error('Failed to emit risk-monitor configuration audit record', {
        action: record.action,
        auditId: record.auditId,
        error: errorMessage(error),
      })
    }
  }
}
