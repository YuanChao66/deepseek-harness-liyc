/**
 * SSH component metric collection: versioned command templates with validated
 * parameter binding, pinned host key verification, credential resolution,
 * failure routing, metric standardization, durable ingestion, and audit.
 */
import { createHash } from 'node:crypto'
import {
  canonicalizeJson,
  isSafeSshParameterValue,
  validateCommandTemplateConfig,
  type AuditRecord,
  type BusinessConfig,
  type CommandTemplateConfig,
  type ComponentMappingManifest,
  type SshEndpointConfig,
  type TargetConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { EventLifecycleService, type LateDataAlertSink } from './event-lifecycle.ts'
import { standardizeSystemMetrics, type SystemMetricSampleInput } from './events.ts'
import { RiskMonitorCollectionError } from './mysql-collection.ts'
import type { BusinessConfigPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { PersistencePort } from './persistence.ts'
import type {
  SshBoundCommand,
  SshConnectionSpec,
  SshExecutionResult,
  SshOutputParser,
  SshParserRegistry,
  SshSourceClient,
  SshSourceClientFactory,
} from './ssh-collection-ports.ts'
import { SshSourceClientError } from './ssh-collection-ports.ts'

const AUDIT_ACTOR = 'risk-monitor-collection'
const HEALTH_ACTION = 'collection.target.health'
const COMMAND_PLACEHOLDER_PATTERN = /\{([a-z][A-Za-z0-9_]*)\}/gu

/** Runtime guard for parser output before it reaches metric standardization. */
function isMetricSampleArray(value: unknown): value is readonly SystemMetricSampleInput[] {
  return Array.isArray(value)
}

/**
 * Strip base64 padding so configured and reported host key fingerprints compare equal.
 * @param fingerprint - SHA-256 host key fingerprint with or without trailing `=` padding.
 * @returns the unpadded fingerprint.
 */
function normalizeHostKeyFingerprint(fingerprint: string): string {
  return fingerprint.replace(/=+$/u, '')
}

/** Credential resolver used by SSH collection; resolves a fresh value per run. */
export interface SshCollectionCredentialResolver {
  /**
   * Resolve a credential reference for target access.
   * @param credentialRef - configured credential reference name.
   * @param purpose - access purpose, always `target` for component collection.
   * @returns the resolved secret value; never logged or audited.
   */
  resolveForAccess(credentialRef: string, purpose: 'target'): Promise<{ readonly value: string }>
}

/** Configuration snapshot resolver pinning old work to its original snapshot. */
export interface SshSnapshotBindingResolver {
  /**
   * Resolve an immutable configuration snapshot by identifier.
   * @param configSnapshotId - snapshot identifier fixed when the work was created.
   * @returns the snapshot-bound business configuration.
   */
  resolveBinding(configSnapshotId: string): Promise<{ readonly config: BusinessConfig }>
}

/** Dependencies of the SSH collection service. */
export interface SshCollectionServiceDeps {
  /** Authoritative persistence port. */
  readonly persistence: PersistencePort
  /** Business configuration loader used when no snapshot is pinned. */
  readonly businessConfig: BusinessConfigPort
  /** Credential reference resolver. */
  readonly credentials: SshCollectionCredentialResolver
  /** SSH source client factory. */
  readonly clientFactory: SshSourceClientFactory
  /** Registry of versioned output parsers. */
  readonly parserRegistry: SshParserRegistry
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Optional structured logger. */
  readonly logger?: LoggerPort | undefined
  /** Optional injected event lifecycle service; defaults to one built from config. */
  readonly lifecycle?: EventLifecycleService | undefined
  /** Optional alert sink forwarded to the default event lifecycle service. */
  readonly alertSink?: LateDataAlertSink | undefined
  /** Optional snapshot binding resolver for work pinned to an earlier config snapshot. */
  readonly snapshotBindings?: SshSnapshotBindingResolver | undefined
}

/** Input for one SSH component collection run; only logical identifiers are accepted. */
export interface CollectComponentInput {
  /** Logical monitored target identifier. */
  readonly targetId: string
  /** Component to collect for the target. */
  readonly component: ComponentMappingManifest['component']
  /** Optional configuration snapshot fixed when the work was created. */
  readonly configSnapshotId?: string | undefined
  /** Declared template parameter values; unknown or unsafe values are rejected. */
  readonly params?: Readonly<Record<string, string>> | undefined
}

/** Outcome of one SSH component collection run. */
export interface SshCollectionResult {
  /** Logical monitored target identifier. */
  readonly targetId: string
  /** Collected component. */
  readonly component: ComponentMappingManifest['component']
  /** Mapping manifest identifier. */
  readonly mappingId: string
  /** Logical endpoint reference used as the event source id. */
  readonly sourceId: string
  /** Run status; hard failures throw instead of returning. */
  readonly status: 'SUCCEEDED' | 'PARTIAL'
  /** True when the output byte limit truncated the run. */
  readonly truncated: boolean
  /** Failure and data-quality reasons. */
  readonly reasons: readonly string[]
  /** Command template identifier used by this run. */
  readonly commandTemplateId: string
  /** Command template version fixed by the configuration snapshot. */
  readonly templateVersion: string
  /** Parser identifier configured for the mapping. */
  readonly parserId: string
  /** Parser version configured for the mapping. */
  readonly parserVersion: string
  /** True when the server host key matched a pinned fingerprint. */
  readonly hostKeyVerified: boolean
  /** Pinned fingerprint that matched the server host key, when verified. */
  readonly matchedHostKeyFingerprint: string | null
  /** Number of connection or command attempts used. */
  readonly attempts: number
  /** Metric samples returned by the parser. */
  readonly samplesParsed: number
  /** Events newly stored by the event lifecycle. */
  readonly eventsStored: number
  /** Events recognized as idempotent duplicates. */
  readonly eventsDuplicate: number
  /** Events stored in a quarantined state. */
  readonly eventsQuarantined: number
  /** Events rejected by the event lifecycle. */
  readonly eventsRejected: number
  /** Events dropped by late-data policy. */
  readonly eventsDropped: number
  /** Error code when the run was partial. */
  readonly errorCode?: string | undefined
  /** Human-readable partial reason. */
  readonly errorMessage?: string | undefined
  /** Run identifier used in audit records. */
  readonly runId: string
}

/** Failure classes routed through a mapping's failureMapping. */
type FailureKind = 'connectFailed' | 'timeout' | 'outputLimit' | 'parseFailed'

/** Logical identifiers recorded in every audit record of a run. */
interface RunContext {
  readonly targetId: string
  readonly component: ComponentMappingManifest['component']
  readonly mappingId: string | null
  readonly commandTemplateId: string | null
  readonly templateVersion: string | null
  readonly parserId: string | null
  readonly parserVersion: string | null
  readonly configSnapshotId: string | null
  readonly runId: string
}

/** Compute a lowercase SHA-256 hex digest. */
function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/**
 * Bind declared parameter values into a predefined read-only SSH command
 * template. The executable is fixed by configuration; only declared
 * placeholders are replaced, and every value is validated for type, pattern,
 * length, allowed values, and shell safety before binding. Error messages name
 * parameters but never echo supplied values.
 * @param template - configured command template.
 * @param params - parameter values keyed by declared parameter name.
 * @returns bound argv and resource limits.
 */
export function bindSshCommand(
  template: CommandTemplateConfig,
  params: Readonly<Record<string, string>> = {},
): SshBoundCommand {
  const templateIssues = validateCommandTemplateConfig(template)
  if (templateIssues.length > 0) {
    const codes = templateIssues.map(issue => issue.code).join(', ')
    throw new RiskMonitorCollectionError(`Command template ${template.commandTemplateId} is invalid: ${codes}`, 'MAPPING_INVALID')
  }
  const declared = new Map((Array.isArray(template.params) ? template.params : []).map(param => [param.name, param]))
  for (const name of Object.keys(params)) {
    if (!declared.has(name)) {
      throw new RiskMonitorCollectionError(`Unknown command parameter ${name}`, 'QUERY_REJECTED')
    }
  }
  const values = new Map<string, string>()
  for (const param of declared.values()) {
    const raw = params[param.name]
    if (raw === undefined) {
      if (param.required) {
        throw new RiskMonitorCollectionError(`Missing value for command parameter ${param.name}`, 'QUERY_REJECTED')
      }
      continue
    }
    if (typeof raw !== 'string' || raw.length === 0) {
      throw new RiskMonitorCollectionError(`Invalid value for command parameter ${param.name}`, 'QUERY_REJECTED')
    }
    if (param.maxLength !== undefined && raw.length > param.maxLength) {
      throw new RiskMonitorCollectionError(`Value for command parameter ${param.name} exceeds maximum length`, 'QUERY_REJECTED')
    }
    if (!isSafeSshParameterValue(raw)) {
      throw new RiskMonitorCollectionError(`Value for command parameter ${param.name} is not safe for shell binding`, 'QUERY_REJECTED')
    }
    if (param.type === 'INTEGER' && !/^\d+$/u.test(raw)) {
      throw new RiskMonitorCollectionError(`Value for command parameter ${param.name} is not an integer`, 'QUERY_REJECTED')
    }
    if (param.type === 'ENUM' && !(param.allowedValues ?? []).includes(raw)) {
      throw new RiskMonitorCollectionError(`Value for command parameter ${param.name} is not an allowed value`, 'QUERY_REJECTED')
    }
    if (param.pattern !== undefined && !new RegExp(`^(?:${param.pattern})$`, 'u').test(raw)) {
      throw new RiskMonitorCollectionError(`Value for command parameter ${param.name} does not match the required pattern`, 'QUERY_REJECTED')
    }
    values.set(param.name, raw)
  }
  const argv: string[] = []
  for (const [index, arg] of template.command.entries()) {
    const placeholders = [...arg.matchAll(COMMAND_PLACEHOLDER_PATTERN)].map(match => match[1] ?? '')
    if (placeholders.length === 0) {
      argv.push(arg)
      continue
    }
    const exact = /^\{([a-z][A-Za-z0-9_]*)\}$/u.exec(arg)
    if (exact !== null) {
      const name = exact[1] ?? ''
      const value = values.get(name)
      if (value === undefined) {
        const param = declared.get(name)
        if (param?.required === true) {
          throw new RiskMonitorCollectionError(`Missing value for command parameter ${name}`, 'QUERY_REJECTED')
        }
        continue
      }
      argv.push(value)
      continue
    }
    let bound = arg
    for (const name of placeholders) {
      const value = values.get(name)
      if (value === undefined) {
        throw new RiskMonitorCollectionError(`Optional command parameter ${name} cannot be omitted from argument ${index}`, 'QUERY_REJECTED')
      }
      bound = bound.replaceAll(`{${name}}`, value)
    }
    argv.push(bound)
  }
  return {
    commandTemplateId: template.commandTemplateId,
    templateVersion: template.version,
    argv,
    timeoutMs: template.timeoutMs,
    maxBytes: template.maxBytes,
  }
}

/**
 * SSH component metric collection service. One run resolves a snapshot-pinned
 * configuration, binds a predefined read-only command, verifies the pinned host
 * key, resolves a fresh credential, parses untrusted output with a versioned
 * parser, routes failures through the mapping, and ingests standardized metric
 * events with audit records that never contain secrets, raw output, hosts, or
 * paths.
 */
export class SshCollectionService {
  private readonly deps: SshCollectionServiceDeps

  /**
   * Create the service.
   * @param deps - persistence, configuration, credentials, client factory, parser registry, clock, and ids.
   */
  constructor(deps: SshCollectionServiceDeps) {
    this.deps = deps
  }

  /**
   * Run one SSH collection for a logical target and component.
   * @param input - logical target, component, and optional pinned configuration snapshot.
   * @returns collection result with parser/template versions, truncation, and counts.
   */
  async collect(input: CollectComponentInput): Promise<SshCollectionResult> {
    const runId = this.deps.idGenerator.nextId('collect')
    let context: RunContext = {
      targetId: input.targetId,
      component: input.component,
      mappingId: null,
      commandTemplateId: null,
      templateVersion: null,
      parserId: null,
      parserVersion: null,
      configSnapshotId: input.configSnapshotId ?? null,
      runId,
    }
    let mapping: ComponentMappingManifest | null = null
    let template: CommandTemplateConfig | null = null
    let client: SshSourceClient | null = null
    try {
      const config = await this.resolveConfig(input.configSnapshotId)
      const target = config.targets.find(candidate => candidate.targetId === input.targetId)
      if (target === undefined) {
        throw new RiskMonitorCollectionError(`Unknown target ${input.targetId}`, 'TARGET_NOT_FOUND')
      }
      if (!target.enabled) {
        throw new RiskMonitorCollectionError(`Target ${target.targetId} is disabled`, 'TARGET_DISABLED')
      }
      mapping = target.mapping?.find(candidate => candidate.component === input.component) ?? null
      if (mapping === null) {
        throw new RiskMonitorCollectionError(`Target ${target.targetId} has no mapping for component ${input.component}`, 'TARGET_MAPPING_MISSING')
      }
      if (mapping.collectionMode !== 'SSH') {
        throw new RiskMonitorCollectionError(`Component ${input.component} of target ${target.targetId} is not collected over SSH`, 'TARGET_NOT_SSH')
      }
      if (input.configSnapshotId !== undefined && mapping.configSnapshotId !== undefined && mapping.configSnapshotId !== null
        && mapping.configSnapshotId !== input.configSnapshotId) {
        throw new RiskMonitorCollectionError('Mapping manifest is not bound to the requested configuration snapshot', 'MAPPING_INVALID')
      }
      context = {
        ...context,
        mappingId: mapping.mappingId,
        parserId: mapping.parserId,
        parserVersion: mapping.parserVersion,
        configSnapshotId: mapping.configSnapshotId ?? input.configSnapshotId ?? null,
      }
      template = this.resolveTemplate(config, mapping)
      context = {
        ...context,
        commandTemplateId: template.commandTemplateId,
        templateVersion: template.version,
      }
      const endpoint = this.resolveEndpoint(config, mapping)
      const command = bindSshCommand(template, input.params ?? {})
      const timeoutMs = Math.min(mapping.timeoutMs, template.timeoutMs)
      const maxBytes = Math.min(mapping.maxBytes, template.maxBytes)
      const boundCommand: SshBoundCommand = { ...command, timeoutMs, maxBytes }
      await this.appendAudit(this.auditRecord({
        action: 'collection.started',
        context,
        resultStatus: 'SUCCESS',
        at: this.deps.clock.now(),
        beforeState: null,
        afterState: {
          targetId: context.targetId,
          component: context.component,
          mappingId: mapping.mappingId,
          collectionMode: 'SSH',
          commandTemplateId: template.commandTemplateId,
          templateVersion: template.version,
          parserId: mapping.parserId,
          parserVersion: mapping.parserVersion,
          timeoutMs,
          maxBytes,
          runId,
        },
      }))
      let credentialValue: string
      try {
        const resolved = await this.deps.credentials.resolveForAccess(mapping.credentialRef, 'target')
        credentialValue = resolved.value
        if (credentialValue.length === 0) {
          throw new Error('Empty credential value')
        }
      } catch (error) {
        void error
        throw new RiskMonitorCollectionError('Target credential could not be resolved', 'CREDENTIAL_UNAVAILABLE')
      }
      const spec: SshConnectionSpec = {
        endpointRef: endpoint.endpointRef,
        host: endpoint.host,
        port: endpoint.port,
        ...(endpoint.username !== undefined ? { username: endpoint.username } : {}),
        hostKeyFingerprints: [...endpoint.hostKeyFingerprints],
        credentialRef: mapping.credentialRef,
        credentialValue,
        connectTimeoutMs: config.ssh?.connectTimeoutMs ?? 5000,
        maxConcurrentConnections: config.ssh?.maxConcurrentConnections ?? 4,
        maxAttempts: config.ssh?.maxAttempts ?? 2,
        retryBackoffMs: config.ssh?.retryBackoffMs ?? 200,
      }
      try {
        client = await this.deps.clientFactory.create(spec)
      } catch (error) {
        return await this.handleClientError(error, mapping, context)
      }
      let execution: SshExecutionResult
      try {
        execution = await client.execute(boundCommand)
      } catch (error) {
        return await this.handleClientError(error, mapping, context)
      }
      const matchedFingerprint = execution.matchedHostKeyFingerprint
      const pinnedMatch = matchedFingerprint !== null
        && endpoint.hostKeyFingerprints.some(fingerprint => normalizeHostKeyFingerprint(fingerprint) === matchedFingerprint)
      if (!execution.hostKeyVerified || !pinnedMatch) {
        throw new RiskMonitorCollectionError('SSH host key verification failed', 'HOST_KEY_MISMATCH')
      }
      const stdoutBytes = Buffer.byteLength(execution.stdout, 'utf8')
      if (execution.truncated || stdoutBytes > maxBytes) {
        return await this.applyMappedFailure(mapping, context, 'outputLimit', 'BYTE_LIMIT', 'SSH command output exceeded the configured byte limit', true, execution)
      }
      const parser = this.deps.parserRegistry.get(mapping.parserId, mapping.parserVersion)
      if (parser === undefined) {
        return await this.applyMappedFailure(mapping, context, 'parseFailed', 'PARSE_FAILED', 'No parser is registered for the configured parser version', false, execution)
      }
      let samples: readonly SystemMetricSampleInput[]
      try {
        samples = this.parseOutput(parser, execution.stdout, mapping, template)
      } catch (error) {
        void error
        return await this.applyMappedFailure(mapping, context, 'parseFailed', 'PARSE_FAILED', 'SSH command output could not be parsed', false, execution)
      }
      if (samples.length === 0) {
        return await this.applyMappedFailure(mapping, context, 'parseFailed', 'PARSE_FAILED', 'SSH command output produced no metric samples', false, execution)
      }
      return await this.ingestSamples({ config, target, mapping, template, samples, context, execution })
    } catch (error) {
      const failure = error instanceof RiskMonitorCollectionError
        ? error
        : new RiskMonitorCollectionError('SSH collection run failed', 'PERSISTENCE_FAILED', { cause: error })
      await this.recordFailure(context, failure.code, failure.message, 'FAILED')
      throw failure
    } finally {
      if (client !== null) {
        try {
          await client.close()
        } catch (error) {
          void error
          this.deps.logger?.warn('SSH source client close failed', { targetId: input.targetId, runId })
        }
      }
    }
  }

  /** Resolve pinned snapshot config or the current business configuration. */
  private async resolveConfig(configSnapshotId: string | undefined): Promise<BusinessConfig> {
    if (configSnapshotId === undefined) return this.deps.businessConfig.loadAndValidate()
    if (this.deps.snapshotBindings === undefined) {
      throw new RiskMonitorCollectionError('Configuration snapshot binding is unavailable', 'MAPPING_INVALID')
    }
    const binding = await this.deps.snapshotBindings.resolveBinding(configSnapshotId)
    return binding.config
  }

  /** Resolve the registered command template and verify the pinned version. */
  private resolveTemplate(config: BusinessConfig, mapping: ComponentMappingManifest): CommandTemplateConfig {
    const templateId = mapping.commandTemplateId ?? null
    const template = templateId === null
      ? undefined
      : (Array.isArray(config.commandTemplates) ? config.commandTemplates : [])
        .find(candidate => candidate.commandTemplateId === templateId)
    if (template === undefined) {
      throw new RiskMonitorCollectionError('SSH mapping references an unregistered command template', 'MAPPING_INVALID')
    }
    if (typeof mapping.sourceReference !== 'string') {
      if (mapping.sourceReference.id !== template.commandTemplateId) {
        throw new RiskMonitorCollectionError('Mapping source reference does not match the command template', 'MAPPING_INVALID')
      }
      if (mapping.sourceReference.version !== undefined && mapping.sourceReference.version !== template.version) {
        throw new RiskMonitorCollectionError('Mapping source reference pins a different command template version', 'MAPPING_INVALID')
      }
    }
    return template
  }

  /** Resolve the pinned SSH endpoint configuration. */
  private resolveEndpoint(config: BusinessConfig, mapping: ComponentMappingManifest): SshEndpointConfig {
    const endpoint = config.ssh?.endpoints.find(candidate => candidate.endpointRef === mapping.endpointRef)
    if (endpoint === undefined) {
      throw new RiskMonitorCollectionError('SSH mapping references an unknown endpoint', 'MAPPING_INVALID')
    }
    return endpoint
  }

  /** Parse untrusted output with the configured versioned parser. */
  private parseOutput(
    parser: SshOutputParser,
    stdout: string,
    mapping: ComponentMappingManifest,
    template: CommandTemplateConfig,
  ): readonly SystemMetricSampleInput[] {
    const samples: unknown = parser.parse({ stdout, mapping, template })
    if (!isMetricSampleArray(samples)) {
      throw new Error('Parser returned a non-array result')
    }
    return samples
  }

  /** Map a client failure to a hard error or a data-quality partial result. */
  private async handleClientError(
    error: unknown,
    mapping: ComponentMappingManifest,
    context: RunContext,
  ): Promise<SshCollectionResult> {
    if (error instanceof SshSourceClientError) {
      switch (error.code) {
        case 'HOST_KEY_MISMATCH':
          throw new RiskMonitorCollectionError('SSH host key verification failed', 'HOST_KEY_MISMATCH')
        case 'COMMAND_REJECTED':
          throw new RiskMonitorCollectionError('SSH command was rejected', 'QUERY_REJECTED')
        case 'TIMEOUT':
          return this.applyMappedFailure(mapping, context, 'timeout', 'QUERY_TIMEOUT', 'SSH command timed out', false)
        case 'OUTPUT_LIMIT':
          return this.applyMappedFailure(mapping, context, 'outputLimit', 'BYTE_LIMIT', 'SSH command output exceeded the configured byte limit', true)
        case 'CONNECT_FAILED':
        case 'AUTHENTICATION_FAILED':
        case 'EXEC_FAILED':
        case 'CONCURRENCY_LIMIT':
          return this.applyMappedFailure(mapping, context, 'connectFailed', 'DATA_SOURCE_UNAVAILABLE', 'SSH endpoint could not be reached', false)
        default:
          return this.applyMappedFailure(mapping, context, 'connectFailed', 'DATA_SOURCE_UNAVAILABLE', 'SSH endpoint could not be reached', false)
      }
    }
    return this.applyMappedFailure(mapping, context, 'connectFailed', 'DATA_SOURCE_UNAVAILABLE', 'SSH endpoint could not be reached', false)
  }

  /** Apply a mapping failure outcome: throw for TASK_ERROR, return PARTIAL for DATA_QUALITY. */
  private async applyMappedFailure(
    mapping: ComponentMappingManifest,
    context: RunContext,
    kind: FailureKind,
    code: RiskMonitorCollectionError['code'],
    message: string,
    truncated: boolean,
    execution?: SshExecutionResult,
  ): Promise<SshCollectionResult> {
    if (this.failureOutcome(mapping, kind) === 'TASK_ERROR') {
      throw new RiskMonitorCollectionError(message, code)
    }
    const at = this.deps.clock.now()
    const result: SshCollectionResult = {
      targetId: context.targetId,
      component: context.component,
      mappingId: mapping.mappingId,
      sourceId: mapping.endpointRef,
      status: 'PARTIAL',
      truncated,
      reasons: [code],
      commandTemplateId: context.commandTemplateId ?? '',
      templateVersion: context.templateVersion ?? '',
      parserId: mapping.parserId,
      parserVersion: mapping.parserVersion,
      hostKeyVerified: execution?.hostKeyVerified ?? false,
      matchedHostKeyFingerprint: execution?.matchedHostKeyFingerprint ?? null,
      attempts: execution?.attempts ?? 0,
      samplesParsed: 0,
      eventsStored: 0,
      eventsDuplicate: 0,
      eventsQuarantined: 0,
      eventsRejected: 0,
      eventsDropped: 0,
      errorCode: code,
      errorMessage: message,
      runId: context.runId,
    }
    await this.writeCompletedAudit(context, result, at, 'DEGRADED', 'PARTIAL')
    return result
  }

  /** Read the configured outcome for one failure class, defaulting to TASK_ERROR. */
  private failureOutcome(mapping: ComponentMappingManifest, kind: FailureKind): 'TASK_ERROR' | 'DATA_QUALITY' {
    return mapping.failureMapping[kind] === 'DATA_QUALITY' ? 'DATA_QUALITY' : 'TASK_ERROR'
  }

  /** Standardize parsed samples, ingest events, and record the completed audit. */
  private async ingestSamples(input: {
    readonly config: BusinessConfig
    readonly target: TargetConfig
    readonly mapping: ComponentMappingManifest
    readonly template: CommandTemplateConfig
    readonly samples: readonly SystemMetricSampleInput[]
    readonly context: RunContext
    readonly execution: SshExecutionResult
  }): Promise<SshCollectionResult> {
    const { config, mapping, template, samples, context, execution } = input
    const now = this.deps.clock.now()
    const reasons: string[] = []
    const standardized = standardizeSystemMetrics({
      mapping,
      sourceId: mapping.endpointRef,
      sourceType: 'SSH',
      samples,
      collectedAt: now,
      ingestedAt: now,
      producer: AUDIT_ACTOR,
      configSnapshotId: mapping.configSnapshotId ?? context.configSnapshotId,
    })
    const lifecycle = this.deps.lifecycle ?? new EventLifecycleService(this.deps.persistence, {
      now: () => this.deps.clock.now(),
      lateData: config.lateData,
      businessSchedule: { timezone: config.schedule.timezone, window: config.schedule.window },
      alertSink: this.deps.alertSink,
    })
    let eventsStored = 0
    let eventsDuplicate = 0
    let eventsQuarantined = 0
    let eventsRejected = 0
    let eventsDropped = 0
    for (const result of standardized) {
      if (result.outcome !== 'EVENT') {
        if (result.outcome === 'REJECTED') eventsRejected += 1
        else eventsQuarantined += 1
        reasons.push('PARSE_FAILED')
        continue
      }
      let ingestResult: Awaited<ReturnType<EventLifecycleService['ingestEvent']>>
      try {
        ingestResult = await lifecycle.ingestEvent({ event: result.event, startedAt: now })
      } catch (error) {
        throw new RiskMonitorCollectionError('Event persistence failed', 'PERSISTENCE_FAILED', { cause: error })
      }
      switch (ingestResult.outcome) {
        case 'STORED': eventsStored += 1; break
        case 'DUPLICATE': eventsDuplicate += 1; break
        case 'QUARANTINED': eventsQuarantined += 1; reasons.push('DATA_QUALITY'); break
        case 'REJECTED': eventsRejected += 1; reasons.push('DATA_QUALITY'); break
        case 'DROPPED': eventsDropped += 1; break
        default: break
      }
      if (result.event.quality.status !== 'NORMAL') reasons.push('DATA_QUALITY')
    }
    const uniqueReasons = [...new Set(reasons)]
    const status: SshCollectionResult['status'] = uniqueReasons.length > 0 ? 'PARTIAL' : 'SUCCEEDED'
    const at = this.deps.clock.now()
    const result: SshCollectionResult = {
      targetId: context.targetId,
      component: context.component,
      mappingId: mapping.mappingId,
      sourceId: mapping.endpointRef,
      status,
      truncated: false,
      reasons: uniqueReasons,
      commandTemplateId: template.commandTemplateId,
      templateVersion: template.version,
      parserId: mapping.parserId,
      parserVersion: mapping.parserVersion,
      hostKeyVerified: execution.hostKeyVerified,
      matchedHostKeyFingerprint: execution.matchedHostKeyFingerprint,
      attempts: execution.attempts,
      samplesParsed: samples.length,
      eventsStored,
      eventsDuplicate,
      eventsQuarantined,
      eventsRejected,
      eventsDropped,
      ...(uniqueReasons.length > 0 ? { errorCode: uniqueReasons[0], errorMessage: 'SSH collection completed with data quality issues' } : {}),
      runId: context.runId,
    }
    await this.writeCompletedAudit(context, result, at, status === 'PARTIAL' ? 'DEGRADED' : 'HEALTHY', status)
    return result
  }

  /** Write completed and health audit records in one transaction. */
  private async writeCompletedAudit(
    context: RunContext,
    result: SshCollectionResult,
    at: string,
    healthStatus: 'HEALTHY' | 'DEGRADED',
    resultStatus: 'SUCCEEDED' | 'PARTIAL',
  ): Promise<void> {
    await this.deps.persistence.runWriteTransaction((tx) => {
      tx.insertAuditRecord(this.auditRecord({
        action: 'collection.completed',
        context,
        resultStatus: 'SUCCESS',
        at,
        beforeState: null,
        afterState: {
          targetId: context.targetId,
          component: context.component,
          mappingId: result.mappingId,
          collectionMode: 'SSH',
          commandTemplateId: result.commandTemplateId,
          templateVersion: result.templateVersion,
          parserId: result.parserId,
          parserVersion: result.parserVersion,
          status: result.status,
          resultStatus,
          truncated: result.truncated,
          reasons: [...result.reasons],
          hostKeyVerified: result.hostKeyVerified,
          matchedHostKeyFingerprint: result.matchedHostKeyFingerprint,
          attempts: result.attempts,
          samplesParsed: result.samplesParsed,
          eventsStored: result.eventsStored,
          eventsDuplicate: result.eventsDuplicate,
          eventsQuarantined: result.eventsQuarantined,
          eventsRejected: result.eventsRejected,
          eventsDropped: result.eventsDropped,
          errorCode: result.errorCode ?? null,
          runId: context.runId,
        },
      }))
      tx.insertAuditRecord(this.healthAuditRecord(context, at, healthStatus, result.errorMessage ?? null))
    })
  }

  /** Record a failed run and unhealthy target state. */
  private async recordFailure(
    context: RunContext,
    errorCode: string,
    errorMessage: string,
    resultStatus: 'FAILED' | 'REJECTED',
  ): Promise<void> {
    const at = this.deps.clock.now()
    try {
      await this.deps.persistence.runWriteTransaction((tx) => {
        tx.insertAuditRecord(this.auditRecord({
          action: 'collection.failed',
          context,
          resultStatus,
          at,
          beforeState: null,
          afterState: {
            targetId: context.targetId,
            component: context.component,
            mappingId: context.mappingId,
            collectionMode: 'SSH',
            commandTemplateId: context.commandTemplateId,
            templateVersion: context.templateVersion,
            parserId: context.parserId,
            parserVersion: context.parserVersion,
            errorCode,
            hostKeyVerified: false,
            runId: context.runId,
          },
        }))
        tx.insertAuditRecord(this.healthAuditRecord(context, at, 'UNHEALTHY', errorMessage))
      })
    } catch (error) {
      void error
      this.deps.logger?.warn('Failed to persist SSH collection failure audit', { targetId: context.targetId, runId: context.runId, errorCode })
    }
  }

  /** Build a target health audit record. */
  private healthAuditRecord(
    context: RunContext,
    at: string,
    status: 'HEALTHY' | 'DEGRADED' | 'UNHEALTHY',
    message: string | null,
  ): AuditRecord {
    return this.auditRecord({
      action: HEALTH_ACTION,
      context,
      resultStatus: 'SUCCESS',
      at,
      beforeState: null,
      afterState: {
        targetId: context.targetId,
        component: context.component,
        status,
        lastCheckedAt: at,
        message,
      },
    })
  }

  /** Append one audit record in its own transaction. */
  private async appendAudit(record: AuditRecord): Promise<void> {
    await this.deps.persistence.runWriteTransaction((tx) => {
      tx.insertAuditRecord(record)
    })
  }

  /** Build a contract-valid audit record with logical identifiers only. */
  private auditRecord(input: {
    readonly action: string
    readonly context: RunContext
    readonly resultStatus: 'SUCCESS' | 'FAILED' | 'REJECTED'
    readonly at: string
    readonly beforeState: Record<string, unknown> | null
    readonly afterState: Record<string, unknown> | null
  }): AuditRecord {
    const { action, context, beforeState, afterState } = input
    return buildAuditRecord({
      auditId: this.deps.idGenerator.nextId('audit'),
      actorType: 'SYSTEM',
      actorId: AUDIT_ACTOR,
      action,
      objectRefs: [{ type: 'target', id: context.targetId }],
      paramsHash: sha256Hex(canonicalizeJson({
        action, targetId: context.targetId, mappingId: context.mappingId, beforeState, afterState,
      })),
      resultStatus: input.resultStatus,
      at: input.at,
      traceId: context.runId,
      requestId: context.runId,
      configSnapshotId: context.configSnapshotId,
      beforeState,
      afterState,
    })
  }
}
