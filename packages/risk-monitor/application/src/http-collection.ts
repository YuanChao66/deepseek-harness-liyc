/**
 * HTTP component metric collection: versioned read-only GET templates with
 * validated parameter binding, pinned HTTPS endpoints, TLS verification,
 * host and network allowlists, credential resolution, failure routing, metric
 * standardization, durable ingestion, and audit.
 */
import { createHash } from 'node:crypto'
import {
  canonicalizeJson,
  isSafeHttpParameterValue,
  validateHttpTemplateConfig,
  type AuditRecord,
  type BusinessConfig,
  type ComponentMappingManifest,
  type HttpEndpointConfig,
  type HttpTemplateConfig,
  type TargetConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { buildAuditRecord } from './audit.ts'
import { EventLifecycleService, type LateDataAlertSink } from './event-lifecycle.ts'
import { standardizeSystemMetrics, type SystemMetricSampleInput } from './events.ts'
import { RiskMonitorCollectionError } from './mysql-collection.ts'
import type { BusinessConfigPort, ClockPort, IdGeneratorPort, LoggerPort } from './ports.ts'
import type { PersistencePort } from './persistence.ts'
import type {
  HttpBoundRequest,
  HttpExecutionResult,
  HttpOutputParser,
  HttpParserRegistry,
  HttpRequestSpec,
  HttpSourceClient,
  HttpSourceClientFactory,
} from './http-collection-ports.ts'
import { HttpSourceClientError } from './http-collection-ports.ts'

const AUDIT_ACTOR = 'risk-monitor-collection'
const HEALTH_ACTION = 'collection.target.health'
const HTTP_PLACEHOLDER_PATTERN = /\{([a-z][A-Za-z0-9_]*)\}/gu

/** Runtime guard for parser output before it reaches metric standardization. */
function isMetricSampleArray(value: unknown): value is readonly SystemMetricSampleInput[] {
  return Array.isArray(value)
}

/** Credential resolver used by HTTP collection; resolves a fresh value per run. */
export interface HttpCollectionCredentialResolver {
  /**
   * Resolve a credential reference for target access.
   * @param credentialRef - configured credential reference name.
   * @param purpose - access purpose, always `target` for component collection.
   * @returns the resolved secret value; never logged or audited.
   */
  resolveForAccess(credentialRef: string, purpose: 'target'): Promise<{ readonly value: string }>
}

/** Configuration snapshot resolver pinning old work to its original snapshot. */
export interface HttpSnapshotBindingResolver {
  /**
   * Resolve an immutable configuration snapshot by identifier.
   * @param configSnapshotId - snapshot identifier fixed when the work was created.
   * @returns the snapshot-bound business configuration.
   */
  resolveBinding(configSnapshotId: string): Promise<{ readonly config: BusinessConfig }>
}

/** Dependencies of the HTTP collection service. */
export interface HttpCollectionServiceDeps {
  /** Authoritative persistence port. */
  readonly persistence: PersistencePort
  /** Business configuration loader used when no snapshot is pinned. */
  readonly businessConfig: BusinessConfigPort
  /** Credential reference resolver. */
  readonly credentials: HttpCollectionCredentialResolver
  /** HTTP source client factory. */
  readonly clientFactory: HttpSourceClientFactory
  /** Registry of versioned output parsers. */
  readonly parserRegistry: HttpParserRegistry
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
  readonly snapshotBindings?: HttpSnapshotBindingResolver | undefined
}

/** Input for one HTTP component collection run; only logical identifiers are accepted. */
export interface CollectHttpComponentInput {
  /** Logical monitored target identifier. */
  readonly targetId: string
  /** Component to collect for the target. */
  readonly component: ComponentMappingManifest['component']
  /** Optional configuration snapshot fixed when the work was created. */
  readonly configSnapshotId?: string | undefined
  /** Declared template parameter values; unknown or unsafe values are rejected. */
  readonly params?: Readonly<Record<string, string>> | undefined
}

/** Outcome of one HTTP component collection run. */
export interface HttpCollectionResult {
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
  /** True when the response byte limit truncated the run. */
  readonly truncated: boolean
  /** Failure and data-quality reasons. */
  readonly reasons: readonly string[]
  /** HTTP template identifier used by this run. */
  readonly httpTemplateId: string
  /** HTTP template version fixed by the configuration snapshot. */
  readonly templateVersion: string
  /** Parser identifier configured for the mapping. */
  readonly parserId: string
  /** Parser version configured for the mapping. */
  readonly parserVersion: string
  /** True when TLS certificate verification succeeded. */
  readonly tlsVerified: boolean
  /** Number of request attempts used. */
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
  readonly httpTemplateId: string | null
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
 * Bind declared parameter values into a predefined read-only GET template.
 * Only declared placeholders are replaced and every value is validated for
 * type, pattern, length, allowed values, and URL safety before binding.
 * Bound values are percent-encoded; error messages name parameters but never
 * echo supplied values.
 * @param template - configured HTTP template.
 * @param params - parameter values keyed by declared parameter name.
 * @returns bound GET path, query pairs, parser pin, and resource limits.
 */
export function bindHttpRequest(
  template: HttpTemplateConfig,
  params: Readonly<Record<string, string>> = {},
): HttpBoundRequest {
  const templateIssues = validateHttpTemplateConfig(template)
  if (templateIssues.length > 0) {
    const codes = templateIssues.map(issue => issue.code).join(', ')
    throw new RiskMonitorCollectionError(`HTTP template ${template.httpTemplateId} is invalid: ${codes}`, 'MAPPING_INVALID')
  }
  const declared = new Map((Array.isArray(template.params) ? template.params : []).map(param => [param.name, param]))
  for (const name of Object.keys(params)) {
    if (!declared.has(name)) {
      throw new RiskMonitorCollectionError(`Unknown HTTP parameter ${name}`, 'QUERY_REJECTED')
    }
  }
  const values = new Map<string, string>()
  for (const param of declared.values()) {
    const raw = params[param.name]
    if (raw === undefined) {
      if (param.required) {
        throw new RiskMonitorCollectionError(`Missing value for HTTP parameter ${param.name}`, 'QUERY_REJECTED')
      }
      continue
    }
    if (typeof raw !== 'string' || raw.length === 0) {
      throw new RiskMonitorCollectionError(`Invalid value for HTTP parameter ${param.name}`, 'QUERY_REJECTED')
    }
    if (param.maxLength !== undefined && raw.length > param.maxLength) {
      throw new RiskMonitorCollectionError(`Value for HTTP parameter ${param.name} exceeds maximum length`, 'QUERY_REJECTED')
    }
    if (!isSafeHttpParameterValue(raw)) {
      throw new RiskMonitorCollectionError(`Value for HTTP parameter ${param.name} is not safe for URL binding`, 'QUERY_REJECTED')
    }
    if (param.type === 'INTEGER' && !/^\d+$/u.test(raw)) {
      throw new RiskMonitorCollectionError(`Value for HTTP parameter ${param.name} is not an integer`, 'QUERY_REJECTED')
    }
    if (param.type === 'ENUM' && !(param.allowedValues ?? []).includes(raw)) {
      throw new RiskMonitorCollectionError(`Value for HTTP parameter ${param.name} is not an allowed value`, 'QUERY_REJECTED')
    }
    if (param.pattern !== undefined && !new RegExp(`^(?:${param.pattern})$`, 'u').test(raw)) {
      throw new RiskMonitorCollectionError(`Value for HTTP parameter ${param.name} does not match the required pattern`, 'QUERY_REJECTED')
    }
    values.set(param.name, raw)
  }
  const path = template.path.replace(HTTP_PLACEHOLDER_PATTERN, (_match, name: string) => {
    const value = values.get(name)
    if (value === undefined) {
      throw new RiskMonitorCollectionError(`Missing value for HTTP parameter ${name}`, 'QUERY_REJECTED')
    }
    return encodeURIComponent(value)
  })
  const query: { name: string; value: string }[] = []
  for (const entry of template.query) {
    const placeholders = [...entry.value.matchAll(HTTP_PLACEHOLDER_PATTERN)].map(match => match[1] ?? '')
    const exact = /^\{([a-z][A-Za-z0-9_]*)\}$/u.exec(entry.value)
    if (exact !== null) {
      const name = exact[1] ?? ''
      const value = values.get(name)
      if (value === undefined) {
        const param = declared.get(name)
        if (param?.required === true) {
          throw new RiskMonitorCollectionError(`Missing value for HTTP parameter ${name}`, 'QUERY_REJECTED')
        }
        continue
      }
      query.push({ name: entry.name, value: encodeURIComponent(value) })
      continue
    }
    const boundValue = entry.value.replace(HTTP_PLACEHOLDER_PATTERN, (_match, name: string) => {
      const value = values.get(name)
      if (value === undefined) {
        throw new RiskMonitorCollectionError(`Optional HTTP parameter ${name} cannot be omitted from query parameter ${entry.name}`, 'QUERY_REJECTED')
      }
      return encodeURIComponent(value)
    })
    void placeholders
    query.push({ name: entry.name, value: boundValue })
  }
  return {
    httpTemplateId: template.httpTemplateId,
    templateVersion: template.version,
    method: 'GET',
    path,
    query,
    timeoutMs: template.timeoutMs,
    maxBytes: template.maxBytes,
    maxRequestsPerMinute: template.maxRequestsPerMinute ?? 60,
    parserId: template.parserId,
    parserVersion: template.parserVersion,
  }
}

/**
 * HTTP component metric collection service. One run resolves a snapshot-pinned
 * configuration, binds a predefined read-only GET template, resolves a fresh
 * credential, verifies TLS and endpoint policy through the transport, parses
 * the untrusted response with a versioned parser, routes failures through the
 * mapping, and ingests standardized metric events with audit records that
 * never contain URLs, hosts, headers, credentials, or raw response bodies.
 */
export class HttpCollectionService {
  private readonly deps: HttpCollectionServiceDeps

  /**
   * Create the service.
   * @param deps - persistence, configuration, credentials, client factory, parser registry, clock, and ids.
   */
  constructor(deps: HttpCollectionServiceDeps) {
    this.deps = deps
  }

  /**
   * Run one HTTP collection for a logical target and component.
   * @param input - logical target, component, optional snapshot, and declared template parameters.
   * @returns collection result with parser/template versions, truncation, and counts.
   */
  async collect(input: CollectHttpComponentInput): Promise<HttpCollectionResult> {
    const runId = this.deps.idGenerator.nextId('collect')
    let context: RunContext = {
      targetId: input.targetId,
      component: input.component,
      mappingId: null,
      httpTemplateId: null,
      templateVersion: null,
      parserId: null,
      parserVersion: null,
      configSnapshotId: input.configSnapshotId ?? null,
      runId,
    }
    let mapping: ComponentMappingManifest | null = null
    let template: HttpTemplateConfig | null = null
    let client: HttpSourceClient | null = null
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
      if (mapping.collectionMode !== 'HTTP') {
        throw new RiskMonitorCollectionError(`Component ${input.component} of target ${target.targetId} is not collected over HTTP`, 'TARGET_NOT_HTTP')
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
        httpTemplateId: template.httpTemplateId,
        templateVersion: template.version,
      }
      const endpoint = this.resolveEndpoint(config, mapping)
      const bound = bindHttpRequest(template, input.params ?? {})
      const timeoutMs = Math.min(mapping.timeoutMs, template.timeoutMs, endpoint.timeoutMs)
      const maxBytes = Math.min(mapping.maxBytes, template.maxBytes, endpoint.maxBytes)
      const maxRequestsPerMinute = Math.min(template.maxRequestsPerMinute ?? endpoint.maxRequestsPerMinute, endpoint.maxRequestsPerMinute)
      const boundRequest: HttpBoundRequest = { ...bound, timeoutMs, maxBytes, maxRequestsPerMinute }
      const baseUrl = this.parseBaseUrl(endpoint)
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
          collectionMode: 'HTTP',
          httpTemplateId: template.httpTemplateId,
          templateVersion: template.version,
          parserId: mapping.parserId,
          parserVersion: mapping.parserVersion,
          timeoutMs,
          maxBytes,
          maxRequestsPerMinute,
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
      const spec: HttpRequestSpec = {
        endpointRef: endpoint.endpointRef,
        baseUrl: endpoint.baseUrl,
        host: baseUrl.hostname,
        port: baseUrl.port === '' ? 443 : Number(baseUrl.port),
        basePath: baseUrl.pathname === '/' ? '' : baseUrl.pathname.replace(/\/+$/u, ''),
        allowedHosts: [...endpoint.allowedHosts],
        allowedCidrs: [...endpoint.allowedCidrs],
        tls: endpoint.tls,
        provenance: config.provenance,
        credentialRef: mapping.credentialRef,
        credentialValue,
        maxAttempts: config.http?.maxAttempts ?? 2,
        retryBackoffMs: config.http?.retryBackoffMs ?? 200,
        maxConcurrentRequests: config.http?.maxConcurrentRequests ?? 4,
      }
      try {
        client = await this.deps.clientFactory.create(spec)
      } catch (error) {
        return await this.handleClientError(error, mapping, context)
      }
      let execution: HttpExecutionResult
      try {
        execution = await client.execute(boundRequest)
      } catch (error) {
        return await this.handleClientError(error, mapping, context)
      }
      if (!execution.tlsVerified) {
        throw new RiskMonitorCollectionError('HTTPS certificate verification failed', 'TLS_VERIFICATION_FAILED')
      }
      const bodyBytes = Buffer.byteLength(execution.body, 'utf8')
      if (execution.truncated || bodyBytes > maxBytes) {
        return await this.applyMappedFailure(mapping, context, 'outputLimit', 'BYTE_LIMIT', 'HTTP response exceeded the configured byte limit', true, execution)
      }
      const parser = this.deps.parserRegistry.get(mapping.parserId, mapping.parserVersion)
      if (parser === undefined) {
        return await this.applyMappedFailure(mapping, context, 'parseFailed', 'PARSE_FAILED', 'No parser is registered for the configured parser version', false, execution)
      }
      let samples: readonly SystemMetricSampleInput[]
      try {
        samples = this.parseOutput(parser, execution.body, execution.contentType, mapping, template)
      } catch (error) {
        void error
        return await this.applyMappedFailure(mapping, context, 'parseFailed', 'PARSE_FAILED', 'HTTP response could not be parsed', false, execution)
      }
      if (samples.length === 0) {
        return await this.applyMappedFailure(mapping, context, 'parseFailed', 'PARSE_FAILED', 'HTTP response produced no metric samples', false, execution)
      }
      return await this.ingestSamples({ config, target, mapping, template, samples, context, execution })
    } catch (error) {
      const failure = error instanceof RiskMonitorCollectionError
        ? error
        : new RiskMonitorCollectionError('HTTP collection run failed', 'PERSISTENCE_FAILED', { cause: error })
      await this.recordFailure(context, failure.code, failure.message, 'FAILED')
      throw failure
    } finally {
      if (client !== null) {
        try {
          await client.close()
        } catch (error) {
          void error
          this.deps.logger?.warn('HTTP source client close failed', { targetId: input.targetId, runId })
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

  /** Resolve the registered HTTP template and verify the pinned version and parser. */
  private resolveTemplate(config: BusinessConfig, mapping: ComponentMappingManifest): HttpTemplateConfig {
    const templateId = mapping.httpTemplateId ?? null
    const template = templateId === null
      ? undefined
      : (Array.isArray(config.httpTemplates) ? config.httpTemplates : [])
        .find(candidate => candidate.httpTemplateId === templateId)
    if (template === undefined) {
      throw new RiskMonitorCollectionError('HTTP mapping references an unregistered HTTP template', 'MAPPING_INVALID')
    }
    if (typeof mapping.sourceReference === 'string' || mapping.sourceReference.type !== 'HTTP_TEMPLATE') {
      throw new RiskMonitorCollectionError('HTTP mapping requires a versioned HTTP template source reference', 'MAPPING_INVALID')
    }
    if (mapping.sourceReference.id !== template.httpTemplateId) {
      throw new RiskMonitorCollectionError('Mapping source reference does not match the HTTP template', 'MAPPING_INVALID')
    }
    if (mapping.sourceReference.version !== undefined && mapping.sourceReference.version !== template.version) {
      throw new RiskMonitorCollectionError('Mapping source reference pins a different HTTP template version', 'MAPPING_INVALID')
    }
    if (mapping.parserId !== template.parserId || mapping.parserVersion !== template.parserVersion) {
      throw new RiskMonitorCollectionError('Mapping parser does not match the HTTP template parser', 'MAPPING_INVALID')
    }
    return template
  }

  /** Resolve the pinned HTTPS endpoint configuration. */
  private resolveEndpoint(config: BusinessConfig, mapping: ComponentMappingManifest): HttpEndpointConfig {
    const endpoint = config.http?.endpoints.find(candidate => candidate.endpointRef === mapping.endpointRef)
    if (endpoint === undefined) {
      throw new RiskMonitorCollectionError('HTTP mapping references an unknown endpoint', 'MAPPING_INVALID')
    }
    return endpoint
  }

  /** Parse the configured base URL and require HTTPS. */
  private parseBaseUrl(endpoint: HttpEndpointConfig): URL {
    let url: URL
    try {
      url = new URL(endpoint.baseUrl)
    } catch (error) {
      void error
      throw new RiskMonitorCollectionError('HTTP endpoint base URL is invalid', 'MAPPING_INVALID')
    }
    if (url.protocol !== 'https:') {
      throw new RiskMonitorCollectionError('HTTP endpoint base URL must use HTTPS', 'MAPPING_INVALID')
    }
    return url
  }

  /** Parse untrusted response text with the configured versioned parser. */
  private parseOutput(
    parser: HttpOutputParser,
    body: string,
    contentType: string | null,
    mapping: ComponentMappingManifest,
    template: HttpTemplateConfig,
  ): readonly SystemMetricSampleInput[] {
    const samples: unknown = parser.parse({ body, contentType, mapping, template })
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
  ): Promise<HttpCollectionResult> {
    if (error instanceof HttpSourceClientError) {
      switch (error.code) {
        case 'TLS_VERIFICATION_FAILED':
          throw new RiskMonitorCollectionError('HTTPS certificate verification failed', 'TLS_VERIFICATION_FAILED')
        case 'ADDRESS_BLOCKED':
          throw new RiskMonitorCollectionError('HTTP endpoint address is not allowed', 'DATA_SOURCE_NOT_ALLOWED')
        case 'REDIRECT_BLOCKED':
          throw new RiskMonitorCollectionError('HTTP redirect was blocked', 'REDIRECT_BLOCKED')
        case 'REQUEST_REJECTED':
          throw new RiskMonitorCollectionError('HTTP request was rejected', 'QUERY_REJECTED')
        case 'TIMEOUT':
          return this.applyMappedFailure(mapping, context, 'timeout', 'QUERY_TIMEOUT', 'HTTP request timed out', false)
        case 'OUTPUT_LIMIT':
          return this.applyMappedFailure(mapping, context, 'outputLimit', 'BYTE_LIMIT', 'HTTP response exceeded the configured byte limit', true)
        case 'RATE_LIMITED':
          return this.applyMappedFailure(mapping, context, 'connectFailed', 'RATE_LIMITED', 'HTTP endpoint rate limit was exceeded', false)
        case 'HTTP_STATUS':
          return this.applyMappedFailure(mapping, context, 'connectFailed', 'HTTP_STATUS', 'HTTP endpoint returned an unsuccessful status', false)
        case 'CONNECT_FAILED':
        case 'CONCURRENCY_LIMIT':
          return this.applyMappedFailure(mapping, context, 'connectFailed', 'DATA_SOURCE_UNAVAILABLE', 'HTTP endpoint could not be reached', false)
        default:
          return this.applyMappedFailure(mapping, context, 'connectFailed', 'DATA_SOURCE_UNAVAILABLE', 'HTTP endpoint could not be reached', false)
      }
    }
    return this.applyMappedFailure(mapping, context, 'connectFailed', 'DATA_SOURCE_UNAVAILABLE', 'HTTP endpoint could not be reached', false)
  }

  /** Apply a mapping failure outcome: throw for TASK_ERROR, return PARTIAL for DATA_QUALITY. */
  private async applyMappedFailure(
    mapping: ComponentMappingManifest,
    context: RunContext,
    kind: FailureKind,
    code: RiskMonitorCollectionError['code'],
    message: string,
    truncated: boolean,
    execution?: HttpExecutionResult,
  ): Promise<HttpCollectionResult> {
    if (this.failureOutcome(mapping, kind) === 'TASK_ERROR') {
      throw new RiskMonitorCollectionError(message, code)
    }
    const at = this.deps.clock.now()
    const result: HttpCollectionResult = {
      targetId: context.targetId,
      component: context.component,
      mappingId: mapping.mappingId,
      sourceId: mapping.endpointRef,
      status: 'PARTIAL',
      truncated,
      reasons: [code],
      httpTemplateId: context.httpTemplateId ?? '',
      templateVersion: context.templateVersion ?? '',
      parserId: mapping.parserId,
      parserVersion: mapping.parserVersion,
      tlsVerified: execution?.tlsVerified ?? false,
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
    readonly template: HttpTemplateConfig
    readonly samples: readonly SystemMetricSampleInput[]
    readonly context: RunContext
    readonly execution: HttpExecutionResult
  }): Promise<HttpCollectionResult> {
    const { config, mapping, template, samples, context, execution } = input
    const now = this.deps.clock.now()
    const reasons: string[] = []
    const standardized = standardizeSystemMetrics({
      mapping,
      sourceId: mapping.endpointRef,
      sourceType: 'HTTP',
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
    const status: HttpCollectionResult['status'] = uniqueReasons.length > 0 ? 'PARTIAL' : 'SUCCEEDED'
    const at = this.deps.clock.now()
    const result: HttpCollectionResult = {
      targetId: context.targetId,
      component: context.component,
      mappingId: mapping.mappingId,
      sourceId: mapping.endpointRef,
      status,
      truncated: false,
      reasons: uniqueReasons,
      httpTemplateId: template.httpTemplateId,
      templateVersion: template.version,
      parserId: mapping.parserId,
      parserVersion: mapping.parserVersion,
      tlsVerified: execution.tlsVerified,
      attempts: execution.attempts,
      samplesParsed: samples.length,
      eventsStored,
      eventsDuplicate,
      eventsQuarantined,
      eventsRejected,
      eventsDropped,
      ...(uniqueReasons.length > 0 ? { errorCode: uniqueReasons[0], errorMessage: 'HTTP collection completed with data quality issues' } : {}),
      runId: context.runId,
    }
    await this.writeCompletedAudit(context, result, at, status === 'PARTIAL' ? 'DEGRADED' : 'HEALTHY', status)
    return result
  }

  /** Write completed and health audit records in one transaction. */
  private async writeCompletedAudit(
    context: RunContext,
    result: HttpCollectionResult,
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
          collectionMode: 'HTTP',
          httpTemplateId: result.httpTemplateId,
          templateVersion: result.templateVersion,
          parserId: result.parserId,
          parserVersion: result.parserVersion,
          status: result.status,
          resultStatus,
          truncated: result.truncated,
          reasons: [...result.reasons],
          tlsVerified: result.tlsVerified,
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
            collectionMode: 'HTTP',
            httpTemplateId: context.httpTemplateId,
            templateVersion: context.templateVersion,
            parserId: context.parserId,
            parserVersion: context.parserVersion,
            errorCode,
            tlsVerified: false,
            runId: context.runId,
          },
        }))
        tx.insertAuditRecord(this.healthAuditRecord(context, at, 'UNHEALTHY', errorMessage))
      })
    } catch (error) {
      void error
      this.deps.logger?.warn('Failed to persist HTTP collection failure audit', { targetId: context.targetId, runId: context.runId, errorCode })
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
