import { afterEach, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { load } from 'js-yaml'
import {
  businessConfigSchema,
  type AuditRecord,
  type BusinessConfig,
  type ComponentMappingManifest,
  type HttpEndpointConfig,
  type HttpTemplateConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  HttpCollectionService,
  HttpSourceClientError,
  RiskMonitorCollectionError,
  type ClockPort,
  type HttpBoundRequest,
  type HttpExecutionResult,
  type HttpOutputParser,
  type HttpParseInput,
  type HttpRequestSpec,
  type HttpSnapshotBindingResolver,
  type HttpSourceClientFactory,
  type PersistencePort,
  type SystemMetricSampleInput,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const TARGET_ID = 'target-app-1'
const COMPONENT = 'TOMCAT'
const TEMPLATE_ID = 'tpl-tomcat-metrics'
const CREDENTIAL_REF = 'RISK_MONITOR_HTTP_RO'
const ENDPOINT_REF = 'endpoint-ref/http-app-1'
const SECRET = 'http-secret-value'
const SAMPLE_BODY = '{"threadPool":10,"connections":20,"qps":30,"responseTime":40,"errors5xx":1}'
const SENSITIVE_OUTPUT = 'SENSITIVE-RESPONSE-BODY'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c6-'))
  dirs.push(dir)
  return join(dir, 'data', 'risk-monitor.sqlite')
}

function createAdapter(sqlitePath: string, now: () => string = () => '2026-01-01T00:00:20Z'): SqlitePersistenceAdapter {
  const adapter = new SqlitePersistenceAdapter(sqlitePath, now)
  adapters.push(adapter)
  return adapter
}

afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function sampleConfig(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

function mappingOf(config: BusinessConfig): ComponentMappingManifest {
  const target = config.targets.find(candidate => candidate.targetId === TARGET_ID)
  const mapping = target?.mapping?.find(candidate => candidate.component === COMPONENT)
  if (!mapping) throw new Error('sample mapping is missing')
  return mapping
}

function withMapping(config: BusinessConfig, patch: Partial<ComponentMappingManifest>): BusinessConfig {
  return {
    ...config,
    targets: config.targets.map(target => target.targetId === TARGET_ID
      ? { ...target, mapping: (target.mapping ?? []).map(mapping => mapping.component === COMPONENT ? { ...mapping, ...patch } : mapping) }
      : target),
  }
}

function withTemplate(config: BusinessConfig, patch: Partial<HttpTemplateConfig>): BusinessConfig {
  return {
    ...config,
    httpTemplates: config.httpTemplates.map(template =>
      template.httpTemplateId === TEMPLATE_ID ? { ...template, ...patch } : template),
  }
}

function withEndpoint(config: BusinessConfig, patch: Partial<HttpEndpointConfig>): BusinessConfig {
  const http = config.http
  if (!http) throw new Error('sample http config is missing')
  return {
    ...config,
    http: {
      ...http,
      endpoints: http.endpoints.map(endpoint => endpoint.endpointRef === ENDPOINT_REF ? { ...endpoint, ...patch } : endpoint),
    },
  }
}

function createClock(start: string): ClockPort {
  const base = Date.parse(start)
  let offset = 0
  return { now: () => new Date(base + (offset++) * 1000).toISOString() }
}

interface FakeState {
  readonly specs: HttpRequestSpec[]
  readonly requests: HttpBoundRequest[]
  readonly parserLookups: { parserId: string; parserVersion: string }[]
  closes: number
}

type ParserFn = (input: HttpParseInput) => readonly SystemMetricSampleInput[]

function defaultParser(input: HttpParseInput): readonly SystemMetricSampleInput[] {
  return input.mapping.requiredMetrics.map(metric => ({ metricKey: metric.metricKey, value: '1' }))
}

function okExecution(overrides: Partial<HttpExecutionResult> = {}): HttpExecutionResult {
  return {
    body: SAMPLE_BODY,
    contentType: 'application/json',
    truncated: false,
    statusCode: 200,
    tlsVerified: true,
    attempts: 1,
    elapsedMs: 5,
    ...overrides,
  }
}

let globalIds = 0

function makeService(options: {
  adapter: PersistencePort
  config: BusinessConfig
  execute?: (request: HttpBoundRequest, callIndex: number) => HttpExecutionResult | Promise<HttpExecutionResult>
  parser?: ParserFn | null
  availableParsers?: readonly string[]
  snapshotBindings?: HttpSnapshotBindingResolver
  resolveCredential?: (credentialRef: string) => Promise<{ value: string }>
}): { service: HttpCollectionService; state: FakeState } {
  const state: FakeState = { specs: [], requests: [], parserLookups: [], closes: 0 }
  const factory: HttpSourceClientFactory = {
    async create(spec) {
      state.specs.push(spec)
      return {
        async execute(request) {
          state.requests.push(request)
          const run = options.execute ?? (() => okExecution())
          return run(request, state.requests.length)
        },
        async close() {
          state.closes += 1
        },
      }
    },
  }
  const parser = options.parser === undefined ? defaultParser : options.parser
  const parserRegistry = {
    get(parserId: string, parserVersion: string): HttpOutputParser | undefined {
      state.parserLookups.push({ parserId, parserVersion })
      if (options.availableParsers !== undefined && !options.availableParsers.includes(`${parserId}@${parserVersion}`)) return undefined
      if (parser === null) return undefined
      return { parse: parser }
    },
  }
  const service = new HttpCollectionService({
    persistence: options.adapter,
    businessConfig: { loadAndValidate: async () => options.config },
    credentials: { resolveForAccess: options.resolveCredential ?? (async () => ({ value: SECRET })) },
    clientFactory: factory,
    parserRegistry,
    clock: createClock('2026-01-01T00:00:10.000Z'),
    idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
    ...(options.snapshotBindings !== undefined ? { snapshotBindings: options.snapshotBindings } : {}),
  })
  return { service, state }
}

async function expectCollectionError(run: () => Promise<unknown>, code: string): Promise<RiskMonitorCollectionError> {
  try {
    await run()
  } catch (error) {
    expect(error).toBeInstanceOf(RiskMonitorCollectionError)
    const collectionError = error as RiskMonitorCollectionError
    expect(collectionError.code).toBe(code)
    return collectionError
  }
  throw new Error(`expected ${code}`)
}

function afterStateOf(record: AuditRecord | undefined): Record<string, unknown> {
  const state = record?.afterState
  if (typeof state !== 'object' || state === null || Array.isArray(state)) throw new Error('audit record has no afterState')
  return state
}

async function auditRecords(adapter: PersistencePort): Promise<AuditRecord[]> {
  return adapter.listAuditRecords()
}

describe('C6 HTTP collection service', () => {
  it('collects metrics through a predefined read-only GET template, verifies TLS, ingests events, and audits without secrets, URLs, or raw bodies', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const { service, state } = makeService({ adapter, config })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      targetId: TARGET_ID,
      component: COMPONENT,
      mappingId: mappingOf(config).mappingId,
      sourceId: ENDPOINT_REF,
      status: 'SUCCEEDED',
      truncated: false,
      reasons: [],
      httpTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      parserId: 'parser-tomcat',
      parserVersion: '1',
      tlsVerified: true,
      attempts: 1,
      samplesParsed: 5,
      eventsStored: 5,
      eventsDuplicate: 0,
      eventsQuarantined: 0,
      eventsRejected: 0,
      eventsDropped: 0,
    })
    expect(result.errorCode).toBeUndefined()
    expect(state.specs).toHaveLength(1)
    expect(state.specs[0]).toMatchObject({
      endpointRef: ENDPOINT_REF,
      host: '127.0.0.1',
      port: 8443,
      basePath: '',
      allowedHosts: ['127.0.0.1'],
      allowedCidrs: ['127.0.0.1/32'],
      tls: { minVersion: 'TLSv1.2' },
      provenance: 'TEST_FIXTURE',
      credentialRef: CREDENTIAL_REF,
      credentialValue: SECRET,
      maxAttempts: 2,
      retryBackoffMs: 200,
      maxConcurrentRequests: 4,
    })
    expect(state.requests).toEqual([{
      httpTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      method: 'GET',
      path: '/metrics/tomcat',
      query: [],
      timeoutMs: 5000,
      maxBytes: 65536,
      maxRequestsPerMinute: 60,
      parserId: 'parser-tomcat',
      parserVersion: '1',
    }])
    expect(state.parserLookups).toEqual([{ parserId: 'parser-tomcat', parserVersion: '1' }])
    expect(state.closes).toBe(1)
    const events = await adapter.listEventsBySource(ENDPOINT_REF)
    expect(events).toHaveLength(5)
    for (const event of events) expect(event.sourceVersion).toContain('parser-tomcat@1')

    const audits = await auditRecords(adapter)
    expect(audits.map(record => record.action)).toEqual(expect.arrayContaining(['collection.started', 'collection.completed', 'collection.target.health']))
    const started = audits.find(record => record.action === 'collection.started')
    expect(afterStateOf(started)).toMatchObject({
      targetId: TARGET_ID,
      component: COMPONENT,
      collectionMode: 'HTTP',
      httpTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      parserId: 'parser-tomcat',
      parserVersion: '1',
      timeoutMs: 5000,
      maxBytes: 65536,
      maxRequestsPerMinute: 60,
    })
    const completed = audits.find(record => record.action === 'collection.completed')
    expect(completed?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(completed)).toMatchObject({
      status: 'SUCCEEDED',
      tlsVerified: true,
      attempts: 1,
      samplesParsed: 5,
      eventsStored: 5,
    })
    const serialized = JSON.stringify(audits)
    expect(serialized).not.toContain(SECRET)
    expect(serialized).not.toContain(CREDENTIAL_REF)
    expect(serialized).not.toContain('127.0.0.1')
    expect(serialized).not.toContain('/metrics/tomcat')
    expect(serialized).not.toContain(SENSITIVE_OUTPUT)
  })

  it('reports parser failures as partial data-quality results, never as empty success', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const throwing = makeService({
      adapter,
      config,
      parser: () => { throw new Error(`${SENSITIVE_OUTPUT} parse error`) },
    })
    const failed = await throwing.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(failed).toMatchObject({
      status: 'PARTIAL',
      truncated: false,
      reasons: ['PARSE_FAILED'],
      errorCode: 'PARSE_FAILED',
      samplesParsed: 0,
      eventsStored: 0,
      tlsVerified: true,
    })
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toHaveLength(0)
    const audits = await auditRecords(adapter)
    const completed = audits.find(record => record.action === 'collection.completed')
    expect(completed?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(completed)).toMatchObject({ status: 'PARTIAL', resultStatus: 'PARTIAL', reasons: ['PARSE_FAILED'] })
    expect(JSON.stringify(audits)).not.toContain(SENSITIVE_OUTPUT)

    const empty = makeService({ adapter, config, parser: () => [] })
    const emptyResult = await empty.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(emptyResult).toMatchObject({ status: 'PARTIAL', reasons: ['PARSE_FAILED'], eventsStored: 0 })

    const missing = makeService({ adapter, config, availableParsers: [] })
    const missingResult = await missing.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(missingResult).toMatchObject({ status: 'PARTIAL', reasons: ['PARSE_FAILED'], eventsStored: 0 })
  })

  it('throws a task error when parseFailed is mapped to TASK_ERROR', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const base = sampleConfig()
    const config = withMapping(base, { failureMapping: { ...mappingOf(base).failureMapping, parseFailed: 'TASK_ERROR' } })
    const { service } = makeService({ adapter, config, parser: () => { throw new Error('bad') } })
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'PARSE_FAILED')
    const audits = await auditRecords(adapter)
    expect(audits.some(record => record.action === 'collection.failed' && record.resultStatus === 'FAILED')).toBe(true)
    const health = audits.find(record => record.action === 'collection.target.health')
    expect(afterStateOf(health).status).toBe('UNHEALTHY')
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toHaveLength(0)
  })

  it('returns PARTIAL when the response is truncated or exceeds maxBytes and never parses partial output', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const truncated = makeService({
      adapter,
      config,
      execute: () => okExecution({ truncated: true, body: SAMPLE_BODY.slice(0, 10) }),
    })
    const result = await truncated.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(result).toMatchObject({
      status: 'PARTIAL',
      truncated: true,
      reasons: ['BYTE_LIMIT'],
      errorCode: 'BYTE_LIMIT',
      samplesParsed: 0,
      eventsStored: 0,
      tlsVerified: true,
    })
    expect(truncated.state.parserLookups).toHaveLength(0)
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toHaveLength(0)
    const completed = (await auditRecords(adapter)).find(record => record.action === 'collection.completed')
    expect(completed?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(completed)).toMatchObject({ status: 'PARTIAL', resultStatus: 'PARTIAL', truncated: true, reasons: ['BYTE_LIMIT'] })

    const oversized = makeService({
      adapter,
      config,
      execute: () => okExecution({ body: 'x'.repeat(65537) }),
    })
    const oversizedResult = await oversized.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(oversizedResult).toMatchObject({ status: 'PARTIAL', truncated: true, reasons: ['BYTE_LIMIT'] })

    const base = sampleConfig()
    const taskErrorConfig = withMapping(base, { failureMapping: { ...mappingOf(base).failureMapping, outputLimit: 'TASK_ERROR' } })
    const taskError = makeService({
      adapter,
      config: taskErrorConfig,
      execute: () => okExecution({ truncated: true }),
    })
    await expectCollectionError(() => taskError.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'BYTE_LIMIT')
  })

  it('routes client failures through failureMapping and never leaks request details', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const timedOut = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('TIMEOUT', 'HTTP request timed out') },
    })
    await expectCollectionError(() => timedOut.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'QUERY_TIMEOUT')
    let audits = await auditRecords(adapter)
    expect(audits.some(record => record.action === 'collection.failed' && record.resultStatus === 'FAILED')).toBe(true)

    const timeoutQualityConfig = withMapping(config, { failureMapping: { ...mappingOf(config).failureMapping, timeout: 'DATA_QUALITY' } })
    const timeoutQuality = makeService({
      adapter,
      config: timeoutQualityConfig,
      execute: () => { throw new HttpSourceClientError('TIMEOUT', 'HTTP request timed out') },
    })
    const partial = await timeoutQuality.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(partial).toMatchObject({ status: 'PARTIAL', truncated: false, reasons: ['QUERY_TIMEOUT'], errorCode: 'QUERY_TIMEOUT', tlsVerified: false, attempts: 0 })

    const rateLimited = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('RATE_LIMITED', 'HTTP endpoint rate limit was exceeded') },
    })
    await expectCollectionError(() => rateLimited.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'RATE_LIMITED')

    const httpStatus = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('HTTP_STATUS', 'HTTP endpoint returned status 503') },
    })
    await expectCollectionError(() => httpStatus.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'HTTP_STATUS')

    const connectFailed = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('CONNECT_FAILED', 'HTTP connection failed') },
    })
    await expectCollectionError(() => connectFailed.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'DATA_SOURCE_UNAVAILABLE')
    audits = await auditRecords(adapter)
    const health = audits.filter(record => record.action === 'collection.target.health').at(-1)
    expect(afterStateOf(health).status).toBe('UNHEALTHY')

    const addressBlocked = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('ADDRESS_BLOCKED', 'HTTP endpoint address is not allowed') },
    })
    await expectCollectionError(() => addressBlocked.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'DATA_SOURCE_NOT_ALLOWED')

    const redirectBlocked = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('REDIRECT_BLOCKED', 'HTTP redirect was blocked') },
    })
    await expectCollectionError(() => redirectBlocked.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'REDIRECT_BLOCKED')

    const requestRejected = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP request was rejected') },
    })
    await expectCollectionError(() => requestRejected.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'QUERY_REJECTED')

    const tlsFailed = makeService({
      adapter,
      config,
      execute: () => { throw new HttpSourceClientError('TLS_VERIFICATION_FAILED', 'certificate rejected') },
    })
    await expectCollectionError(() => tlsFailed.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'TLS_VERIFICATION_FAILED')

    const unverified = makeService({
      adapter,
      config,
      execute: () => okExecution({ tlsVerified: false }),
    })
    await expectCollectionError(() => unverified.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'TLS_VERIFICATION_FAILED')

    const serialized = JSON.stringify(await auditRecords(adapter))
    expect(serialized).not.toContain(SECRET)
    expect(serialized).not.toContain(CREDENTIAL_REF)
    expect(serialized).not.toContain('127.0.0.1')
  })

  it('applies the minimum of mapping, template, and endpoint limits to each request', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const base = sampleConfig()
    const config = withEndpoint(
      withTemplate(base, { timeoutMs: 4000, maxBytes: 4096, maxRequestsPerMinute: 30 }),
      { timeoutMs: 3000, maxBytes: 8192, maxRequestsPerMinute: 20 },
    )
    const { service, state } = makeService({ adapter, config })
    await service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(state.requests[0]).toMatchObject({ timeoutMs: 3000, maxBytes: 4096, maxRequestsPerMinute: 20 })
  })

  it('pins template version and request to the configuration snapshot instead of the current config', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const pinnedConfig = withTemplate(sampleConfig(), { path: '/metrics/tomcat-pinned', timeoutMs: 1234 })
    const currentConfig = withTemplate(sampleConfig(), { path: '/metrics/tomcat-current', timeoutMs: 4321 })
    const snapshotBindings: HttpSnapshotBindingResolver = {
      async resolveBinding(snapshotId) {
        expect(snapshotId).toBe('snapshot-http-1')
        return { config: pinnedConfig }
      },
    }
    const state = {
      specs: [] as HttpRequestSpec[],
      requests: [] as HttpBoundRequest[],
      parserLookups: [] as { parserId: string; parserVersion: string }[],
      closes: 0,
    }
    const service = new HttpCollectionService({
      persistence: adapter,
      businessConfig: { loadAndValidate: async () => currentConfig },
      credentials: { resolveForAccess: async () => ({ value: SECRET }) },
      clientFactory: {
        async create(spec) {
          state.specs.push(spec)
          return {
            async execute(request) { state.requests.push(request); return okExecution() },
            async close() { state.closes += 1 },
          }
        },
      },
      parserRegistry: { get: () => ({ parse: defaultParser }) },
      clock: createClock('2026-01-01T00:00:10.000Z'),
      idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
      snapshotBindings,
    })
    await service.collect({ targetId: TARGET_ID, component: COMPONENT, configSnapshotId: 'snapshot-http-1' })
    expect(state.requests[0]).toMatchObject({ path: '/metrics/tomcat-pinned', timeoutMs: 1234 })
  })

  it('rejects a mapping whose source reference pins a different template version', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const base = sampleConfig()
    const config = withMapping(base, { sourceReference: { type: 'HTTP_TEMPLATE', id: TEMPLATE_ID, version: '2' } })
    const { service, state } = makeService({ adapter, config })
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'MAPPING_INVALID')
    expect(state.specs).toHaveLength(0)
  })

  it('rejects a mapping whose parser does not match the HTTP template parser', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const base = sampleConfig()
    const config = withMapping(base, { parserId: 'parser-other' })
    const { service, state } = makeService({ adapter, config })
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'MAPPING_INVALID')
    expect(state.specs).toHaveLength(0)
  })

  it('resolves credentials fresh on each run so rotation takes effect on the next collection', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const values = ['first-http-secret', 'rotated-http-secret']
    const refs: string[] = []
    const { service, state } = makeService({
      adapter,
      config,
      resolveCredential: async (credentialRef) => {
        refs.push(credentialRef)
        return { value: values.shift() ?? 'unexpected' }
      },
    })
    await service.collect({ targetId: TARGET_ID, component: COMPONENT })
    await service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(refs).toEqual([CREDENTIAL_REF, CREDENTIAL_REF])
    expect(state.specs.map(spec => spec.credentialValue)).toEqual(['first-http-secret', 'rotated-http-secret'])
    const serialized = JSON.stringify(await auditRecords(adapter))
    expect(serialized).not.toContain('first-http-secret')
    expect(serialized).not.toContain('rotated-http-secret')
  })

  it('binds declared parameters through the service and rejects injection values before connecting', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const base = sampleConfig()
    const config = withTemplate(base, {
      path: '/metrics/{service}',
      params: [{ name: 'service', type: 'STRING', required: true, pattern: '^[a-z0-9]+$', maxLength: 16 }],
    })
    const { service, state } = makeService({ adapter, config })
    await service.collect({ targetId: TARGET_ID, component: COMPONENT, params: { service: 'tomcat' } })
    expect(state.requests[0]).toMatchObject({ path: '/metrics/tomcat', method: 'GET' })

    const rejected = makeService({ adapter, config })
    const error = await expectCollectionError(
      () => rejected.service.collect({ targetId: TARGET_ID, component: COMPONENT, params: { service: '../admin' } }),
      'QUERY_REJECTED',
    )
    expect(error.message).not.toContain('../admin')
    expect(rejected.state.specs).toHaveLength(0)
  })

  it('rejects unknown, disabled, and non-HTTP targets', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const { service } = makeService({ adapter, config })
    await expectCollectionError(() => service.collect({ targetId: 'target-missing', component: COMPONENT }), 'TARGET_NOT_FOUND')
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: 'JAVA' }), 'TARGET_NOT_HTTP')
    const missingMappingConfig: BusinessConfig = {
      ...config,
      targets: config.targets.map(target => target.targetId === TARGET_ID
        ? { ...target, mapping: (target.mapping ?? []).filter(mapping => mapping.component !== 'ZOOKEEPER') }
        : target),
    }
    const missingMapping = makeService({ adapter, config: missingMappingConfig })
    await expectCollectionError(() => missingMapping.service.collect({ targetId: TARGET_ID, component: 'ZOOKEEPER' }), 'TARGET_MAPPING_MISSING')
    const disabledConfig: BusinessConfig = {
      ...config,
      targets: config.targets.map(target => target.targetId === TARGET_ID ? { ...target, enabled: false } : target),
    }
    const disabled = makeService({ adapter, config: disabledConfig })
    await expectCollectionError(() => disabled.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'TARGET_DISABLED')
  })
})
