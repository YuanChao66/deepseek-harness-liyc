import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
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
  CredentialAdapter,
  HttpCollectionService,
  RiskMonitorCollectionError,
  type ClockPort,
  type CredentialProviderPort,
  type HttpOutputParser,
  type HttpParseInput,
  type HttpParserRegistry,
  type HttpSourceClientFactory,
  type PersistencePort,
  type SystemMetricSampleInput,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  HttpsSourceClientFactory,
  SqlitePersistenceAdapter,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { materializeHttpTlsFixture, type HttpTlsFixture } from './http-tls-fixture.ts'

const TARGET_ID = 'target-app-1'
const COMPONENT = 'TOMCAT'
const TEMPLATE_ID = 'tpl-tomcat-metrics'
const CREDENTIAL_REF = 'RISK_MONITOR_HTTP_RO'
const ENDPOINT_REF = 'endpoint-ref/http-app-1'
const HOST = '127.0.0.1'
const SECRET = 'http-secret-token-value'
const ROTATED_SECRET = 'rotated-http-secret-token'
const SENSITIVE_MARKER = 'SENSITIVE-RESPONSE-MARKER'
const SAMPLE_BODY = `{"metrics":{"Thread Pool":10,"Connections":20,"QPS":30,"ResponseTime":40,"5xx":1},"debug":"${SENSITIVE_MARKER}"}`

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []
const servers: TestHttpsServer[] = []
let fixture: HttpTlsFixture
let tlsDir = ''

beforeAll(async () => {
  tlsDir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c6-tls-'))
  fixture = await materializeHttpTlsFixture(tlsDir)
})

afterEach(async () => {
  for (const server of servers.splice(0)) await server.close()
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

afterAll(async () => {
  await rm(tlsDir, { recursive: true, force: true })
})

interface RecordedRequest {
  readonly method: string
  readonly url: string
  readonly authorization: string | undefined
  readonly host: string | undefined
}

interface TestHttpsServer {
  readonly port: number
  readonly requests: RecordedRequest[]
  close(): Promise<void>
}

type RequestHandler = (req: IncomingMessage, res: ServerResponse) => void

async function startHttpsServer(handler: RequestHandler): Promise<TestHttpsServer> {
  const requests: RecordedRequest[] = []
  const server = createServer({ cert: fixture.cert, key: fixture.key }, (req, res) => {
    requests.push({
      method: req.method ?? '',
      url: req.url ?? '',
      authorization: req.headers.authorization,
      host: req.headers.host,
    })
    handler(req, res)
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, HOST, () => { resolve() })
  })
  const port = (server.address() as AddressInfo).port
  return {
    port,
    requests,
    async close() {
      server.closeAllConnections()
      await new Promise<void>((resolve) => { server.close(() => { resolve() }) })
    },
  }
}

function sampleConfig(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

function mappingOf(config: BusinessConfig): ComponentMappingManifest {
  const target = config.targets.find(candidate => candidate.targetId === TARGET_ID)
  const mapping = target?.mapping?.find(candidate => candidate.component === COMPONENT)
  if (!mapping) throw new Error('sample mapping is missing')
  return mapping
}

function configured(input: {
  port: number
  host?: string
  provenance?: BusinessConfig['provenance']
  mapping?: Partial<ComponentMappingManifest>
  template?: Partial<HttpTemplateConfig>
  endpoint?: Partial<HttpEndpointConfig>
  http?: Partial<NonNullable<BusinessConfig['http']>>
}): BusinessConfig {
  const base = sampleConfig()
  const endpointRef = mappingOf(base).endpointRef
  const http = base.http
  if (!http) throw new Error('sample http config is missing')
  return {
    ...base,
    ...(input.provenance !== undefined ? { provenance: input.provenance } : {}),
    http: {
      ...http,
      ...(input.http ?? {}),
      endpoints: http.endpoints.map((endpoint) => {
        if (endpoint.endpointRef !== endpointRef) return endpoint
        const merged: HttpEndpointConfig = {
          ...endpoint,
          baseUrl: `https://${input.host ?? HOST}:${input.port}`,
          ...(input.endpoint ?? {}),
          tls: {
            ...endpoint.tls,
            caCertPath: fixture.caFile,
            ...(input.endpoint?.tls ?? {}),
          },
        }
        return merged
      }),
    },
    targets: base.targets.map(target => target.targetId === TARGET_ID
      ? {
        ...target,
        mapping: (target.mapping ?? []).map(mapping =>
          mapping.component === COMPONENT ? { ...mapping, ...(input.mapping ?? {}) } : mapping),
      }
      : target),
    httpTemplates: base.httpTemplates.map(template =>
      template.httpTemplateId === TEMPLATE_ID ? { ...template, ...(input.template ?? {}) } : template),
  }
}

function createClock(start = '2026-01-01T00:00:10.000Z'): ClockPort {
  const base = Date.parse(start)
  let offset = 0
  return { now: () => new Date(base + (offset++) * 1000).toISOString() }
}

function createLogger(): { debug: () => void; info: () => void; warn: () => void; error: () => void } {
  return { debug: () => undefined, info: () => undefined, warn: () => undefined, error: () => undefined }
}

async function openAdapter(): Promise<SqlitePersistenceAdapter> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c6-http-'))
  dirs.push(dir)
  const adapter = new SqlitePersistenceAdapter(join(dir, 'data', 'risk-monitor.sqlite'), () => '2026-01-01T00:00:20Z')
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

function parserRegistry(): {
  registry: HttpParserRegistry
  lookups: { parserId: string; parserVersion: string }[]
  parseCalls: () => number
} {
  const lookups: { parserId: string; parserVersion: string }[] = []
  let parseCalls = 0
  const registry: HttpParserRegistry = {
    get(parserId: string, parserVersion: string): HttpOutputParser | undefined {
      lookups.push({ parserId, parserVersion })
      if (parserId !== 'parser-tomcat' || parserVersion !== '1') return undefined
      return {
        parse(input: HttpParseInput): readonly SystemMetricSampleInput[] {
          parseCalls += 1
          const parsed = JSON.parse(input.body) as { metrics?: Record<string, number | string> }
          return input.mapping.requiredMetrics.map(metric => ({
            metricKey: metric.metricKey,
            value: String(parsed.metrics?.[metric.metricKey] ?? '1'),
          }))
        },
      }
    },
  }
  return { registry, lookups, parseCalls: () => parseCalls }
}

let globalIds = 0

function createService(options: {
  adapter: PersistencePort
  config: BusinessConfig
  registry: HttpParserRegistry
  credentials?: { resolveForAccess(credentialRef: string, purpose: 'target'): Promise<{ readonly value: string }> }
  factory?: HttpSourceClientFactory
}): HttpCollectionService {
  return new HttpCollectionService({
    persistence: options.adapter,
    businessConfig: { loadAndValidate: async () => options.config },
    credentials: options.credentials ?? { resolveForAccess: async () => ({ value: SECRET }) },
    clientFactory: options.factory ?? new HttpsSourceClientFactory(),
    parserRegistry: options.registry,
    clock: createClock(),
    idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
    logger: createLogger(),
  })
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

function assertAuditSecrecy(records: readonly AuditRecord[], secrets: readonly string[]): void {
  const serialized = JSON.stringify(records)
  for (const forbidden of [...secrets, HOST, '/metrics/tomcat', SENSITIVE_MARKER, 'Bearer']) {
    expect(serialized).not.toContain(forbidden)
  }
}

describe('C6 HTTP collection over a real HTTPS server', () => {
  it('collects metrics over a real TLS connection within the allowlist and audits without secrets, URLs, or raw bodies', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(SAMPLE_BODY)
    })
    servers.push(server)
    const config = configured({ port: server.port })
    const parser = parserRegistry()
    const service = createService({ adapter, config, registry: parser.registry })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      targetId: TARGET_ID,
      component: COMPONENT,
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
      eventsQuarantined: 0,
      eventsRejected: 0,
    })
    expect(server.requests).toEqual([{
      method: 'GET',
      url: '/metrics/tomcat',
      authorization: `Bearer ${SECRET}`,
      host: `127.0.0.1:${server.port}`,
    }])
    const events = await adapter.listEventsBySource(ENDPOINT_REF)
    expect(events).toHaveLength(5)
    for (const event of events) expect(event.sourceVersion).toBe('1:parser-tomcat@1')
    const audits = await adapter.listAuditRecords()
    const started = audits.find(record => record.action === 'collection.started')
    expect(afterStateOf(started)).toMatchObject({
      collectionMode: 'HTTP',
      httpTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      parserId: 'parser-tomcat',
      parserVersion: '1',
      maxRequestsPerMinute: 60,
    })
    const completed = audits.find(record => record.action === 'collection.completed')
    expect(completed?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(completed)).toMatchObject({
      status: 'SUCCEEDED',
      resultStatus: 'SUCCEEDED',
      tlsVerified: true,
      truncated: false,
      templateVersion: '1',
    })
    const health = audits.find(record => record.action === 'collection.target.health')
    expect(afterStateOf(health)).toMatchObject({ status: 'HEALTHY' })
    assertAuditSecrecy(audits, [SECRET])
  })

  it('rejects SSRF attempts through metadata addresses, non-allowlisted hosts, and production loopback before connecting', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(SAMPLE_BODY)
    })
    servers.push(server)
    const parser = parserRegistry()

    const metadata = createService({
      adapter,
      config: configured({
        port: server.port,
        host: '169.254.169.254',
        endpoint: { allowedHosts: ['169.254.169.254'], allowedCidrs: ['169.254.169.254/32'] },
      }),
      registry: parser.registry,
    })
    await expectCollectionError(() => metadata.collect({ targetId: TARGET_ID, component: COMPONENT }), 'DATA_SOURCE_NOT_ALLOWED')

    const hostNotAllowed = createService({
      adapter,
      config: configured({ port: server.port, endpoint: { allowedHosts: ['app.internal'] } }),
      registry: parser.registry,
    })
    await expectCollectionError(() => hostNotAllowed.collect({ targetId: TARGET_ID, component: COMPONENT }), 'DATA_SOURCE_NOT_ALLOWED')

    const productionLoopback = createService({
      adapter,
      config: configured({ port: server.port, provenance: 'PRODUCTION' }),
      registry: parser.registry,
    })
    await expectCollectionError(() => productionLoopback.collect({ targetId: TARGET_ID, component: COMPONENT }), 'DATA_SOURCE_NOT_ALLOWED')

    expect(server.requests).toEqual([])
    const audits = await adapter.listAuditRecords()
    expect(audits.some(record => record.action === 'collection.failed' && record.resultStatus === 'FAILED')).toBe(true)
    assertAuditSecrecy(audits, [SECRET])
  })

  it('blocks redirects to internal or metadata addresses without following them', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(302, { location: 'https://169.254.169.254/latest/meta-data/' })
      res.end()
    })
    servers.push(server)
    const parser = parserRegistry()
    const service = createService({ adapter, config: configured({ port: server.port }), registry: parser.registry })

    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'REDIRECT_BLOCKED')

    expect(server.requests).toHaveLength(1)
    expect(parser.parseCalls()).toBe(0)
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toEqual([])
    const audits = await adapter.listAuditRecords()
    const failed = audits.find(record => record.action === 'collection.failed')
    expect(failed?.resultStatus).toBe('FAILED')
    expect(afterStateOf(failed)).toMatchObject({ errorCode: 'REDIRECT_BLOCKED', tlsVerified: false })
    assertAuditSecrecy(audits, [SECRET])
  })

  it('rejects an untrusted certificate or a server name mismatch without exposing the endpoint', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(SAMPLE_BODY)
    })
    servers.push(server)
    const parser = parserRegistry()
    const mismatched = createService({
      adapter,
      config: configured({ port: server.port, endpoint: { tls: { minVersion: 'TLSv1.2', serverName: 'wrong.example' } } }),
      registry: parser.registry,
    })
    const error = await expectCollectionError(() => mismatched.collect({ targetId: TARGET_ID, component: COMPONENT }), 'TLS_VERIFICATION_FAILED')
    expect(error.message).not.toContain(HOST)
    expect(error.message).not.toContain(SECRET)
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toEqual([])

    const missingCa = createService({
      adapter,
      config: configured({ port: server.port, endpoint: { tls: { minVersion: 'TLSv1.2', caCertPath: join(tmpdir(), 'missing-c6-ca-cert.pem') } } }),
      registry: parser.registry,
    })
    await expectCollectionError(() => missingCa.collect({ targetId: TARGET_ID, component: COMPONENT }), 'TLS_VERIFICATION_FAILED')
    const audits = await adapter.listAuditRecords()
    expect(audits.some(record => record.action === 'collection.failed' && afterStateOf(record).errorCode === 'TLS_VERIFICATION_FAILED')).toBe(true)
    assertAuditSecrecy(audits, [SECRET])
  })

  it('truncates an oversized response into PARTIAL without parsing it', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(`${SAMPLE_BODY}${'x'.repeat(4096)}`)
    })
    servers.push(server)
    const config = configured({ port: server.port, template: { maxBytes: 32 } })
    const parser = parserRegistry()
    const service = createService({ adapter, config, registry: parser.registry })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      status: 'PARTIAL',
      truncated: true,
      reasons: ['BYTE_LIMIT'],
      errorCode: 'BYTE_LIMIT',
      tlsVerified: true,
      samplesParsed: 0,
      eventsStored: 0,
    })
    expect(parser.parseCalls()).toBe(0)
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toEqual([])
    const audits = await adapter.listAuditRecords()
    const completed = audits.find(record => record.action === 'collection.completed')
    expect(afterStateOf(completed)).toMatchObject({ status: 'PARTIAL', resultStatus: 'PARTIAL', truncated: true, errorCode: 'BYTE_LIMIT' })
    const health = audits.find(record => record.action === 'collection.target.health')
    expect(afterStateOf(health)).toMatchObject({ status: 'DEGRADED' })
    assertAuditSecrecy(audits, [SECRET])
  })

  it('reports an unparsable response as PARTIAL PARSE_FAILED and never as empty success', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(`not-json ${SENSITIVE_MARKER}`)
    })
    servers.push(server)
    const parser = parserRegistry()
    const service = createService({ adapter, config: configured({ port: server.port }), registry: parser.registry })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      status: 'PARTIAL',
      reasons: ['PARSE_FAILED'],
      errorCode: 'PARSE_FAILED',
      samplesParsed: 0,
      eventsStored: 0,
    })
    expect(parser.parseCalls()).toBe(1)
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toEqual([])
    const audits = await adapter.listAuditRecords()
    const completed = audits.find(record => record.action === 'collection.completed')
    expect(afterStateOf(completed)).toMatchObject({ status: 'PARTIAL', resultStatus: 'PARTIAL', reasons: ['PARSE_FAILED'] })
    const health = audits.find(record => record.action === 'collection.target.health')
    expect(afterStateOf(health)).toMatchObject({ status: 'DEGRADED' })
    assertAuditSecrecy(audits, [SECRET])
  })

  it('rate limits repeated collections per endpoint and template with an injectable clock', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(SAMPLE_BODY)
    })
    servers.push(server)
    let nowMs = Date.parse('2026-01-01T00:00:10.000Z')
    const factory = new HttpsSourceClientFactory({ now: () => nowMs })
    const config = configured({ port: server.port, template: { maxRequestsPerMinute: 1 } })
    const parser = parserRegistry()
    const service = createService({ adapter, config, registry: parser.registry, factory })

    expect((await service.collect({ targetId: TARGET_ID, component: COMPONENT })).status).toBe('SUCCEEDED')
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'RATE_LIMITED')
    expect(server.requests).toHaveLength(1)

    nowMs += 60_001
    expect((await service.collect({ targetId: TARGET_ID, component: COMPONENT })).status).toBe('SUCCEEDED')
    expect(server.requests).toHaveLength(2)
    assertAuditSecrecy(await adapter.listAuditRecords(), [SECRET])
  })

  it('times out a slow response, retries up to maxAttempts, and audits the failure without request details', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      const timer = setTimeout(() => {
        if (res.destroyed) return
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(SAMPLE_BODY)
      }, 400)
      res.once('close', () => { clearTimeout(timer) })
    })
    servers.push(server)
    const config = configured({
      port: server.port,
      template: { timeoutMs: 80 },
      http: { maxAttempts: 2, retryBackoffMs: 5 },
    })
    const parser = parserRegistry()
    const service = createService({ adapter, config, registry: parser.registry })

    const error = await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'QUERY_TIMEOUT')

    expect(error.message).toBe('HTTP request timed out')
    expect(server.requests).toHaveLength(2)
    expect(parser.parseCalls()).toBe(0)
    expect(await adapter.listEventsBySource(ENDPOINT_REF)).toEqual([])
    const audits = await adapter.listAuditRecords()
    const failed = audits.find(record => record.action === 'collection.failed')
    expect(afterStateOf(failed)).toMatchObject({ errorCode: 'QUERY_TIMEOUT' })
    assertAuditSecrecy(audits, [SECRET])
  }, 15000)

  it('resolves a fresh credential after rotation and audits the rotation without values', async () => {
    const adapter = await openAdapter()
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(SAMPLE_BODY)
    })
    servers.push(server)
    const config = configured({ port: server.port })
    const parser = parserRegistry()
    let currentValue = SECRET
    let resolveCalls = 0
    const provider: CredentialProviderPort = {
      async resolve(credentialRef: string) {
        expect(credentialRef).toBe(CREDENTIAL_REF)
        resolveCalls += 1
        return { value: currentValue, source: 'memory' }
      },
      async describe() { return { configured: true, source: 'memory', writable: true } },
    }
    const clock = createClock()
    const auditPort = {
      async write(record: AuditRecord) {
        await adapter.runWriteTransaction((tx) => { tx.insertAuditRecord(record) })
      },
    }
    const credentials = new CredentialAdapter({
      provider: () => provider,
      audit: auditPort,
      clock,
      idGenerator: { nextId: prefix => `${prefix}-cred-${++globalIds}` },
      logger: createLogger(),
    })
    await credentials.trackActiveCredentials([CREDENTIAL_REF], null)
    const service = createService({ adapter, config, registry: parser.registry, credentials })

    const first = await service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(first.status).toBe('SUCCEEDED')
    expect(resolveCalls).toBe(1)
    expect(server.requests.at(-1)?.authorization).toBe(`Bearer ${SECRET}`)

    currentValue = ROTATED_SECRET
    await credentials.handleReferenceUpdated(CREDENTIAL_REF)
    const second = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(second.status).toBe('SUCCEEDED')
    expect(resolveCalls).toBe(2)
    expect(server.requests.at(-1)?.authorization).toBe(`Bearer ${ROTATED_SECRET}`)
    const audits = await adapter.listAuditRecords()
    const rotation = audits.find(record => record.action === 'credential.rotate')
    expect(rotation?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(rotation)).toMatchObject({ credentialRef: CREDENTIAL_REF })
    assertAuditSecrecy(audits, [SECRET, ROTATED_SECRET])
  }, 15000)
})
