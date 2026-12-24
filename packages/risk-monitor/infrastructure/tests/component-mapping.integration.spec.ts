import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { generateKeyPairSync } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { load } from 'js-yaml'
import { Server, utils, type Connection } from 'ssh2'
import {
  COMPONENTS,
  COMPONENT_REQUIRED_METRICS,
  businessConfigSchema,
  type BusinessConfig,
  type Component,
  type ComponentMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  HttpCollectionService,
  RiskMonitorCollectionError,
  SshCollectionService,
  componentMetricObservationsFromEvents,
  createTestFixtureComponentMetricParserRegistry,
  evaluateComponentCoverage,
  type ClockPort,
  type PersistencePort,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  HttpsSourceClientFactory,
  SqlitePersistenceAdapter,
  Ssh2SourceClientFactory,
  sshHostKeyFingerprint,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { materializeHttpTlsFixture, type HttpTlsFixture } from './http-tls-fixture.ts'

const TARGET_ID = 'target-app-1'
const SSH_ENDPOINT_REF = 'endpoint-ref/ssh-app-1'
const HTTP_ENDPOINT_REF = 'endpoint-ref/http-app-1'
const SSH_USERNAME = 'risk-monitor'
const SSH_PASSWORD = 'ssh-secret'
const HTTP_SECRET = 'http-secret-token-value'
const HOST = '127.0.0.1'
const SSH_COMPONENTS: readonly Component[] = ['JAVA', 'REDIS', 'MYSQL', 'NGINX', 'DOCKER', 'ZOOKEEPER', 'APACHE']
const FIXTURE_COMPONENT_BY_FILE: Readonly<Record<string, Component>> = {
  java: 'JAVA',
  redis: 'REDIS',
  mysql: 'MYSQL',
  nginx: 'NGINX',
  docker: 'DOCKER',
  zookeeper: 'ZOOKEEPER',
  apache: 'APACHE',
}

const completeFixtures = JSON.parse(readFileSync(new URL('../../contracts/config/samples/component-metrics.json', import.meta.url), 'utf8')) as Record<Component, unknown>
const missingFixtures = JSON.parse(readFileSync(new URL('../../contracts/config/samples/component-metrics-missing.json', import.meta.url), 'utf8')) as Record<Component, unknown>

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []
const sshServers: TestSshServer[] = []
const httpsServers: TestHttpsServer[] = []
let tlsDir = ''
let fixture: HttpTlsFixture
let hostKeyPem = ''
let hostKeyFingerprint = ''

beforeAll(async () => {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 })
  hostKeyPem = pair.privateKey.export({ type: 'pkcs1', format: 'pem' }).toString()
  const parsed = utils.parseKey(hostKeyPem)
  if (parsed instanceof Error) throw parsed
  hostKeyFingerprint = sshHostKeyFingerprint(parsed.getPublicSSH())
  tlsDir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c7-tls-'))
  fixture = await materializeHttpTlsFixture(tlsDir)
})

afterEach(async () => {
  for (const server of sshServers.splice(0)) await server.close()
  for (const server of httpsServers.splice(0)) await server.close()
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

afterAll(async () => {
  hostKeyPem = ''
  hostKeyFingerprint = ''
  await rm(tlsDir, { recursive: true, force: true })
})

interface TestSshServer {
  readonly port: number
  readonly commands: string[]
  close(): Promise<void>
}

interface TestHttpsServer {
  readonly port: number
  readonly requests: string[]
  close(): Promise<void>
}

type SshResponse = { stdout?: string; stderr?: string; exitCode?: number }

async function startSshServer(responder: (command: string) => SshResponse): Promise<TestSshServer> {
  const commands: string[] = []
  const connections = new Set<Connection>()
  const server = new Server({ hostKeys: [hostKeyPem] }, (client: Connection) => {
    connections.add(client)
    client.on('close', () => { connections.delete(client) })
    client.on('error', () => { /* connection errors are asserted through the collection result */ })
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.username === SSH_USERNAME && ctx.password === SSH_PASSWORD) {
        ctx.accept()
        return
      }
      ctx.reject(['password'])
    })
    client.on('session', (accept) => {
      const session = accept()
      session.on('exec', (acceptExec, _reject, info) => {
        const channel = acceptExec()
        channel.on('error', () => { /* the client closes the channel on truncation or timeout */ })
        commands.push(info.command)
        const response = responder(info.command)
        if (response.stdout !== undefined) channel.write(response.stdout)
        if (response.stderr !== undefined) channel.stderr.write(response.stderr)
        channel.exit(response.exitCode ?? 0)
        channel.end()
      })
    })
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, HOST, () => { resolve() })
  })
  const port = (server.address() as AddressInfo).port
  return {
    port,
    commands,
    async close() {
      for (const connection of connections) {
        try { connection.end() } catch { /* already closed */ }
      }
      await new Promise<void>((resolve) => { server.close(() => { resolve() }) })
    },
  }
}

async function startHttpsServer(body: string): Promise<TestHttpsServer> {
  const requests: string[] = []
  const server = createServer({ cert: fixture.cert, key: fixture.key }, (req: IncomingMessage, res: ServerResponse) => {
    requests.push(req.url ?? '')
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(body)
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

function configured(input: {
  sshPort: number
  httpPort: number
  parseFailedTaskErrorFor?: Component
}): BusinessConfig {
  const base = sampleConfig()
  const ssh = base.ssh
  const http = base.http
  if (!ssh || !http) throw new Error('sample collection configuration is missing')
  return {
    ...base,
    ssh: {
      ...ssh,
      endpoints: ssh.endpoints.map(endpoint => endpoint.endpointRef === SSH_ENDPOINT_REF
        ? { ...endpoint, host: HOST, port: input.sshPort, hostKeyFingerprints: [hostKeyFingerprint] }
        : endpoint),
    },
    http: {
      ...http,
      endpoints: http.endpoints.map(endpoint => endpoint.endpointRef === HTTP_ENDPOINT_REF
        ? {
          ...endpoint,
          baseUrl: `https://${HOST}:${input.httpPort}`,
          tls: { ...endpoint.tls, caCertPath: fixture.caFile },
        }
        : endpoint),
    },
    targets: base.targets.map(target => target.targetId === TARGET_ID
      ? {
        ...target,
        mapping: (target.mapping ?? []).map(mapping => mapping.component === input.parseFailedTaskErrorFor
          ? { ...mapping, failureMapping: { ...mapping.failureMapping, parseFailed: 'TASK_ERROR' as const } }
          : mapping),
      }
      : target),
  }
}

function mappingOf(config: BusinessConfig, component: Component): ComponentMappingManifest {
  const target = config.targets.find(candidate => candidate.targetId === TARGET_ID)
  const mapping = target?.mapping?.find(candidate => candidate.component === component)
  if (!mapping) throw new Error(`sample mapping for ${component} is missing`)
  return mapping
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
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c7-'))
  dirs.push(dir)
  const adapter = new SqlitePersistenceAdapter(join(dir, 'data', 'risk-monitor.sqlite'), () => '2026-01-01T00:00:20Z')
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

let globalIds = 0

function createSshService(adapter: PersistencePort, config: BusinessConfig): SshCollectionService {
  return new SshCollectionService({
    persistence: adapter,
    businessConfig: { loadAndValidate: async () => config },
    credentials: { resolveForAccess: async () => ({ value: `${SSH_USERNAME}:${SSH_PASSWORD}` }) },
    clientFactory: new Ssh2SourceClientFactory(),
    parserRegistry: createTestFixtureComponentMetricParserRegistry(),
    clock: createClock(),
    idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
    logger: createLogger(),
  })
}

function createHttpService(adapter: PersistencePort, config: BusinessConfig): HttpCollectionService {
  return new HttpCollectionService({
    persistence: adapter,
    businessConfig: { loadAndValidate: async () => config },
    credentials: { resolveForAccess: async () => ({ value: HTTP_SECRET }) },
    clientFactory: new HttpsSourceClientFactory(),
    parserRegistry: createTestFixtureComponentMetricParserRegistry(),
    clock: createClock(),
    idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
    logger: createLogger(),
  })
}

function fixtureResponder(overrides: Partial<Record<Component, string>> = {}): (command: string) => SshResponse {
  return (command) => {
    const match = /\/metrics\/([a-z]+)\.json/u.exec(command)
    const component = match === null ? undefined : FIXTURE_COMPONENT_BY_FILE[match[1]!]
    if (component === undefined) return { stderr: 'unknown fixture', exitCode: 1 }
    return { stdout: overrides[component] ?? JSON.stringify(completeFixtures[component]) }
  }
}

describe('C7 eight-component mappings over real SSH and HTTPS transports', () => {
  it('collects the minimal metric set for all eight components and reports NORMAL coverage', async () => {
    const adapter = await openAdapter()
    const sshServer = await startSshServer(fixtureResponder())
    sshServers.push(sshServer)
    const httpsServer = await startHttpsServer(JSON.stringify(completeFixtures.TOMCAT))
    httpsServers.push(httpsServer)
    const config = configured({ sshPort: sshServer.port, httpPort: httpsServer.port })
    const sshService = createSshService(adapter, config)
    const httpService = createHttpService(adapter, config)

    for (const component of SSH_COMPONENTS) {
      const result = await sshService.collect({ targetId: TARGET_ID, component })
      expect(result).toMatchObject({
        component,
        sourceId: SSH_ENDPOINT_REF,
        status: 'SUCCEEDED',
        parserId: `parser-${component.toLowerCase()}`,
        parserVersion: '1',
        eventsStored: COMPONENT_REQUIRED_METRICS[component].length,
        eventsQuarantined: 0,
        eventsRejected: 0,
      })
    }
    const tomcat = await httpService.collect({ targetId: TARGET_ID, component: 'TOMCAT' })
    expect(tomcat).toMatchObject({
      component: 'TOMCAT',
      sourceId: HTTP_ENDPOINT_REF,
      status: 'SUCCEEDED',
      parserId: 'parser-tomcat',
      parserVersion: '1',
      eventsStored: COMPONENT_REQUIRED_METRICS.TOMCAT.length,
    })
    expect(sshServer.commands).toHaveLength(SSH_COMPONENTS.length)
    expect(httpsServer.requests).toEqual(['/metrics/tomcat'])

    const sshEvents = (await adapter.listEventsBySource(SSH_ENDPOINT_REF)).filter(event => event.eventType === 'SYSTEM_METRIC')
    expect(new Set(sshEvents.map(event => event.payload.component))).toEqual(new Set(SSH_COMPONENTS))
    for (const event of sshEvents) {
      expect(event.payload.value).not.toBeNull()
      expect(event.quality.status).toBe('NORMAL')
      expect(event.sourceVersion).toBe(`1:parser-${event.payload.component.toLowerCase()}@1`)
    }
    const httpEvents = await adapter.listEventsBySource(HTTP_ENDPOINT_REF)
    expect(httpEvents).toHaveLength(COMPONENT_REQUIRED_METRICS.TOMCAT.length)
    for (const event of httpEvents) {
      if (event.eventType !== 'SYSTEM_METRIC') throw new Error('expected SYSTEM_METRIC event')
      expect(event.payload.value).not.toBeNull()
      expect(event.quality.status).toBe('NORMAL')
      expect(event.sourceVersion).toBe('1:parser-tomcat@1')
    }

    const allEvents = [...sshEvents, ...httpEvents]
    const observations = componentMetricObservationsFromEvents(allEvents)
    const latest = Math.max(...allEvents.map(event => Date.parse(event.collectedAt)))
    for (const component of COMPONENTS) {
      const coverage = evaluateComponentCoverage({
        component,
        enabled: true,
        mapping: mappingOf(config, component),
        observations,
        lastSuccessAt: new Date(latest).toISOString(),
        now: new Date(latest + 1000).toISOString(),
        staleAfterMs: 120_000,
      })
      expect(coverage).toMatchObject({
        component,
        status: 'NORMAL',
        requiredMetrics: COMPONENT_REQUIRED_METRICS[component],
        missingMetrics: [],
        reason: null,
      })
    }
  }, 30000)

  it('stores missing required metrics as null PARTIAL observations and never as zero', async () => {
    const adapter = await openAdapter()
    const sshServer = await startSshServer(fixtureResponder({ MYSQL: JSON.stringify(missingFixtures.MYSQL) }))
    sshServers.push(sshServer)
    const httpsServer = await startHttpsServer(JSON.stringify(missingFixtures.TOMCAT))
    httpsServers.push(httpsServer)
    const config = configured({ sshPort: sshServer.port, httpPort: httpsServer.port })
    const sshService = createSshService(adapter, config)
    const httpService = createHttpService(adapter, config)

    const mysql = await sshService.collect({ targetId: TARGET_ID, component: 'MYSQL' })
    expect(mysql).toMatchObject({
      status: 'PARTIAL',
      errorCode: 'DATA_QUALITY',
      eventsStored: COMPONENT_REQUIRED_METRICS.MYSQL.length,
    })
    const tomcat = await httpService.collect({ targetId: TARGET_ID, component: 'TOMCAT' })
    expect(tomcat).toMatchObject({
      status: 'PARTIAL',
      errorCode: 'DATA_QUALITY',
      eventsStored: COMPONENT_REQUIRED_METRICS.TOMCAT.length,
    })

    const mysqlEvents = await adapter.listEventsBySource(SSH_ENDPOINT_REF)
    const missingReplication = mysqlEvents.find(event => event.eventType === 'SYSTEM_METRIC' && event.payload.metricKey === 'Replication')
    expect(missingReplication).toMatchObject({
      payload: { component: 'MYSQL', metricKey: 'Replication', value: null },
      quality: { status: 'PARTIAL' },
    })
    expect(missingReplication?.quality.reasons).toContain('METRIC_MISSING')
    expect(mysqlEvents.some(event => event.eventType === 'SYSTEM_METRIC' && event.payload.metricKey === 'Replication' && event.payload.value === '0')).toBe(false)
    const tomcatEvents = await adapter.listEventsBySource(HTTP_ENDPOINT_REF)
    const missing5xx = tomcatEvents.find(event => event.eventType === 'SYSTEM_METRIC' && event.payload.metricKey === '5xx')
    expect(missing5xx).toMatchObject({
      payload: { component: 'TOMCAT', metricKey: '5xx', value: null },
      quality: { status: 'PARTIAL' },
    })
    expect(missing5xx?.quality.reasons).toContain('METRIC_MISSING')

    for (const [component, events] of [['MYSQL', mysqlEvents], ['TOMCAT', tomcatEvents]] as const) {
      const observations = componentMetricObservationsFromEvents(events)
      const lastSuccessAt = events[0]?.collectedAt ?? null
      if (lastSuccessAt === null) throw new Error(`no events stored for ${component}`)
      const coverage = evaluateComponentCoverage({
        component,
        enabled: true,
        mapping: mappingOf(config, component),
        observations,
        lastSuccessAt,
        now: new Date(Date.parse(lastSuccessAt) + 1000).toISOString(),
        staleAfterMs: 120_000,
      })
      expect(coverage.status).toBe('COLLECTION_FAILED')
      expect(coverage.missingMetrics).toHaveLength(1)
      expect(coverage.reason).toMatch(/^MISSING_REQUIRED_METRICS:/u)
    }
  }, 30000)

  it('routes an unparsable fixture through the manifest failureMapping', async () => {
    const adapter = await openAdapter()
    const sshServer = await startSshServer(fixtureResponder({ APACHE: '{not-json' }))
    sshServers.push(sshServer)
    const config = configured({ sshPort: sshServer.port, httpPort: 1 })
    const dataQuality = createSshService(adapter, config)

    const partial = await dataQuality.collect({ targetId: TARGET_ID, component: 'APACHE' })
    expect(partial).toMatchObject({
      status: 'PARTIAL',
      reasons: ['PARSE_FAILED'],
      errorCode: 'PARSE_FAILED',
      samplesParsed: 0,
      eventsStored: 0,
    })
    expect(await adapter.listEventsBySource(SSH_ENDPOINT_REF)).toEqual([])

    const taskErrorConfig = configured({ sshPort: sshServer.port, httpPort: 1, parseFailedTaskErrorFor: 'APACHE' })
    const taskError = createSshService(adapter, taskErrorConfig)
    await expect(taskError.collect({ targetId: TARGET_ID, component: 'APACHE' })).rejects.toBeInstanceOf(RiskMonitorCollectionError)
    await expect(taskError.collect({ targetId: TARGET_ID, component: 'APACHE' })).rejects.toMatchObject({ code: 'PARSE_FAILED' })
    expect(await adapter.listEventsBySource(SSH_ENDPOINT_REF)).toEqual([])
  }, 30000)
})
