import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { generateKeyPairSync } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { load } from 'js-yaml'
import { Server, utils, type Connection, type ServerChannel } from 'ssh2'
import {
  businessConfigSchema,
  type AuditRecord,
  type BusinessConfig,
  type CommandTemplateConfig,
  type ComponentMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  CredentialAdapter,
  RiskMonitorCollectionError,
  SshCollectionService,
  type ClockPort,
  type CredentialProviderPort,
  type PersistencePort,
  type SshOutputParser,
  type SshParseInput,
  type SshParserRegistry,
  type SystemMetricSampleInput,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqlitePersistenceAdapter,
  Ssh2SourceClientFactory,
  sshHostKeyFingerprint,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const TARGET_ID = 'target-app-1'
const COMPONENT = 'JAVA'
const TEMPLATE_ID = 'tpl-java-metrics'
const CREDENTIAL_REF = 'RISK_MONITOR_SSH_RO'
const USERNAME = 'risk-monitor'
const PASSWORD = 'ssh-secret'
const ROTATED_PASSWORD = 'rotated-secret'
const HOST = '127.0.0.1'
const SAMPLE_STDOUT = 'CPU=12.5\nHeap=512\nOldGen=128\nGC=4\nThread=32\nQPS=120\nError=0\n'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []
const servers: TestSshServer[] = []

let hostKeyPem = ''
let hostKeyFingerprint = ''

beforeAll(() => {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 })
  hostKeyPem = pair.privateKey.export({ type: 'pkcs1', format: 'pem' }).toString()
  const parsed = utils.parseKey(hostKeyPem)
  if (parsed instanceof Error) throw parsed
  hostKeyFingerprint = sshHostKeyFingerprint(parsed.getPublicSSH())
})

afterEach(async () => {
  for (const server of servers.splice(0)) await server.close()
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

afterAll(() => {
  hostKeyPem = ''
  hostKeyFingerprint = ''
})

interface TestSshServer {
  readonly port: number
  readonly commands: string[]
  readonly acceptedPasswords: Set<string>
  readonly authAttempts: { username: string; password: string; accepted: boolean }[]
  close(): Promise<void>
}

type ExecHandler = (command: string, channel: ServerChannel) => void

async function startSshServer(onExec: ExecHandler, acceptedPasswords: string[] = [PASSWORD]): Promise<TestSshServer> {
  const commands: string[] = []
  const passwords = new Set(acceptedPasswords)
  const authAttempts: { username: string; password: string; accepted: boolean }[] = []
  const connections = new Set<Connection>()
  const server = new Server({ hostKeys: [hostKeyPem] }, (client: Connection) => {
    connections.add(client)
    client.on('close', () => { connections.delete(client) })
    client.on('error', () => { /* connection errors are asserted through the client */ })
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.username === USERNAME && passwords.has(ctx.password)) {
        authAttempts.push({ username: ctx.username, password: ctx.password, accepted: true })
        ctx.accept()
        return
      }
      if (ctx.method === 'password') authAttempts.push({ username: ctx.username, password: ctx.password, accepted: false })
      ctx.reject(['password'])
    })
    client.on('session', (accept) => {
      const session = accept()
      session.on('exec', (acceptExec, _reject, info) => {
        const channel = acceptExec()
        channel.on('error', () => { /* client may close the channel on truncation or timeout */ })
        commands.push(info.command)
        onExec(info.command, channel)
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
    acceptedPasswords: passwords,
    authAttempts,
    async close() {
      for (const connection of connections) {
        try { connection.end() } catch { /* already closed */ }
      }
      await new Promise<void>((resolve) => { server.close(() => { resolve() }) })
    },
  }
}

function respond(channel: ServerChannel, script: { stdout?: string; stderr?: string; exitCode?: number; delayMs?: number }): void {
  const send = (): void => {
    if (channel.destroyed) return
    if (script.stdout !== undefined) channel.write(script.stdout)
    if (script.stderr !== undefined) channel.stderr.write(script.stderr)
    channel.exit(script.exitCode ?? 0)
    channel.end()
  }
  if (script.delayMs !== undefined && script.delayMs > 0) {
    const timer = setTimeout(send, script.delayMs)
    const clear = (): void => { clearTimeout(timer) }
    channel.once('close', clear)
    channel.once('error', clear)
    return
  }
  send()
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
  fingerprint?: string
  mapping?: Partial<ComponentMappingManifest>
  template?: Partial<CommandTemplateConfig>
  ssh?: Partial<NonNullable<BusinessConfig['ssh']>>
}): BusinessConfig {
  const base = sampleConfig()
  const endpointRef = mappingOf(base).endpointRef
  const ssh = base.ssh
  if (!ssh) throw new Error('sample ssh config is missing')
  return {
    ...base,
    ssh: {
      ...ssh,
      ...input.ssh,
      endpoints: ssh.endpoints.map(endpoint => endpoint.endpointRef === endpointRef
        ? { ...endpoint, host: HOST, port: input.port, hostKeyFingerprints: [input.fingerprint ?? hostKeyFingerprint] }
        : endpoint),
    },
    targets: base.targets.map(target => target.targetId === TARGET_ID
      ? {
        ...target,
        mapping: (target.mapping ?? []).map(mapping => mapping.component === COMPONENT ? { ...mapping, ...input.mapping } : mapping),
      }
      : target),
    commandTemplates: base.commandTemplates.map(template =>
      template.commandTemplateId === TEMPLATE_ID ? { ...template, ...input.template } : template),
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
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c5-ssh-'))
  dirs.push(dir)
  const adapter = new SqlitePersistenceAdapter(join(dir, 'data', 'risk-monitor.sqlite'), () => '2026-01-01T00:00:20Z')
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

function parserRegistry(availableVersion: string): {
  registry: SshParserRegistry
  lookups: { parserId: string; parserVersion: string }[]
  parseCalls: () => number
} {
  const lookups: { parserId: string; parserVersion: string }[] = []
  let parseCalls = 0
  const registry: SshParserRegistry = {
    get(parserId: string, parserVersion: string): SshOutputParser | undefined {
      lookups.push({ parserId, parserVersion })
      if (parserId !== 'parser-java' || parserVersion !== availableVersion) return undefined
      return {
        parse(input: SshParseInput): readonly SystemMetricSampleInput[] {
          parseCalls += 1
          return input.mapping.requiredMetrics.map(metric => ({ metricKey: metric.metricKey, value: '1' }))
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
  registry: SshParserRegistry
  credentials?: { resolveForAccess(credentialRef: string, purpose: 'target'): Promise<{ readonly value: string }> }
}): SshCollectionService {
  return new SshCollectionService({
    persistence: options.adapter,
    businessConfig: { loadAndValidate: async () => options.config },
    credentials: options.credentials ?? { resolveForAccess: async () => ({ value: `${USERNAME}:${PASSWORD}` }) },
    clientFactory: new Ssh2SourceClientFactory(),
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
  for (const forbidden of [...secrets, HOST, '/opt/risk-monitor', 'SENSITIVE', 'BEGIN RSA PRIVATE KEY']) {
    expect(serialized).not.toContain(forbidden)
  }
}

describe('C5 SSH collection over a real ssh2 server', () => {
  it('collects metrics over a real SSH connection and audits without secrets, hosts, or paths', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, { stdout: SAMPLE_STDOUT }) })
    servers.push(server)
    const config = configured({ port: server.port })
    const parser = parserRegistry('1')
    const service = createService({ adapter, config, registry: parser.registry })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      targetId: TARGET_ID,
      component: COMPONENT,
      sourceId: 'endpoint-ref/ssh-app-1',
      status: 'SUCCEEDED',
      truncated: false,
      reasons: [],
      commandTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      parserId: 'parser-java',
      parserVersion: '1',
      hostKeyVerified: true,
      matchedHostKeyFingerprint: hostKeyFingerprint,
      attempts: 1,
      samplesParsed: 7,
      eventsStored: 7,
      eventsQuarantined: 0,
      eventsRejected: 0,
    })
    expect(server.commands).toEqual(["'cat' '/opt/risk-monitor/metrics/java.json'"])
    expect(server.authAttempts).toEqual([{ username: USERNAME, password: PASSWORD, accepted: true }])
    const events = await adapter.listEventsBySource('endpoint-ref/ssh-app-1')
    expect(events).toHaveLength(7)
    for (const event of events) expect(event.sourceVersion).toBe('1:parser-java@1')
    const audits = await adapter.listAuditRecords()
    const started = audits.find(record => record.action === 'collection.started')
    expect(afterStateOf(started)).toMatchObject({ commandTemplateId: TEMPLATE_ID, templateVersion: '1', parserVersion: '1' })
    const completed = audits.find(record => record.action === 'collection.completed')
    expect(completed?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(completed)).toMatchObject({ status: 'SUCCEEDED', resultStatus: 'SUCCEEDED', hostKeyVerified: true, truncated: false, templateVersion: '1' })
    const health = audits.find(record => record.action === 'collection.target.health')
    expect(afterStateOf(health)).toMatchObject({ status: 'HEALTHY' })
    assertAuditSecrecy(audits, [PASSWORD])
  })

  it('rejects a server host key that does not match the pinned fingerprint', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, { stdout: SAMPLE_STDOUT }) })
    servers.push(server)
    const otherFingerprint = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    const config = configured({ port: server.port, fingerprint: otherFingerprint })
    const parser = parserRegistry('1')
    const service = createService({ adapter, config, registry: parser.registry })

    const error = await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'HOST_KEY_MISMATCH')

    expect(error.message).not.toContain(PASSWORD)
    expect(error.message).not.toContain(HOST)
    expect(server.commands).toEqual([])
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toEqual([])
    const failed = (await adapter.listAuditRecords()).find(record => record.action === 'collection.failed')
    expect(failed?.resultStatus).toBe('FAILED')
    expect(afterStateOf(failed)).toMatchObject({ errorCode: 'HOST_KEY_MISMATCH', hostKeyVerified: false })
    assertAuditSecrecy(await adapter.listAuditRecords(), [PASSWORD])
  })

  it('truncates oversized output, returns PARTIAL, and never parses or treats it as complete', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, { stdout: 'SENSITIVE-LOG-LINE-' + 'x'.repeat(4096) }) })
    servers.push(server)
    const config = configured({ port: server.port, template: { maxBytes: 32 } })
    const parser = parserRegistry('1')
    const service = createService({ adapter, config, registry: parser.registry })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      status: 'PARTIAL',
      truncated: true,
      reasons: ['BYTE_LIMIT'],
      errorCode: 'BYTE_LIMIT',
      hostKeyVerified: true,
      samplesParsed: 0,
      eventsStored: 0,
      eventsQuarantined: 0,
      eventsRejected: 0,
    })
    expect(parser.parseCalls()).toBe(0)
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toEqual([])
    const completed = (await adapter.listAuditRecords()).find(record => record.action === 'collection.completed')
    expect(afterStateOf(completed)).toMatchObject({ status: 'PARTIAL', resultStatus: 'PARTIAL', truncated: true, errorCode: 'BYTE_LIMIT' })
    const health = (await adapter.listAuditRecords()).find(record => record.action === 'collection.target.health')
    expect(afterStateOf(health)).toMatchObject({ status: 'DEGRADED' })
    assertAuditSecrecy(await adapter.listAuditRecords(), [PASSWORD])
  })

  it('times out a slow command, retries up to maxAttempts, and applies failureMapping', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, { stdout: SAMPLE_STDOUT, delayMs: 500 }) })
    servers.push(server)
    const config = configured({
      port: server.port,
      template: { timeoutMs: 80 },
      ssh: { connectTimeoutMs: 2000, maxAttempts: 2, retryBackoffMs: 5 },
    })
    const parser = parserRegistry('1')
    const service = createService({ adapter, config, registry: parser.registry })

    const error = await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'QUERY_TIMEOUT')

    expect(error.message).toBe('SSH command timed out')
    expect(server.commands).toHaveLength(2)
    expect(parser.parseCalls()).toBe(0)
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toEqual([])
    const failed = (await adapter.listAuditRecords()).find(record => record.action === 'collection.failed')
    expect(afterStateOf(failed)).toMatchObject({ errorCode: 'QUERY_TIMEOUT' })
    assertAuditSecrecy(await adapter.listAuditRecords(), [PASSWORD])
  }, 15000)

  it('pins the parser version and reports a missing version as a parse failure rather than an empty success', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, { stdout: SAMPLE_STDOUT }) })
    servers.push(server)
    const config = configured({ port: server.port, mapping: { parserVersion: '2' } })
    const parser = parserRegistry('1')
    const service = createService({ adapter, config, registry: parser.registry })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      status: 'PARTIAL',
      reasons: ['PARSE_FAILED'],
      errorCode: 'PARSE_FAILED',
      parserId: 'parser-java',
      parserVersion: '2',
      samplesParsed: 0,
      eventsStored: 0,
      eventsQuarantined: 0,
    })
    expect(parser.lookups).toEqual([{ parserId: 'parser-java', parserVersion: '2' }])
    expect(parser.parseCalls()).toBe(0)
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toEqual([])
    const completed = (await adapter.listAuditRecords()).find(record => record.action === 'collection.completed')
    expect(afterStateOf(completed)).toMatchObject({ status: 'PARTIAL', parserVersion: '2', errorCode: 'PARSE_FAILED' })
  })

  it('rejects parameter injection before any remote command runs', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, { stdout: SAMPLE_STDOUT }) })
    servers.push(server)
    const config = configured({
      port: server.port,
      template: {
        command: ['head', '-n', '{lines}', '/opt/risk-monitor/metrics/java.json'],
        params: [{ name: 'lines', type: 'INTEGER', required: true, maxLength: 4 }],
      },
    })
    const parser = parserRegistry('1')
    const service = createService({ adapter, config, registry: parser.registry })

    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT, params: { lines: '10;id' } }), 'QUERY_REJECTED')
    expect(server.commands).toEqual([])
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toEqual([])

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT, params: { lines: '10' } })
    expect(result.status).toBe('SUCCEEDED')
    expect(server.commands).toEqual(["'head' '-n' '10' '/opt/risk-monitor/metrics/java.json'"])
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toHaveLength(7)
    assertAuditSecrecy(await adapter.listAuditRecords(), [PASSWORD])
  }, 15000)

  it('resolves a fresh credential after rotation and audits the rotation without values', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, { stdout: SAMPLE_STDOUT }) })
    servers.push(server)
    const config = configured({ port: server.port })
    const parser = parserRegistry('1')
    let currentValue = `${USERNAME}:${PASSWORD}`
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
    expect(server.authAttempts.at(-1)).toMatchObject({ password: PASSWORD, accepted: true })

    currentValue = `${USERNAME}:${ROTATED_PASSWORD}`
    server.acceptedPasswords.delete(PASSWORD)
    server.acceptedPasswords.add(ROTATED_PASSWORD)
    await credentials.handleReferenceUpdated(CREDENTIAL_REF)
    const second = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(second.status).toBe('SUCCEEDED')
    expect(resolveCalls).toBe(2)
    expect(server.authAttempts.at(-1)).toMatchObject({ password: ROTATED_PASSWORD, accepted: true })
    const audits = await adapter.listAuditRecords()
    const rotation = audits.find(record => record.action === 'credential.rotate')
    expect(rotation?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(rotation)).toMatchObject({ credentialRef: CREDENTIAL_REF })
    assertAuditSecrecy(audits, [PASSWORD, ROTATED_PASSWORD])
  }, 15000)
})
