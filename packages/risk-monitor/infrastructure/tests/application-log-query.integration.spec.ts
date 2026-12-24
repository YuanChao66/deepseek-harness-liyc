import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { generateKeyPairSync } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { load } from 'js-yaml'
import { Server, utils, type Connection, type ServerChannel } from 'ssh2'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { businessConfigSchema, type AuditRecord, type BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { ApplicationLogQueryService } from '@deepseek-ai/dsh-risk-monitor-application'
import {
  SqlitePersistenceAdapter,
  Ssh2SourceClientFactory,
  sshHostKeyFingerprint,
} from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const LOG_SOURCE_ID = 'log-ssh-app-1'
const ENDPOINT_REF = 'endpoint-ref/ssh-app-1'
const TEMPLATE_ID = 'tpl-app-log-query'
const USERNAME = 'risk-monitor'
const PASSWORD = 'ssh-secret'
const HOST = '127.0.0.1'
const KEYWORD = 'declined; $(whoami) | cat /etc/passwd'
const NOW = '2026-01-01T12:00:00.000Z'
const CONTEXT = { sessionId: 'session-ssh-1', requestId: 'req-ssh-1', traceId: 'trace-req-ssh-1' }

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
  close(): Promise<void>
}

type ExecHandler = (command: string, channel: ServerChannel) => void

async function startSshServer(onExec: ExecHandler): Promise<TestSshServer> {
  const commands: string[] = []
  const connections = new Set<Connection>()
  const server = new Server({ hostKeys: [hostKeyPem] }, (client: Connection) => {
    connections.add(client)
    client.on('close', () => { connections.delete(client) })
    client.on('error', () => { /* connection errors are asserted through the client */ })
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.username === USERNAME && ctx.password === PASSWORD) {
        ctx.accept()
        return
      }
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
    async close() {
      for (const connection of connections) {
        try { connection.end() } catch { /* already closed */ }
      }
      await new Promise<void>((resolve) => { server.close(() => { resolve() }) })
    },
  }
}

function respond(channel: ServerChannel, stdout: string): void {
  if (channel.destroyed) return
  channel.write(stdout)
  channel.exit(0)
  channel.end()
}

function sampleConfig(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

function configured(input: { port: number; fingerprint?: string; templateMaxBytes?: number }): BusinessConfig {
  const base = sampleConfig()
  const ssh = base.ssh
  if (!ssh) throw new Error('sample ssh config is missing')
  return {
    ...base,
    ssh: {
      ...ssh,
      endpoints: ssh.endpoints.map(endpoint => endpoint.endpointRef === ENDPOINT_REF
        ? { ...endpoint, host: HOST, port: input.port, hostKeyFingerprints: [input.fingerprint ?? hostKeyFingerprint] }
        : endpoint),
    },
    commandTemplates: base.commandTemplates.map(template => template.commandTemplateId === TEMPLATE_ID
      ? { ...template, maxBytes: input.templateMaxBytes ?? template.maxBytes }
      : template),
  }
}

async function openAdapter(): Promise<SqlitePersistenceAdapter> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c8-query-'))
  dirs.push(dir)
  const adapter = new SqlitePersistenceAdapter(join(dir, 'data', 'risk-monitor.sqlite'), () => '2026-01-01T00:00:20Z')
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

let globalIds = 0

function createService(adapter: SqlitePersistenceAdapter, config: BusinessConfig): ApplicationLogQueryService {
  return new ApplicationLogQueryService({
    persistence: adapter,
    businessConfig: { loadAndValidate: async () => config },
    credentials: { resolveForAccess: async () => ({ value: `${USERNAME}:${PASSWORD}` }) },
    mysqlClientFactory: { create: async () => { throw new Error('MySQL is not used in this SSH query test') } },
    sshClientFactory: new Ssh2SourceClientFactory(),
    clock: { now: () => NOW },
    idGenerator: { nextId: prefix => `${prefix}-${++globalIds}` },
    logger: { debug: () => undefined, info: () => undefined, warn: () => undefined, error: () => undefined },
  })
}

function afterStateOf(record: AuditRecord | undefined): Record<string, unknown> {
  const state = record?.afterState
  if (typeof state !== 'object' || state === null || Array.isArray(state)) throw new Error('audit record has no afterState')
  return state
}

async function expectQueryError(run: () => Promise<unknown>, code: string): Promise<HarnessError> {
  try {
    await run()
  } catch (error) {
    expect(error).toBeInstanceOf(HarnessError)
    const harness = error as HarnessError
    expect(harness.code).toBe(code)
    return harness
  }
  throw new Error(`expected ${code}`)
}

describe('C8 SSH log query over a real ssh2 server', () => {
  it('queries a logical SSH log source read-only, binds keyword literally, redacts output, and audits without secrets', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => {
      respond(channel, [
        '2026-01-01T11:30:00.000Z ERROR com.acme.payments traceId=trace-1 payment declined; $(whoami) | cat /etc/passwd for bob@example.com',
        '2026-01-01T11:31:00.000Z INFO com.acme.web traceId=trace-2 health check',
      ].join('\n'))
    })
    servers.push(server)
    const config = configured({ port: server.port })
    const service = createService(adapter, config)

    const output = await service.query({
      logSourceId: LOG_SOURCE_ID,
      keyword: KEYWORD,
      levels: ['ERROR'],
      logger: 'com.acme.payments',
      traceId: 'trace-1',
      limit: 10,
    }, CONTEXT)

    expect(server.commands).toEqual([`'grep' '-F' '-e' '${KEYWORD}' '/var/log/risk-monitor/app.log'`])
    expect(output.entries).toHaveLength(1)
    expect(output.entries[0]).toMatchObject({
      level: 'ERROR',
      logger: 'com.acme.payments',
      traceId: 'trace-1',
      applicationId: 'app-payments',
      sourceReference: LOG_SOURCE_ID,
    })
    expect(output.entries[0]!.message).toContain('[REDACTED]')
    expect(output.entries[0]!.message).not.toContain('bob@example.com')
    expect(output.truncated).toBe(false)
    expect(output.dataQuality.status).toBe('NORMAL')

    const audits = await adapter.listAuditRecords()
    const queryAudits = audits.filter(record => record.action === 'application_log.query')
    expect(queryAudits).toHaveLength(1)
    expect(queryAudits[0]).toMatchObject({ actorType: 'AGENT', actorId: 'session-ssh-1', resultStatus: 'SUCCESS' })
    expect(queryAudits[0]!.objectRefs).toEqual([{ type: 'log_source', id: LOG_SOURCE_ID }])
    expect(afterStateOf(queryAudits[0])).toMatchObject({ logSourceId: LOG_SOURCE_ID, logSourceType: 'SSH_FILE', truncated: false, matchedLines: 1 })
    expect(audits.every(record => record.action === 'application_log.query')).toBe(true)
    const serialized = JSON.stringify(audits)
    for (const forbidden of [KEYWORD, PASSWORD, HOST, '/var/log', '/etc/passwd', 'bob@example.com']) {
      expect(serialized).not.toContain(forbidden)
    }
    expect(await adapter.listEventsBySource(LOG_SOURCE_ID)).toHaveLength(0)
  })

  it('returns partial results when SSH output is byte-truncated and when rotation or encoding issues appear', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => {
      respond(channel, [
        '2026-01-01T11:30:00.000Z ERROR com.acme.payments traceId=trace-1 payment declined; $(whoami) | cat /etc/passwd',
        '2026-01-01T11:31:00.000Z INFO com.acme.web traceId=trace-2 health check',
        '2026-01-01T11:32:00.000Z INFO com.acme.web traceId=trace-3 more output',
      ].join('\n'))
    })
    servers.push(server)
    const service = createService(adapter, configured({ port: server.port, templateMaxBytes: 140 }))
    const output = await service.query({ logSourceId: LOG_SOURCE_ID, keyword: KEYWORD, limit: 10 }, CONTEXT)
    expect(output.truncated).toBe(true)
    expect(output.nextCursor).toBeNull()
    expect(output.dataQuality.status).toBe('PARTIAL')
    expect(output.dataQuality.reasons).toContain('BYTE_LIMIT')
  })

  it('reports rotation markers and replacement characters as partial', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => {
      respond(channel, [
        '2026-01-01T11:30:00.000Z ERROR com.acme.payments traceId=trace-1 payment declined; $(whoami) | cat /etc/passwd \uFFFD',
        '[risk-monitor:file-rotated]',
        '[risk-monitor:file-truncated]',
      ].join('\n'))
    })
    servers.push(server)
    const service = createService(adapter, configured({ port: server.port }))
    const output = await service.query({ logSourceId: LOG_SOURCE_ID, keyword: KEYWORD }, CONTEXT)
    expect(output.truncated).toBe(true)
    expect(output.dataQuality.status).toBe('PARTIAL')
    expect(output.dataQuality.reasons).toEqual(expect.arrayContaining(['FILE_ROTATED', 'FILE_TRUNCATED', 'ENCODING_REPLACEMENT']))
  })

  it('rejects an SSH server whose host key does not match the pinned fingerprint', async () => {
    const adapter = await openAdapter()
    const server = await startSshServer((_command, channel) => { respond(channel, '') })
    servers.push(server)
    const service = createService(adapter, configured({ port: server.port, fingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }))
    await expectQueryError(() => service.query({ logSourceId: LOG_SOURCE_ID }, CONTEXT), 'AUTHORIZATION_ERROR')
    expect(server.commands).toEqual([])
  })
})
