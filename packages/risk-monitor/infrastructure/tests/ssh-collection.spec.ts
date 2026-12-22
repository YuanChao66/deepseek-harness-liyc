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
  type CommandTemplateConfig,
  type ComponentMappingManifest,
  type SshEndpointConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  RiskMonitorCollectionError,
  SshCollectionService,
  SshSourceClientError,
  type ClockPort,
  type PersistencePort,
  type SshBoundCommand,
  type SshConnectionSpec,
  type SshExecutionResult,
  type SshOutputParser,
  type SshParseInput,
  type SshSnapshotBindingResolver,
  type SshSourceClientFactory,
  type SystemMetricSampleInput,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const TARGET_ID = 'target-app-1'
const COMPONENT = 'JAVA'
const TEMPLATE_ID = 'tpl-java-metrics'
const CREDENTIAL_REF = 'RISK_MONITOR_SSH_RO'
const SECRET = 'ssh-secret-value'
const SAMPLE_STDOUT = 'CPU=12.5\nHeap=512\nOldGen=128\nGC=4\nThread=32\nQPS=120\nError=0\n'
const SENSITIVE_OUTPUT = 'SENSITIVE-LOG-LINE'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

async function tempDbPath(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c5-'))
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

function endpointOf(config: BusinessConfig): SshEndpointConfig {
  const endpointRef = mappingOf(config).endpointRef
  const endpoint = config.ssh?.endpoints.find(candidate => candidate.endpointRef === endpointRef)
  if (!endpoint) throw new Error('sample endpoint is missing')
  return endpoint
}

function withMapping(config: BusinessConfig, patch: Partial<ComponentMappingManifest>): BusinessConfig {
  return {
    ...config,
    targets: config.targets.map(target => target.targetId === TARGET_ID
      ? { ...target, mapping: (target.mapping ?? []).map(mapping => mapping.component === COMPONENT ? { ...mapping, ...patch } : mapping) }
      : target),
  }
}

function withTemplate(config: BusinessConfig, patch: Partial<CommandTemplateConfig>): BusinessConfig {
  return {
    ...config,
    commandTemplates: config.commandTemplates.map(template =>
      template.commandTemplateId === TEMPLATE_ID ? { ...template, ...patch } : template),
  }
}

function createClock(start: string): ClockPort {
  const base = Date.parse(start)
  let offset = 0
  return { now: () => new Date(base + (offset++) * 1000).toISOString() }
}

interface FakeState {
  readonly specs: SshConnectionSpec[]
  readonly commands: SshBoundCommand[]
  readonly parserLookups: { parserId: string; parserVersion: string }[]
  closes: number
}

type ParserFn = (input: SshParseInput) => readonly SystemMetricSampleInput[]

function defaultParser(input: SshParseInput): readonly SystemMetricSampleInput[] {
  return input.mapping.requiredMetrics.map(metric => ({ metricKey: metric.metricKey, value: '1' }))
}

function okExecution(config: BusinessConfig, overrides: Partial<SshExecutionResult> = {}): SshExecutionResult {
  return {
    stdout: SAMPLE_STDOUT,
    stderr: '',
    truncated: false,
    hostKeyVerified: true,
    matchedHostKeyFingerprint: endpointOf(config).hostKeyFingerprints[0] ?? null,
    attempts: 1,
    elapsedMs: 3,
    ...overrides,
  }
}

let globalIds = 0

function makeService(options: {
  adapter: PersistencePort
  config: BusinessConfig
  execute?: (command: SshBoundCommand, callIndex: number) => SshExecutionResult | Promise<SshExecutionResult>
  parser?: ParserFn | null
  availableParsers?: readonly string[]
  snapshotBindings?: SshSnapshotBindingResolver
  resolveCredential?: (credentialRef: string) => Promise<{ value: string }>
}): { service: SshCollectionService; state: FakeState } {
  const state: FakeState = { specs: [], commands: [], parserLookups: [], closes: 0 }
  const factory: SshSourceClientFactory = {
    async create(spec) {
      state.specs.push(spec)
      return {
        async execute(command) {
          state.commands.push(command)
          const run = options.execute ?? (() => okExecution(options.config))
          return run(command, state.commands.length)
        },
        async close() {
          state.closes += 1
        },
      }
    },
  }
  const parser = options.parser === undefined ? defaultParser : options.parser
  const parserRegistry = {
    get(parserId: string, parserVersion: string): SshOutputParser | undefined {
      state.parserLookups.push({ parserId, parserVersion })
      if (options.availableParsers !== undefined && !options.availableParsers.includes(`${parserId}@${parserVersion}`)) return undefined
      if (parser === null) return undefined
      return { parse: parser }
    },
  }
  const service = new SshCollectionService({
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

describe('C5 SSH collection service', () => {
  it('collects metrics through a predefined template, verifies the host key, ingests events, and audits without secrets or host details', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const { service, state } = makeService({ adapter, config })

    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT })

    expect(result).toMatchObject({
      targetId: TARGET_ID,
      component: COMPONENT,
      mappingId: mappingOf(config).mappingId,
      sourceId: 'endpoint-ref/ssh-app-1',
      status: 'SUCCEEDED',
      truncated: false,
      reasons: [],
      commandTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      parserId: 'parser-java',
      parserVersion: '1',
      hostKeyVerified: true,
      matchedHostKeyFingerprint: endpointOf(config).hostKeyFingerprints[0],
      attempts: 1,
      samplesParsed: 7,
      eventsStored: 7,
      eventsDuplicate: 0,
      eventsQuarantined: 0,
      eventsRejected: 0,
      eventsDropped: 0,
    })
    expect(result.errorCode).toBeUndefined()
    expect(state.specs).toHaveLength(1)
    expect(state.specs[0]).toMatchObject({
      endpointRef: 'endpoint-ref/ssh-app-1',
      host: '127.0.0.1',
      port: 22,
      username: 'risk-monitor',
      hostKeyFingerprints: endpointOf(config).hostKeyFingerprints,
      credentialRef: CREDENTIAL_REF,
      credentialValue: SECRET,
      connectTimeoutMs: 5000,
      maxConcurrentConnections: 4,
      maxAttempts: 2,
      retryBackoffMs: 200,
    })
    expect(state.commands).toEqual([{
      commandTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      argv: ['cat', '/opt/risk-monitor/metrics/java.json'],
      timeoutMs: 5000,
      maxBytes: 65536,
    }])
    expect(state.parserLookups).toEqual([{ parserId: 'parser-java', parserVersion: '1' }])
    expect(state.closes).toBe(1)
    const events = await adapter.listEventsBySource('endpoint-ref/ssh-app-1')
    expect(events).toHaveLength(7)
    for (const event of events) expect(event.sourceVersion).toContain('parser-java@1')

    const audits = await auditRecords(adapter)
    expect(audits.map(record => record.action)).toEqual(expect.arrayContaining(['collection.started', 'collection.completed', 'collection.target.health']))
    const started = audits.find(record => record.action === 'collection.started')
    expect(afterStateOf(started)).toMatchObject({
      targetId: TARGET_ID,
      component: COMPONENT,
      collectionMode: 'SSH',
      commandTemplateId: TEMPLATE_ID,
      templateVersion: '1',
      parserId: 'parser-java',
      parserVersion: '1',
      timeoutMs: 5000,
      maxBytes: 65536,
    })
    const serialized = JSON.stringify(audits)
    expect(serialized).not.toContain(SECRET)
    expect(serialized).not.toContain(CREDENTIAL_REF)
    expect(serialized).not.toContain('127.0.0.1')
    expect(serialized).not.toContain('/opt/risk-monitor/metrics/java.json')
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
    })
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toHaveLength(0)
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
    const config = withMapping(sampleConfig(), { failureMapping: { ...mappingOf(sampleConfig()).failureMapping, parseFailed: 'TASK_ERROR' } })
    const { service } = makeService({ adapter, config, parser: () => { throw new Error('bad') } })
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'PARSE_FAILED')
    const audits = await auditRecords(adapter)
    expect(audits.some(record => record.action === 'collection.failed' && record.resultStatus === 'FAILED')).toBe(true)
    const health = audits.find(record => record.action === 'collection.target.health')
    expect(afterStateOf(health).status).toBe('UNHEALTHY')
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toHaveLength(0)
  })

  it('returns PARTIAL when output is truncated or exceeds maxBytes and never parses partial output', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const truncated = makeService({
      adapter,
      config,
      execute: () => okExecution(config, { truncated: true, stdout: SAMPLE_STDOUT.slice(0, 10) }),
    })
    const result = await truncated.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(result).toMatchObject({
      status: 'PARTIAL',
      truncated: true,
      reasons: ['BYTE_LIMIT'],
      errorCode: 'BYTE_LIMIT',
      samplesParsed: 0,
      eventsStored: 0,
      hostKeyVerified: true,
    })
    expect(truncated.state.parserLookups).toHaveLength(0)
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toHaveLength(0)
    const completed = (await auditRecords(adapter)).find(record => record.action === 'collection.completed')
    expect(completed?.resultStatus).toBe('SUCCESS')
    expect(afterStateOf(completed)).toMatchObject({ status: 'PARTIAL', resultStatus: 'PARTIAL', truncated: true, reasons: ['BYTE_LIMIT'] })

    const oversized = makeService({
      adapter,
      config,
      execute: () => okExecution(config, { stdout: 'x'.repeat(65537) }),
    })
    const oversizedResult = await oversized.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(oversizedResult).toMatchObject({ status: 'PARTIAL', truncated: true, reasons: ['BYTE_LIMIT'] })

    const taskErrorConfig = withMapping(sampleConfig(), { failureMapping: { ...mappingOf(sampleConfig()).failureMapping, outputLimit: 'TASK_ERROR' } })
    const taskError = makeService({
      adapter,
      config: taskErrorConfig,
      execute: () => okExecution(taskErrorConfig, { truncated: true }),
    })
    await expectCollectionError(() => taskError.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'BYTE_LIMIT')
  })

  it('routes timeouts and connection failures through failureMapping', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const timedOut = makeService({
      adapter,
      config,
      execute: () => { throw new SshSourceClientError('TIMEOUT', 'SSH command timed out') },
    })
    await expectCollectionError(() => timedOut.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'QUERY_TIMEOUT')
    let audits = await auditRecords(adapter)
    expect(audits.some(record => record.action === 'collection.failed' && record.resultStatus === 'FAILED')).toBe(true)

    const timeoutQualityConfig = withMapping(sampleConfig(), { failureMapping: { ...mappingOf(sampleConfig()).failureMapping, timeout: 'DATA_QUALITY' } })
    const timeoutQuality = makeService({
      adapter,
      config: timeoutQualityConfig,
      execute: () => { throw new SshSourceClientError('TIMEOUT', 'SSH command timed out') },
    })
    const partial = await timeoutQuality.service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(partial).toMatchObject({ status: 'PARTIAL', truncated: false, reasons: ['QUERY_TIMEOUT'], errorCode: 'QUERY_TIMEOUT' })

    const connectFailed = makeService({
      adapter,
      config,
      execute: () => { throw new SshSourceClientError('CONNECT_FAILED', 'SSH connection failed') },
    })
    await expectCollectionError(() => connectFailed.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'DATA_SOURCE_UNAVAILABLE')
    audits = await auditRecords(adapter)
    const health = audits.filter(record => record.action === 'collection.target.health').at(-1)
    expect(afterStateOf(health).status).toBe('UNHEALTHY')
  })

  it('rejects unverified or mismatched host keys without exposing connection details', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const unverified = makeService({
      adapter,
      config,
      execute: () => okExecution(config, { hostKeyVerified: false }),
    })
    await expectCollectionError(() => unverified.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'HOST_KEY_MISMATCH')
    const mismatched = makeService({
      adapter,
      config,
      execute: () => okExecution(config, { matchedHostKeyFingerprint: 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' }),
    })
    await expectCollectionError(() => mismatched.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'HOST_KEY_MISMATCH')
    const thrown = makeService({
      adapter,
      config,
      execute: () => { throw new SshSourceClientError('HOST_KEY_MISMATCH', 'SSH host key does not match pinned fingerprints') },
    })
    await expectCollectionError(() => thrown.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'HOST_KEY_MISMATCH')
    expect(await adapter.listEventsBySource('endpoint-ref/ssh-app-1')).toHaveLength(0)
    const serialized = JSON.stringify(await auditRecords(adapter))
    expect(serialized).not.toContain(SECRET)
    expect(serialized).not.toContain('127.0.0.1')
    expect(serialized).not.toContain('/opt/risk-monitor/metrics/java.json')
  })

  it('pins template version and command to the configuration snapshot instead of the current config', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const oldConfig = withTemplate(sampleConfig(), {
      version: '1',
      command: ['cat', '/opt/risk-monitor/metrics/java.json'],
    })
    const newConfig = withTemplate(sampleConfig(), {
      version: '2',
      command: ['head', '-n', '5', '/opt/risk-monitor/metrics/java-v2.json'],
    })
    const { service, state } = makeService({
      adapter,
      config: newConfig,
      snapshotBindings: { resolveBinding: async id => ({ config: id === 'snap-old' ? oldConfig : newConfig }) },
    })

    const oldResult = await service.collect({ targetId: TARGET_ID, component: COMPONENT, configSnapshotId: 'snap-old' })
    expect(oldResult.templateVersion).toBe('1')
    expect(state.commands[0]).toMatchObject({
      templateVersion: '1',
      argv: ['cat', '/opt/risk-monitor/metrics/java.json'],
    })
    const started = (await auditRecords(adapter)).find(record => record.action === 'collection.started')
    expect(afterStateOf(started)).toMatchObject({ templateVersion: '1' })
    expect(started?.configSnapshotId).toBe('snap-old')

    const newResult = await service.collect({ targetId: TARGET_ID, component: COMPONENT, configSnapshotId: 'snap-new' })
    expect(newResult.templateVersion).toBe('2')
    expect(state.commands[1]).toMatchObject({
      templateVersion: '2',
      argv: ['head', '-n', '5', '/opt/risk-monitor/metrics/java-v2.json'],
    })
    const currentResult = await service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(currentResult.templateVersion).toBe('2')
  })

  it('rejects a mapping whose source reference pins a different template version', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = withMapping(sampleConfig(), {
      sourceReference: { type: 'SSH_TEMPLATE', id: TEMPLATE_ID, version: '9' },
    })
    const { service, state } = makeService({ adapter, config })
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'MAPPING_INVALID')
    expect(state.specs).toHaveLength(0)
    const audits = await auditRecords(adapter)
    expect(audits.some(record => record.action === 'collection.failed' && record.resultStatus === 'FAILED')).toBe(true)
  })

  it('resolves credentials fresh on each run so rotation takes effect on the next collection', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const values = ['old-secret-value', 'new-secret-value']
    let index = 0
    const { service, state } = makeService({
      adapter,
      config,
      resolveCredential: async () => ({ value: values[index++] ?? 'unused' }),
    })
    await service.collect({ targetId: TARGET_ID, component: COMPONENT })
    await service.collect({ targetId: TARGET_ID, component: COMPONENT })
    expect(state.specs.map(spec => spec.credentialValue)).toEqual(['old-secret-value', 'new-secret-value'])
    const serialized = JSON.stringify(await auditRecords(adapter))
    expect(serialized).not.toContain('old-secret-value')
    expect(serialized).not.toContain('new-secret-value')

    const unavailable = makeService({
      adapter,
      config,
      resolveCredential: async () => { throw new Error('vault failure for secret-xyz') },
    })
    const error = await expectCollectionError(() => unavailable.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'CREDENTIAL_UNAVAILABLE')
    expect(error.message).not.toContain('secret-xyz')
    expect(unavailable.state.specs).toHaveLength(0)
    expect(JSON.stringify(await auditRecords(adapter))).not.toContain('secret-xyz')
  })

  it('binds declared parameters through the service and rejects injection values before connecting', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = withTemplate(sampleConfig(), {
      command: ['head', '-n', '{lines}', '/opt/risk-monitor/metrics/java.json'],
      params: [{ name: 'lines', type: 'INTEGER', required: true, maxLength: 4 }],
    })
    const { service, state } = makeService({ adapter, config })
    const result = await service.collect({ targetId: TARGET_ID, component: COMPONENT, params: { lines: '10' } })
    expect(result.status).toBe('SUCCEEDED')
    expect(state.commands[0]?.argv).toEqual(['head', '-n', '10', '/opt/risk-monitor/metrics/java.json'])

    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: COMPONENT, params: { lines: '10;id' } }), 'QUERY_REJECTED')
    expect(state.specs).toHaveLength(1)
  })

  it('rejects unknown, disabled, and non-SSH targets', async () => {
    const adapter = createAdapter(await tempDbPath())
    await adapter.openAndMigrate()
    const config = sampleConfig()
    const { service } = makeService({ adapter, config })
    await expectCollectionError(() => service.collect({ targetId: 'target-missing', component: COMPONENT }), 'TARGET_NOT_FOUND')
    await expectCollectionError(() => service.collect({ targetId: TARGET_ID, component: 'TOMCAT' }), 'TARGET_NOT_SSH')
    const disabledConfig: BusinessConfig = {
      ...config,
      targets: config.targets.map(target => target.targetId === TARGET_ID ? { ...target, enabled: false } : target),
    }
    const disabled = makeService({ adapter, config: disabledConfig })
    await expectCollectionError(() => disabled.service.collect({ targetId: TARGET_ID, component: COMPONENT }), 'TARGET_DISABLED')
  })
})
