import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { RuntimeConfigAdapter, YamlBusinessConfigAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const samplePath = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const dirs: string[] = []

function validRawConfig(): Record<string, unknown> {
  return {
    enabled: true,
    dataDir: '/tmp/risk-monitor-test/data',
    sqlitePath: '/tmp/risk-monitor-test/data/risk-monitor.sqlite',
    businessConfigPath: '/tmp/risk-monitor-test/business-config.yaml',
    scheduler: { enabled: true },
    admin: {
      authMode: 'OS_ACL',
      commandDir: '/tmp/risk-monitor-test/admin/commands',
      acl: 'risk-monitor-admins',
      allowedCommands: ['CONFIG_RELOAD'],
      signingKeyRef: null,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
    logLevel: 'INFO',
    logging: { maxFileBytes: 1048576, maxFiles: 5 },
  }
}

async function tempBusinessConfig(content: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-config-'))
  dirs.push(dir)
  const path = join(dir, 'business-config.yaml')
  await writeFile(path, content, 'utf8')
  return path
}

afterEach(async () => {
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

describe('RuntimeConfigAdapter', () => {
  it('accepts the documented DSH runtime fields and applies admin timing defaults', async () => {
    const adapter = new RuntimeConfigAdapter()
    const resolved = await adapter.resolve(validRawConfig())
    expect(resolved).toMatchObject({
      enabled: true,
      scheduler: { enabled: true },
      admin: {
        authMode: 'OS_ACL',
        allowedCommands: ['CONFIG_RELOAD'],
        signingKeyRef: null,
        clockSkewSeconds: 300,
        nonceTtlSeconds: 600,
      },
      notification: { agentTarget: { sessionId: 'session-1' } },
      logLevel: 'INFO',
    })
  })

  it('rejects missing required fields with a structured config error', async () => {
    const raw = validRawConfig()
    delete raw.enabled
    const adapter = new RuntimeConfigAdapter()
    await expect(adapter.resolve(raw)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
    await expect(adapter.resolve(raw)).rejects.toThrow(/enabled/u)
  })

  it('rejects business rules, thresholds, formulas, SQL, and schedule windows in DSH config', async () => {
    const adapter = new RuntimeConfigAdapter()
    const topLevel = { ...validRawConfig(), rules: [], thresholds: { high: 60 }, metricFormula: 'x+y', sql: 'SELECT 1', schedule: {} }
    await expect(adapter.resolve(topLevel)).rejects.toThrow(/rules|thresholds|metricFormula|sql|schedule/u)
    const nested = validRawConfig()
    nested.scheduler = { enabled: true, window: '5m', rrule: 'FREQ=MINUTELY;INTERVAL=5' }
    await expect(adapter.resolve(nested)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
    await expect(adapter.resolve(nested)).rejects.toThrow(/scheduler/u)
    const notification = validRawConfig()
    notification.notification = { agentTarget: { sessionId: 'session-1' }, webhook: { url: 'https://example.invalid' } }
    await expect(adapter.resolve(notification)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
  })

  it('rejects invalid enum values and field types', async () => {
    const adapter = new RuntimeConfigAdapter()
    const raw = validRawConfig()
    raw.admin = { ...(raw.admin as Record<string, unknown>), authMode: 'PASSWORD' }
    await expect(adapter.resolve(raw)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
    const second = validRawConfig()
    second.logLevel = 'VERBOSE'
    await expect(adapter.resolve(second)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
    const third = validRawConfig()
    third.scheduler = { enabled: 'yes' }
    await expect(adapter.resolve(third)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
    const fourth = validRawConfig()
    fourth.admin = { ...(fourth.admin as Record<string, unknown>), clockSkewSeconds: 0 }
    await expect(adapter.resolve(fourth)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
  })
})

describe('YamlBusinessConfigAdapter', () => {
  it('loads and validates the W0 sample business configuration', async () => {
    const adapter = new YamlBusinessConfigAdapter(samplePath)
    const config = await adapter.loadAndValidate()
    expect(config.schemaVersion).toBe('1.0')
    expect(config.sources[0]?.sourceId).toBe('src-mysql-tx')
    expect(config.schedule.scheduleId).toBe('sched-5m')
  })

  it('reports an unreadable file as a structured business config error', async () => {
    const adapter = new YamlBusinessConfigAdapter('/tmp/risk-monitor-missing-business-config.yaml')
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'BUSINESS_CONFIG_READ_ERROR' }],
    })
  })

  it('reports YAML parse failures', async () => {
    const path = await tempBusinessConfig('schemaVersion: "1.0"\nqueries: [unclosed')
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'YAML_PARSE_ERROR' }],
    })
  })

  it('reports schema validation failures', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(sample.replace('schemaVersion: "1.0"', 'schemaVersion: 1.0'))
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'SCHEMA_INVALID' }],
    })
  })

  it('rejects unknown fields in business YAML', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(`${sample}\nunknownBusinessField: true\n`)
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'SCHEMA_INVALID' }],
    })
  })

  it('reports broken references during semantic validation', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(sample.replace('      sourceId: src-mysql-tx\n      template:', '      sourceId: src-missing\n      template:'))
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'UNKNOWN_QUERY_SOURCE' }],
    })
  })

  it('rejects a missing required business field', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(sample.replace('schemaVersion: "1.0"\n', ''))
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'SCHEMA_INVALID' }],
    })
  })

  it('rejects a rule AST that references an unknown metric', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(sample.replace('metric: transaction.count', 'metric: transaction.missing'))
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: [{ code: 'UNKNOWN_METRIC_REF' }],
    })
  })

  it('rejects a source mapping that references a column missing from the declared source schema', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(sample.replace('eventTimeColumn: created_at', 'eventTimeColumn: missing_col'))
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: expect.arrayContaining([
        expect.objectContaining({ code: 'SOURCE_COLUMN_MISSING', path: 'sources.src-mysql-tx.mapping.eventTimeColumn' }),
      ]),
    })
  })

  it('rejects a component mapping that omits a required metric', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(
      sample.replace(
        '- { metricKey: QPS, unit: count/s, aggregation: AVG, window: 1m, required: true }',
        '- { metricKey: Other, unit: count/s, aggregation: AVG, window: 1m, required: true }',
      ),
    )
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: expect.arrayContaining([
        expect.objectContaining({ code: 'MISSING_COMPONENT_METRIC', path: 'targets.target-app-1.mapping[0].requiredMetrics.QPS' }),
      ]),
    })
  })

  it('rejects unknown source columns under FAIL drift mode', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(
      sample.replace(
        '- { name: created_at, type: datetime, nullable: false }',
        '- { name: created_at, type: datetime, nullable: false }\n        - { name: extra_col, type: string, nullable: true }',
      ),
    )
    const adapter = new YamlBusinessConfigAdapter(path)
    await expect(adapter.loadAndValidate()).rejects.toMatchObject({
      code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID',
      issues: expect.arrayContaining([
        expect.objectContaining({
          code: 'UNKNOWN_SOURCE_COLUMN',
          path: 'sources.src-mysql-tx.mapping.sourceSchema.columns.extra_col',
        }),
      ]),
    })
  })

  it('accepts unknown source columns within the QUARANTINE limit and keeps them visible', async () => {
    const sample = await readFile(samplePath, 'utf8')
    const path = await tempBusinessConfig(
      sample
        .replace('        mode: FAIL\n        maxUnknownColumns: 0', '        mode: QUARANTINE\n        maxUnknownColumns: 1')
        .replace(
          '- { name: created_at, type: datetime, nullable: false }',
          '- { name: created_at, type: datetime, nullable: false }\n        - { name: extra_col, type: string, nullable: true }',
        ),
    )
    const adapter = new YamlBusinessConfigAdapter(path)
    const config = await adapter.loadAndValidate()
    expect(config.sources[0]?.mapping?.schemaDrift).toEqual({ mode: 'QUARANTINE', maxUnknownColumns: 1 })
    expect(config.sources[0]?.sourceSchema?.columns.map(column => column.name)).toContain('extra_col')
  })
})
