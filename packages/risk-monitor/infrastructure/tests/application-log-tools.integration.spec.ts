import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { load } from 'js-yaml'
import { afterEach, describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { businessConfigSchema, type BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { CollectApplicationLogsUseCase, type ToolUseCasePort } from '@deepseek-ai/dsh-risk-monitor-application'
import { SqlitePersistenceAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const dirs: string[] = []
const adapters: SqlitePersistenceAdapter[] = []

afterEach(async () => {
  for (const adapter of adapters.splice(0)) await adapter.close()
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function sampleConfig(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

async function openAdapter(): Promise<SqlitePersistenceAdapter> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c8-tools-'))
  dirs.push(dir)
  const adapter = new SqlitePersistenceAdapter(join(dir, 'data', 'risk-monitor.sqlite'), () => '2026-01-01T00:00:20Z')
  adapters.push(adapter)
  await adapter.openAndMigrate()
  return adapter
}

const fallback: ToolUseCasePort = { execute: async () => ({ output: {} }) }

function createUseCase(
  adapter: SqlitePersistenceAdapter,
  config: BusinessConfig,
  options: { snapshotId?: string | null; persistence?: boolean } = {},
) {
  let sequence = 0
  const snapshotId = options.snapshotId === undefined ? 'snapshot-1' : options.snapshotId
  const useCase = new CollectApplicationLogsUseCase({
    getPersistence: () => options.persistence === false ? null : adapter,
    loadConfig: async () => config,
    getConfigSnapshotId: () => snapshotId,
    clock: { now: () => '2026-01-01T12:00:00.000Z' },
    idGenerator: { nextId: prefix => `${prefix}-${++sequence}` },
    fallback,
  })
  return useCase
}

function context(input: Record<string, unknown>) {
  return { requestId: 'req-1', toolName: 'collect_application_logs' as const, sessionId: 'session-1', input }
}

interface AcceptedTaskOutput {
  taskId: string
  status: string
  reused: boolean
  idempotencyKeyHash: string
  configSnapshotId: string
  acceptedAt: string
}

function acceptedTaskOutput(output: Record<string, unknown>): AcceptedTaskOutput {
  const { taskId, status, reused, idempotencyKeyHash, configSnapshotId, acceptedAt } = output
  if (typeof taskId !== 'string'
    || typeof status !== 'string'
    || typeof reused !== 'boolean'
    || typeof idempotencyKeyHash !== 'string'
    || typeof configSnapshotId !== 'string'
    || typeof acceptedAt !== 'string') {
    throw new Error('expected AcceptedTaskOutput')
  }
  return { taskId, status, reused, idempotencyKeyHash, configSnapshotId, acceptedAt }
}

async function expectError(run: () => Promise<unknown>, code: string): Promise<HarnessError> {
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

describe('CollectApplicationLogsUseCase', () => {
  it('enqueues an idempotent MySQL log collection task without querying the source or writing checkpoints', async () => {
    const adapter = await openAdapter()
    const config = sampleConfig()
    const useCase = createUseCase(adapter, config)
    const first = await useCase.execute(context({ logSourceId: 'src-mysql-app-log', mode: 'WINDOW' }))
    const second = await useCase.execute(context({ logSourceId: 'src-mysql-app-log', mode: 'WINDOW' }))
    const firstOutput = acceptedTaskOutput(first.output)
    const secondOutput = acceptedTaskOutput(second.output)
    expect(first.objectRefs).toEqual([{ type: 'log_source', id: 'src-mysql-app-log' }])
    expect(firstOutput).toMatchObject({
      status: 'QUEUED',
      reused: false,
      configSnapshotId: 'snapshot-1',
      acceptedAt: '2026-01-01T12:00:00.000Z',
    })
    expect(secondOutput.taskId).toBe(firstOutput.taskId)
    expect(secondOutput.reused).toBe(true)
    expect(secondOutput.idempotencyKeyHash).toBe(firstOutput.idempotencyKeyHash)
    const task = await adapter.getTask(firstOutput.taskId)
    expect(task).toMatchObject({
      taskType: 'COLLECTION',
      sourceId: 'src-mysql-app-log',
      mode: 'WINDOW',
      window: { start: '2026-01-01T11:55:00.000Z', end: '2026-01-01T12:00:00.000Z' },
    })
    expect(await adapter.listEventsBySource('src-mysql-app-log')).toHaveLength(0)
    const audits = await adapter.listAuditRecords()
    expect(audits.some(record => record.action === 'collection.checkpoint.advanced')).toBe(false)
    expect(audits.some(record => record.action === 'application_log.query')).toBe(false)
  })

  it('accepts an explicit BACKFILL range as a distinct task', async () => {
    const adapter = await openAdapter()
    const useCase = createUseCase(adapter, sampleConfig())
    const range = { start: '2026-01-01T10:00:00.000Z', end: '2026-01-01T11:00:00.000Z' }
    const result = await useCase.execute(context({ logSourceId: 'src-mysql-app-log', mode: 'BACKFILL', range }))
    const output = result.output as { taskId: string; reused: boolean }
    expect(output.reused).toBe(false)
    const task = await adapter.getTask(output.taskId)
    expect(task).toMatchObject({ mode: 'BACKFILL', window: range })
  })

  it('rejects SSH_FILE log sources from the collection pipeline', async () => {
    const adapter = await openAdapter()
    const useCase = createUseCase(adapter, sampleConfig())
    const error = await expectError(() => useCase.execute(context({ logSourceId: 'log-ssh-app-1', mode: 'WINDOW' })), 'VALIDATION_ERROR')
    expect(error.message).toContain('query-only')
    const audits = await adapter.listAuditRecords()
    expect(audits.some(record => record.action === 'task.created')).toBe(false)
  })

  it('rejects unknown, disabled, missing-persistence, and missing-snapshot states', async () => {
    const adapter = await openAdapter()
    const config = sampleConfig()
    config.logSources[0]!.enabled = false
    const useCase = createUseCase(adapter, config)
    await expectError(() => useCase.execute(context({ logSourceId: 'missing', mode: 'WINDOW' })), 'NOT_FOUND')
    await expectError(() => useCase.execute(context({ logSourceId: 'src-mysql-app-log', mode: 'WINDOW' })), 'VALIDATION_ERROR')
    config.logSources[0]!.enabled = true
    await expectError(() => createUseCase(adapter, config, { persistence: false }).execute(context({ logSourceId: 'src-mysql-app-log', mode: 'WINDOW' })), 'PERSISTENCE_ERROR')
    await expectError(() => createUseCase(adapter, config, { snapshotId: null }).execute(context({ logSourceId: 'src-mysql-app-log', mode: 'WINDOW' })), 'PLUGIN_NOT_READY')
  })

  it('delegates other tools to the fallback use case', async () => {
    const adapter = await openAdapter()
    const useCase = createUseCase(adapter, sampleConfig())
    const result = await useCase.execute({ ...context({}), toolName: 'query_task_status', input: {} })
    expect(result.output).toEqual({})
  })
})
