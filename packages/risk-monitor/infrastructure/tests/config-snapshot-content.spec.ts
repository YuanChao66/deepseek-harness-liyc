import { createHash } from 'node:crypto'
import { afterEach, describe, expect, it } from 'vitest'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { FileConfigSnapshotContentAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { makeTestBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'

const dirs: string[] = []

async function tempDataDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-snapshot-'))
  dirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

describe('FileConfigSnapshotContentAdapter', () => {
  it('writes and revalidates immutable snapshot content', async () => {
    const dataDir = await tempDataDir()
    const adapter = new FileConfigSnapshotContentAdapter(dataDir)
    const config = makeTestBusinessConfig()
    await adapter.write('config-1', config)
    const loaded = await adapter.read('config-1')
    expect(loaded).toEqual(config)
    const files = await readdir(join(dataDir, 'config-snapshots'))
    expect(files).toEqual([`${createHash('sha256').update('config-1').digest('hex')}.json`])
  })

  it('is idempotent for the same snapshot id and content', async () => {
    const dataDir = await tempDataDir()
    const adapter = new FileConfigSnapshotContentAdapter(dataDir)
    const config = makeTestBusinessConfig()
    await adapter.write('config-1', config)
    await adapter.write('config-1', structuredClone(config))
    expect(await adapter.read('config-1')).toEqual(config)
  })

  it('rejects different content for an existing snapshot id', async () => {
    const dataDir = await tempDataDir()
    const adapter = new FileConfigSnapshotContentAdapter(dataDir)
    const config = makeTestBusinessConfig()
    await adapter.write('config-1', config)
    const changed = structuredClone(config)
    changed.sources[0]!.credentialRef = 'RISK_MONITOR_MYSQL_RO_V2'
    await expect(adapter.write('config-1', changed)).rejects.toMatchObject({
      code: 'RISK_MONITOR_CONFIG_SNAPSHOT_CONFLICT',
    })
    expect(await adapter.read('config-1')).toEqual(config)
  })

  it('reports missing snapshot content as NOT_FOUND', async () => {
    const dataDir = await tempDataDir()
    const adapter = new FileConfigSnapshotContentAdapter(dataDir)
    await expect(adapter.read('config-missing')).rejects.toMatchObject({ code: 'NOT_FOUND' })
  })

  it('rejects corrupted or schema-invalid stored content on read', async () => {
    const dataDir = await tempDataDir()
    const adapter = new FileConfigSnapshotContentAdapter(dataDir)
    await adapter.write('config-1', makeTestBusinessConfig())
    const file = join(dataDir, 'config-snapshots', `${createHash('sha256').update('config-1').digest('hex')}.json`)
    await writeFile(file, '{"schemaVersion":"1.0"}', 'utf8')
    const invalidContent = await adapter.read('config-1').catch((error: unknown) => error)
    expect(invalidContent).toMatchObject({ code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID' })
    expect((invalidContent as { issues?: { code?: string }[] }).issues?.map(issue => issue.code)).toContain('SCHEMA_INVALID')
    await writeFile(file, 'not json', 'utf8')
    const corruptedContent = await adapter.read('config-1').catch((error: unknown) => error)
    expect(corruptedContent).toMatchObject({ code: 'RISK_MONITOR_BUSINESS_CONFIG_INVALID' })
    expect((corruptedContent as { issues?: { code?: string }[] }).issues?.map(issue => issue.code)).toContain('SCHEMA_INVALID')
  })

  it('stores only credential references, never plaintext secrets', async () => {
    const dataDir = await tempDataDir()
    const adapter = new FileConfigSnapshotContentAdapter(dataDir)
    await adapter.write('config-1', makeTestBusinessConfig())
    const file = join(dataDir, 'config-snapshots', `${createHash('sha256').update('config-1').digest('hex')}.json`)
    const raw = await readFile(file, 'utf8')
    expect(raw).toContain('RISK_MONITOR_MYSQL_RO')
    expect(raw).not.toMatch(/password|passwd|secret|apiKey|privateKey/iu)
  })
})
