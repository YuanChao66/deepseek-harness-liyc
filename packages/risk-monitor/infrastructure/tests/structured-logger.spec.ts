import { afterEach, describe, expect, it } from 'vitest'
import { existsSync, readdirSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { DshLoggingConfig, DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { PiiVaultAdapter, StructuredJsonlLoggerAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { RecordingLogger, makeTestBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'

const dirs: string[] = []

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-log-'))
  dirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function makeLogger(dataDir: string, level: DshRuntimeConfig['logLevel'], rotation: DshLoggingConfig, mirror?: RecordingLogger): { logger: StructuredJsonlLoggerAdapter; filePath: string; vault: PiiVaultAdapter } {
  const filePath = join(dataDir, 'logs', 'risk-monitor.jsonl')
  const vault = new PiiVaultAdapter({
    dataDir: () => dataDir,
    config: () => makeTestBusinessConfig(),
    clock: { now: () => '2026-01-01T00:00:00.000Z' },
  })
  const logger = new StructuredJsonlLoggerAdapter({
    filePath: () => filePath,
    level: () => level,
    rotation: () => rotation,
    redactor: () => vault,
    ...(mirror === undefined ? {} : { mirror }),
  })
  return { logger, filePath, vault }
}

describe('StructuredJsonlLoggerAdapter', () => {
  it('writes JSONL records with correlation fields and redacts message and metadata', async () => {
    const dataDir = await tempDir()
    const mirror = new RecordingLogger()
    const { logger, filePath } = makeLogger(dataDir, 'INFO', { maxFileBytes: 1_048_576, maxFiles: 5 }, mirror)
    logger.info('tool call for alice@example.com', {
      traceId: 'trace-1',
      correlationId: 'request-1',
      taskId: 'task-1',
      cycleId: 'cycle-1',
      configSnapshotId: 'cfg-1',
      password: 'super-secret',
      customerId: 'customer-12345',
      note: 'Bearer abcdefgh12345678',
      level: 'FATAL',
      message: 'forged',
    })
    const content = await readFile(filePath, 'utf8')
    const lines = content.trim().split('\n')
    expect(lines).toHaveLength(1)
    const record = JSON.parse(lines[0] ?? '{}') as Record<string, unknown>
    expect(record).toMatchObject({
      level: 'INFO',
      message: 'tool call for [REDACTED]',
      traceId: 'trace-1',
      correlationId: 'request-1',
      taskId: 'task-1',
      cycleId: 'cycle-1',
      configSnapshotId: 'cfg-1',
      password: '[REDACTED]',
      note: '[REDACTED]',
    })
    expect(typeof record.timestamp).toBe('string')
    expect(record.customerId).toMatch(/^pii_[0-9a-f]{32}$/u)
    expect(content).not.toContain('alice@example.com')
    expect(content).not.toContain('super-secret')
    expect(content).not.toContain('customer-12345')
    expect(content).not.toContain('abcdefgh12345678')
    expect(mirror.entries).toHaveLength(1)
    expect(JSON.stringify(mirror.entries[0])).not.toContain('alice@example.com')
    expect(JSON.stringify(mirror.entries[0])).not.toContain('super-secret')
  })

  it('filters records below the configured log level', async () => {
    const dataDir = await tempDir()
    const { logger, filePath } = makeLogger(dataDir, 'WARN', { maxFileBytes: 1_048_576, maxFiles: 5 })
    logger.debug('debug message')
    logger.info('info message')
    logger.warn('warn message')
    logger.error('error message')
    const lines = (await readFile(filePath, 'utf8')).trim().split('\n')
    expect(lines).toHaveLength(2)
    expect(lines.map(line => (JSON.parse(line) as Record<string, unknown>).message)).toEqual(['warn message', 'error message'])
  })

  it('rotates files by size and enforces the configured file quota', async () => {
    const dataDir = await tempDir()
    const rotation = { maxFileBytes: 320, maxFiles: 2 }
    const { logger, filePath } = makeLogger(dataDir, 'INFO', rotation)
    for (let index = 0; index < 8; index += 1) {
      logger.info(`rotation record ${index}`, { traceId: `trace-${index}`, correlationId: 'request-1' })
    }
    const files = readdirSync(join(dataDir, 'logs')).sort()
    expect(files).toEqual(['risk-monitor.jsonl', 'risk-monitor.jsonl.1'])
    for (const file of files) {
      const content = await readFile(join(dataDir, 'logs', file), 'utf8')
      for (const line of content.trim().split('\n')) {
        expect(() => { JSON.parse(line) }).not.toThrow()
      }
      expect(Buffer.byteLength(content, 'utf8')).toBeLessThanOrEqual(rotation.maxFileBytes)
    }
    expect(existsSync(filePath)).toBe(true)
    expect(existsSync(`${filePath}.2`)).toBe(false)
  })

  it('keeps a single active file when maxFiles is one', async () => {
    const dataDir = await tempDir()
    const rotation = { maxFileBytes: 220, maxFiles: 1 }
    const { logger, filePath } = makeLogger(dataDir, 'INFO', rotation)
    for (let index = 0; index < 6; index += 1) {
      logger.info(`single file record ${index}`, { traceId: `trace-${index}` })
    }
    const files = readdirSync(join(dataDir, 'logs')).sort()
    expect(files).toEqual(['risk-monitor.jsonl'])
    const content = await readFile(filePath, 'utf8')
    expect(Buffer.byteLength(content, 'utf8')).toBeLessThanOrEqual(rotation.maxFileBytes)
    expect(content).toContain('single file record 5')
    expect(content).not.toContain('single file record 0')
  })
})
