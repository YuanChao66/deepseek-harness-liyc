import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  businessConfigSchema,
  sourceCheckpointSchema,
  sourceHealthSchema,
  validateBusinessConfig,
} from '../src/index.ts'

function loadSample(): unknown {
  return load(readFileSync(new URL('../config/samples/business-config.yaml', import.meta.url), 'utf8'))
}

describe('business config source checkpoint and health', () => {
  it('parses checkpoint and health state on the sample MySQL source', () => {
    const config = businessConfigSchema.parse(loadSample())
    const source = config.sources[0]
    expect(source?.sourceType).toBe('MYSQL')
    expect(source?.checkpoint).toBeNull()
    expect(source?.health).toEqual({ status: 'UNKNOWN', lastCheckedAt: null })
    expect(validateBusinessConfig(config)).toEqual([])
  })

  it('accepts a persisted watermark checkpoint with a composite primary-key cursor', () => {
    const checkpoint = sourceCheckpointSchema.parse({
      watermarkValue: '2026-01-01T00:05:00Z',
      primaryKeyValue: ['tx-1', 'line-2'],
      updatedAt: '2026-01-01T00:06:00Z',
      lastRunId: 'run-1',
    })
    expect(checkpoint.primaryKeyValue).toEqual(['tx-1', 'line-2'])
    expect(checkpoint.watermarkValue).toBe('2026-01-01T00:05:00Z')
  })

  it('rejects unknown health status and extra checkpoint keys', () => {
    expect(sourceHealthSchema.safeParse({ status: 'BROKEN', lastCheckedAt: null }).success).toBe(false)
    expect(sourceCheckpointSchema.safeParse({ watermarkValue: null, updatedAt: null, arbitrarySql: 'DROP TABLE x' }).success).toBe(false)
  })

  it('rejects a source entry carrying an inline secret or unknown fields', () => {
    const config = businessConfigSchema.parse(loadSample())
    const rawSource = { ...config.sources[0], password: 'plaintext-secret' }
    expect(businessConfigSchema.safeParse({ ...config, sources: [rawSource] }).success).toBe(false)
  })
})
