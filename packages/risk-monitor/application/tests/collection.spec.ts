import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import { businessConfigSchema, type QueryTemplateConfig, type SourceConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { planMySqlCollectionQuery, RiskMonitorCollectionError } from '../src/index.ts'

function sampleConfig(): { source: SourceConfig; template: QueryTemplateConfig } {
  const parsed = businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
  const source = parsed.sources[0]
  const template = parsed.queries.templates[0]
  if (!source || !template) throw new Error('sample config is missing source or template')
  return { source, template }
}

function expectCode(run: () => unknown, code: string): void {
  try {
    run()
  } catch (error) {
    expect(error).toBeInstanceOf(RiskMonitorCollectionError)
    expect((error as RiskMonitorCollectionError).code).toBe(code)
    return
  }
  throw new Error(`expected ${code}`)
}

describe('planMySqlCollectionQuery', () => {
  it('builds a whitelist-only parameterized incremental query with composite watermark condition', () => {
    const { source, template } = sampleConfig()
    const plan = planMySqlCollectionQuery({
      source,
      queryTemplate: template,
      mode: 'INCREMENTAL',
      cursor: { watermarkValue: '2026-01-01T00:05:00Z', primaryKeyValues: ['tx-2'] },
    })
    expect(plan.columns).toEqual(source.fieldWhitelist)
    expect(plan.sql).toContain('SELECT `transaction_id`, `customer_id`, `account_id`, `amount`, `currency`, `scale`, `status`, `type`, `created_at`, `updated_at` FROM `transactions`')
    expect(plan.sql).toContain('WHERE (`updated_at` > ? OR (`updated_at` = ? AND `transaction_id` > ?))')
    expect(plan.sql).toContain('ORDER BY `updated_at`, `transaction_id` ASC LIMIT ?')
    expect(plan.sql).not.toContain('2026-01-01')
    expect(plan.params).toEqual(['2026-01-01 00:04:00.000', '2026-01-01 00:04:00.000', 'tx-2', 10001])
  })

  it('uses the configured overlap window and empty primary-key boundary on initial collection', () => {
    const { source, template } = sampleConfig()
    const plan = planMySqlCollectionQuery({
      source,
      queryTemplate: template,
      mode: 'INCREMENTAL',
      cursor: { watermarkValue: '2026-01-01T00:00:00Z', primaryKeyValues: [] },
    })
    expect(plan.params).toEqual(['2025-12-31 23:59:00.000', '2025-12-31 23:59:00.000', '', 10001])
  })

  it('omits the WHERE clause when no cursor is committed', () => {
    const { source, template } = sampleConfig()
    const plan = planMySqlCollectionQuery({ source, queryTemplate: template, mode: 'INCREMENTAL' })
    expect(plan.sql).not.toContain('WHERE')
    expect(plan.params).toEqual([10001])
  })

  it('uses numeric watermark overlap for AUTO_INCREMENT mappings', () => {
    const { source, template } = sampleConfig()
    if (!source.mapping) throw new Error('sample source has no mapping')
    const numericSource: SourceConfig = {
      ...source,
      mapping: { ...source.mapping, watermark: { type: 'AUTO_INCREMENT', column: 'updated_at', initialValue: 100, overlapMs: 5 } },
    }
    const plan = planMySqlCollectionQuery({
      source: numericSource,
      queryTemplate: template,
      mode: 'INCREMENTAL',
      cursor: { watermarkValue: 100, primaryKeyValues: ['tx-9'] },
    })
    expect(plan.params).toEqual([95, 95, 'tx-9', 10001])
  })

  it('builds a reconciliation scan without watermark filtering', () => {
    const { source, template } = sampleConfig()
    const plan = planMySqlCollectionQuery({ source, queryTemplate: template, mode: 'RECONCILE' })
    expect(plan.sql).toBe('SELECT `transaction_id`, `customer_id`, `account_id`, `amount`, `currency`, `scale`, `status`, `type`, `created_at`, `updated_at` FROM `transactions` ORDER BY `transaction_id` ASC LIMIT ?')
    expect(plan.params).toEqual([10001])
  })

  it('rejects a template referencing an unauthorized table', () => {
    const { source, template } = sampleConfig()
    expectCode(() => planMySqlCollectionQuery({
      source,
      queryTemplate: { ...template, template: 'SELECT transaction_id FROM users WHERE created_at >= ?' },
      mode: 'INCREMENTAL',
    }), 'TABLE_NOT_AUTHORIZED')
  })

  it('rejects a template referencing an unauthorized column', () => {
    const { source, template } = sampleConfig()
    expectCode(() => planMySqlCollectionQuery({
      source,
      queryTemplate: { ...template, template: 'SELECT password FROM transactions WHERE created_at >= ?' },
      mode: 'INCREMENTAL',
    }), 'COLUMN_NOT_AUTHORIZED')
  })

  it('rejects arbitrary SQL and injection patterns in the template', () => {
    const { source, template } = sampleConfig()
    for (const text of [
      'SELECT transaction_id FROM transactions; DROP TABLE transactions',
      'SELECT transaction_id FROM transactions -- comment',
      'SELECT transaction_id FROM transactions /* comment */',
      'SELECT transaction_id FROM transactions UNION SELECT password FROM users',
      'DELETE FROM transactions',
    ]) {
      expectCode(() => planMySqlCollectionQuery({
        source,
        queryTemplate: { ...template, template: text },
        mode: 'INCREMENTAL',
      }), 'QUERY_REJECTED')
    }
  })

  it('rejects a source whose watermark column is not in the field whitelist', () => {
    const { source, template } = sampleConfig()
    const narrowed: SourceConfig = { ...source, fieldWhitelist: source.fieldWhitelist.filter(column => column !== 'updated_at') }
    expectCode(() => planMySqlCollectionQuery({ source: narrowed, queryTemplate: template, mode: 'INCREMENTAL' }), 'COLUMN_NOT_AUTHORIZED')
  })

  it('rejects a template authorized for a different source', () => {
    const { source, template } = sampleConfig()
    expectCode(() => planMySqlCollectionQuery({
      source,
      queryTemplate: { ...template, sourceId: 'src-other' },
      mode: 'INCREMENTAL',
    }), 'QUERY_REJECTED')
  })

  it('rejects a source without a mapping or source schema', () => {
    const { source, template } = sampleConfig()
    expectCode(() => planMySqlCollectionQuery({ source: { ...source, mapping: null }, queryTemplate: template, mode: 'INCREMENTAL' }), 'SOURCE_MAPPING_MISSING')
    expectCode(() => planMySqlCollectionQuery({ source: { ...source, sourceSchema: null }, queryTemplate: template, mode: 'INCREMENTAL' }), 'SOURCE_MAPPING_MISSING')
  })
})
