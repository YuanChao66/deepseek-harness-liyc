import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  businessConfigSchema,
  validateBusinessConfig,
  type BusinessConfig,
} from '../src/index.ts'

function loadYaml(name: string): unknown {
  return load(readFileSync(new URL(`../config/samples/${name}`, import.meta.url), 'utf8'))
}

function sampleConfig(): BusinessConfig {
  const base = businessConfigSchema.parse(loadYaml('business-config.yaml'))
  const sample = loadYaml('rules-r3.yaml') as Pick<BusinessConfig, 'operationCatalog' | 'ruleProfiles'>
  return { ...base, operationCatalog: sample.operationCatalog, ruleProfiles: sample.ruleProfiles }
}

describe('R3 rule DSL sample', () => {
  it('validates the rule sample when merged into the business configuration', () => {
    expect(validateBusinessConfig(sampleConfig())).toEqual([])
  })

  it('rejects illegal rules at config load', () => {
    const base = sampleConfig()
    const profile = base.ruleProfiles[0]
    if (profile === undefined) throw new Error('expected a rule profile in the sample')
    const first = profile.rules[0]
    if (first === undefined) throw new Error('expected a rule in the sample')
    const withRules = (rules: BusinessConfig['ruleProfiles'][number]['rules']): BusinessConfig => ({
      ...base,
      ruleProfiles: [{ ...profile, rules }],
    })

    const codesOf = (config: BusinessConfig): string[] => validateBusinessConfig(config).map(issue => issue.code)
    expect(codesOf(withRules([{ ...first, score: 101 }]))).toContain('INVALID_RULE_SCORE')
    expect(codesOf(withRules([{ ...first, priority: -1 }]))).toContain('INVALID_RULE_PRIORITY')
    expect(codesOf(withRules([first, { ...first }]))).toContain('DUPLICATE_RULE_ID')
    expect(codesOf(withRules([{
      ...first,
      when: { kind: 'all', nodes: [{ kind: 'constant', value: 'yes', type: 'NUMBER' }] },
    }]))).toContain('CONSTANT_TYPE_MISMATCH')
    expect(codesOf(withRules([{
      ...first,
      when: { kind: 'threshold', metric: 'transaction.count', op: 'gt', value: 'many' },
    }]))).toContain('THRESHOLD_TYPE_MISMATCH')
    expect(codesOf(withRules([{
      ...first,
      when: { kind: 'interval', eventType: 'API_ACCESS', statistic: 'P95', window: '5m', op: 'gt', value: 1 },
    }]))).toContain('INTERVAL_MISSING_STAGE')
    expect(codesOf(withRules([{
      ...first,
      when: { kind: 'operationFlow', stages: [{ operation: 'op-unknown' }], order: 'ORDERED', window: '5m', violation: 'MISSING_REQUIRED' },
    }]))).toContain('UNKNOWN_OPERATION')
    expect(codesOf(withRules([{
      ...first,
      when: { kind: 'threshold', metric: 'unknown.metric', op: 'gt', value: 1 },
    }]))).toContain('UNKNOWN_METRIC_REF')

    expect(() => businessConfigSchema.parse({
      ...withRules([first]),
      ruleProfiles: [{ ...profile, rules: [{ ...first, when: { kind: 'eval', expression: 'process.exit(1)' } }] }],
    })).toThrow()
    expect(() => businessConfigSchema.parse({
      ...withRules([first]),
      ruleProfiles: [{ ...profile, rules: [{ ...first, severity: 'HIGH' }] }],
    })).toThrow()
  })
})
