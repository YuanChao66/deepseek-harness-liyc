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
  const sample = loadYaml('rule-evaluation-r6.yaml') as Pick<BusinessConfig, 'ruleProfiles' | 'scoring'>
  return { ...base, ruleProfiles: sample.ruleProfiles, scoring: sample.scoring }
}

describe('R6 rule-evaluation sample', () => {
  it('validates the evaluation sample when merged into the business configuration', () => {
    const config = sampleConfig()
    expect(validateBusinessConfig(config)).toEqual([])
    expect(config.ruleProfiles.map(profile => profile.status)).toEqual(['ACTIVE', 'RETIRED'])
    expect(config.ruleProfiles[0]?.effectiveFrom).toBe('2026-01-01T00:00:00Z')
    expect(config.ruleProfiles[0]?.effectiveTo).toBe('2027-01-01T00:00:00Z')
    expect(config.scoring.multiHitBonus.byRiskType).toEqual({ 'BR-001': 10, 'BR-002': 10 })
  })

  it('rejects an illegal rule inside the sample rule profile', () => {
    const base = sampleConfig()
    const profile = base.ruleProfiles[0]
    if (profile === undefined) throw new Error('expected a rule profile in the sample')
    const first = profile.rules[0]
    if (first === undefined) throw new Error('expected a rule in the sample')
    const config: BusinessConfig = {
      ...base,
      ruleProfiles: [{ ...profile, rules: [{ ...first, score: 101 }] }],
    }
    expect(validateBusinessConfig(config).map(issue => issue.code)).toContain('INVALID_RULE_SCORE')
  })
})
