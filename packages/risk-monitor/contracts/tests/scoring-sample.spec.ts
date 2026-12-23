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

describe('R4 scoring sample', () => {
  it('validates the scoring sample when merged into the business configuration', () => {
    const base = businessConfigSchema.parse(loadYaml('business-config.yaml'))
    const sample = loadYaml('scoring-r4.yaml') as Pick<BusinessConfig, 'scoring'>
    const config: BusinessConfig = { ...base, scoring: sample.scoring }
    expect(validateBusinessConfig(config)).toEqual([])
    expect(config.scoring.multiHitBonus.byRiskType['BR-001']).toBe(12)
    expect(config.scoring.multiHitBonus.byRiskType['APP_LOG_ERROR']).toBe(15)
    expect(config.scoring.severityBands.map(band => band.minScore)).toEqual([0, 20, 40, 60, 80])
  })
})
