import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  businessConfigSchema,
  metricProfileConfigSchema,
  validateBusinessConfig,
  type BusinessConfig,
} from '../src/index.ts'

function loadYaml(name: string): unknown {
  return load(readFileSync(new URL(`../config/samples/${name}`, import.meta.url), 'utf8'))
}

describe('R1 metric profile sample', () => {
  it('validates the metric profile sample on its own', () => {
    const sample = loadYaml('metric-profiles-r1.yaml') as { metricProfiles: unknown[] }
    const profiles = sample.metricProfiles.map(profile => metricProfileConfigSchema.parse(profile))
    expect(profiles[0]?.metrics.map(metric => metric.metricKey)).toEqual([
      'transaction.count',
      'transaction.amount.sum',
      'transaction.rate',
      'transaction.amount.avg',
    ])
  })

  it('validates the metric profile sample when merged into the business configuration', () => {
    const base = businessConfigSchema.parse(loadYaml('business-config.yaml'))
    const sample = loadYaml('metric-profiles-r1.yaml') as { metricProfiles: BusinessConfig['metricProfiles'] }
    const config: BusinessConfig = { ...base, metricProfiles: sample.metricProfiles }
    expect(validateBusinessConfig(config)).toEqual([])
  })

  it('rejects arbitrary code in a derived formula', () => {
    const base = businessConfigSchema.parse(loadYaml('business-config.yaml'))
    const sample = loadYaml('metric-profiles-r1.yaml') as { metricProfiles: BusinessConfig['metricProfiles'] }
    const profile = sample.metricProfiles[0]
    if (profile === undefined) throw new Error('expected a metric profile in the sample')
    const [derived] = profile.metrics.filter(metric => metric.metricKey === 'transaction.amount.avg')
    if (derived === undefined) throw new Error('expected a derived metric in the sample')
    const poisoned: BusinessConfig = {
      ...base,
      metricProfiles: [
        {
          ...profile,
          metrics: profile.metrics.map(metric => (metric.metricKey === derived.metricKey ? { ...metric, formulaRef: 'process.exit(1)' } : metric)),
        },
      ],
    }
    expect(validateBusinessConfig(poisoned).map(issue => issue.code)).toContain('INVALID_METRIC_FORMULA')
  })
})

describe('R2 baseline sample', () => {
  it('validates the baseline sample when merged into the business configuration', () => {
    const base = businessConfigSchema.parse(loadYaml('business-config.yaml'))
    const sample = loadYaml('baseline-r2.yaml') as { metricProfiles: BusinessConfig['metricProfiles'] }
    const config: BusinessConfig = { ...base, metricProfiles: sample.metricProfiles }
    expect(validateBusinessConfig(config)).toEqual([])
    const first = sample.metricProfiles[0]?.metrics[0]
    expect(first?.baseline).toEqual({
      type: 'HISTORICAL_MEAN',
      window: '7d',
      minSamples: 30,
      freezePolicy: 'FREEZE_ON_ACTIVE_RISK',
      exclusionPolicy: 'EXCLUDE_FLAGGED_ABNORMAL',
    })
  })

  it('rejects unknown freeze and exclusion policies', () => {
    expect(() => metricProfileConfigSchema.parse({
      metricProfileId: 'mp-invalid',
      metrics: [{
        metricKey: 'transaction.count',
        version: '1',
        type: 'COUNTER',
        unit: 'count',
        precision: 0,
        aggregation: 'COUNT',
        formulaRef: null,
        inputRefs: [],
        status: 'ACTIVE',
        baseline: {
          type: 'HISTORICAL_MEAN',
          window: '7d',
          minSamples: 1,
          freezePolicy: 'ALWAYS',
          exclusionPolicy: 'EXCLUDE_FLAGGED_ABNORMAL',
        },
      }],
    })).toThrow()
    expect(() => metricProfileConfigSchema.parse({
      metricProfileId: 'mp-invalid',
      metrics: [{
        metricKey: 'transaction.count',
        version: '1',
        type: 'COUNTER',
        unit: 'count',
        precision: 0,
        aggregation: 'COUNT',
        formulaRef: null,
        inputRefs: [],
        status: 'ACTIVE',
        baseline: {
          type: 'HISTORICAL_MEAN',
          window: '7d',
          minSamples: 1,
          freezePolicy: 'FREEZE_ON_ACTIVE_RISK',
          exclusionPolicy: 'DROP_EVERYTHING',
        },
      }],
    })).toThrow()
  })
})
