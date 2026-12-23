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

describe('R5 evidence sample', () => {
  it('validates the evidence sample when merged into the business configuration', () => {
    const base = businessConfigSchema.parse(loadYaml('business-config.yaml'))
    const sample = loadYaml('evidence-r5.yaml') as Pick<BusinessConfig, 'retention' | 'pii'>
    const config: BusinessConfig = { ...base, retention: sample.retention, pii: sample.pii }
    expect(validateBusinessConfig(config)).toEqual([])
    expect(config.retention.evidenceDays).toBe(365)
    expect(config.pii.classes.map(piiClass => piiClass.redaction)).toEqual(['TOKENIZE', 'MASK'])
    expect(config.pii.classes[1]?.fields).toEqual(['email', 'phone'])
  })
})
