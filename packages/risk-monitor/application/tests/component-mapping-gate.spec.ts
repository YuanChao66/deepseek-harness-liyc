import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  COMPONENTS,
  businessConfigSchema,
  type BusinessConfig,
  type ComponentMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS,
  TEST_FIXTURE_COMPONENT_TEMPLATE_IDS,
  evaluateComponentMappingGate,
  validateProductionComponentMappings,
} from '../src/index.ts'

function sampleConfig(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

function productionManifest(manifest: ComponentMappingManifest): ComponentMappingManifest {
  const component = manifest.component.toLowerCase()
  const parserId = `prod-parser-${component}`
  const templateId = `prod-tpl-${component}`
  if (manifest.collectionMode === 'HTTP') {
    return {
      ...manifest,
      parserId,
      commandTemplateId: null,
      httpTemplateId: templateId,
      sourceReference: { type: 'HTTP_TEMPLATE', id: templateId, version: '1' },
    }
  }
  return {
    ...manifest,
    parserId,
    commandTemplateId: templateId,
    httpTemplateId: null,
    sourceReference: { type: 'SSH_TEMPLATE', id: templateId, version: '1' },
  }
}

function productionConfig(): BusinessConfig {
  const config = structuredClone(sampleConfig())
  config.provenance = 'PRODUCTION'
  const target = config.targets[0]!
  target.mapping = (target.mapping ?? []).map(productionManifest)
  return config
}

function issueCodes(result: ReturnType<typeof evaluateComponentMappingGate>): string[] {
  return result.issues.map(issue => issue.code)
}

describe('TBD-002 production mapping gate', () => {
  it('rejects the TEST_FIXTURE sample configuration as production acceptance evidence', () => {
    const config = sampleConfig()
    expect(config.provenance).toBe('TEST_FIXTURE')
    const result = evaluateComponentMappingGate(config)
    expect(result.accepted).toBe(false)
    expect(issueCodes(result)).toContain('TEST_FIXTURE_PROVENANCE')
    expect(result.components).toHaveLength(COMPONENTS.length)
    for (const entry of result.components) {
      expect(entry.status).toBe('TEST_FIXTURE')
      expect(entry.reason).toBe('TEST_FIXTURE_PROVENANCE')
    }
    expect(validateProductionComponentMappings(config)).toEqual([])
  })

  it('rejects PRODUCTION configurations that still use fixture parsers, templates, or source references', () => {
    const config = sampleConfig()
    config.provenance = 'PRODUCTION'
    const result = evaluateComponentMappingGate(config)
    expect(result.accepted).toBe(false)
    expect(issueCodes(result)).toContain('TEST_FIXTURE_COMPONENT_MAPPING')
    for (const component of COMPONENTS) {
      const entry = result.components.find(candidate => candidate.component === component)
      expect(entry).toMatchObject({ status: 'TEST_FIXTURE', reason: 'TEST_FIXTURE_COMPONENT_MAPPING' })
      expect(entry?.mappingId).toBe(`cm-${component.toLowerCase()}`)
    }
    expect(result.issues.filter(issue => issue.code === 'TEST_FIXTURE_COMPONENT_MAPPING')).toHaveLength(COMPONENTS.length)
    expect(validateProductionComponentMappings(config).length).toBeGreaterThan(0)
  })

  it('rejects a fixture parser or template even when provenance is PRODUCTION', () => {
    const config = productionConfig()
    const target = config.targets[0]!
    const java = target.mapping!.find(manifest => manifest.component === 'JAVA')!
    target.mapping = target.mapping!.map(manifest => manifest.component === 'JAVA'
      ? { ...manifest, parserId: TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS.JAVA }
      : manifest)
    const result = evaluateComponentMappingGate(config)
    expect(result.accepted).toBe(false)
    expect(issueCodes(result)).toContain('TEST_FIXTURE_COMPONENT_MAPPING')
    expect(result.components.find(entry => entry.component === 'JAVA')).toMatchObject({ status: 'TEST_FIXTURE', mappingId: java.mappingId })

    const templateConfig = productionConfig()
    const templateTarget = templateConfig.targets[0]!
    templateTarget.mapping = templateTarget.mapping!.map(manifest => manifest.component === 'REDIS'
      ? {
        ...manifest,
        commandTemplateId: TEST_FIXTURE_COMPONENT_TEMPLATE_IDS.REDIS,
        sourceReference: { type: 'SSH_TEMPLATE', id: TEST_FIXTURE_COMPONENT_TEMPLATE_IDS.REDIS, version: '1' },
      }
      : manifest)
    const templateResult = evaluateComponentMappingGate(templateConfig)
    expect(templateResult.accepted).toBe(false)
    expect(templateResult.components.find(entry => entry.component === 'REDIS')?.status).toBe('TEST_FIXTURE')
  })

  it('accepts a PRODUCTION configuration with eight valid non-fixture mappings', () => {
    const config = productionConfig()
    const result = evaluateComponentMappingGate(config)
    expect(result.issues).toEqual([])
    expect(result.accepted).toBe(true)
    for (const entry of result.components) expect(entry).toMatchObject({ status: 'READY', reason: null })
    expect(validateProductionComponentMappings(config)).toEqual([])
  })

  it('rejects missing, disabled, and invalid production mappings', () => {
    const missing = productionConfig()
    const missingTarget = missing.targets[0]!
    missingTarget.mapping = missingTarget.mapping!.filter(manifest => manifest.component !== 'APACHE')
    const missingResult = evaluateComponentMappingGate(missing)
    expect(missingResult.accepted).toBe(false)
    expect(issueCodes(missingResult)).toContain('MISSING_COMPONENT_MAPPING')
    expect(missingResult.components.find(entry => entry.component === 'APACHE')).toMatchObject({ status: 'NOT_CONFIGURED', mappingId: null })

    const disabled = productionConfig()
    const disabledTarget = disabled.targets[0]!
    disabledTarget.enabled = false
    const disabledResult = evaluateComponentMappingGate(disabled)
    expect(disabledResult.accepted).toBe(false)
    expect(issueCodes(disabledResult)).toContain('COMPONENT_MAPPING_NOT_ENABLED')
    for (const entry of disabledResult.components) expect(entry.status).toBe('NOT_ENABLED')

    const invalid = productionConfig()
    const invalidTarget = invalid.targets[0]!
    invalidTarget.mapping = invalidTarget.mapping!.map(manifest => manifest.component === 'MYSQL'
      ? { ...manifest, failureMapping: { connectFailed: 'TASK_ERROR', timeout: 'TASK_ERROR', outputLimit: 'DATA_QUALITY' } }
      : manifest)
    const invalidResult = evaluateComponentMappingGate(invalid)
    expect(invalidResult.accepted).toBe(false)
    expect(issueCodes(invalidResult)).toContain('MISSING_FAILURE_MAPPING')
    expect(invalidResult.components.find(entry => entry.component === 'MYSQL')).toMatchObject({ status: 'INVALID' })
  })
})
