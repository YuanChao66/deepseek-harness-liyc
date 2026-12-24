import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  COMPONENTS,
  COMPONENT_REQUIRED_METRICS,
  businessConfigSchema,
  normalizeComponentMetricKey,
  type Component,
  type ComponentMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS,
  TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION,
  createTestFixtureComponentMetricParserRegistry,
  parseComponentMetricFixture,
  standardizeSystemMetrics,
  type HttpParserRegistry,
  type SshOutputParser,
} from '../src/index.ts'

const config = businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
const manifests = load(readFileSync(new URL('../../contracts/config/samples/component-mappings.yaml', import.meta.url), 'utf8')) as ComponentMappingManifest[]
const completeFixtures = JSON.parse(readFileSync(new URL('../../contracts/config/samples/component-metrics.json', import.meta.url), 'utf8')) as Record<Component, unknown>
const missingFixtures = JSON.parse(readFileSync(new URL('../../contracts/config/samples/component-metrics-missing.json', import.meta.url), 'utf8')) as Record<Component, unknown>

function manifestOf(component: Component): ComponentMappingManifest {
  const manifest = manifests.find(candidate => candidate.component === component)
  if (manifest === undefined) throw new Error(`missing manifest for ${component}`)
  return manifest
}

function standardize(component: Component, fixture: unknown, sourceId: string) {
  const mapping = manifestOf(component)
  const samples = parseComponentMetricFixture(JSON.stringify(fixture), mapping)
  return standardizeSystemMetrics({
    mapping,
    sourceId,
    samples,
    collectedAt: '2026-01-01T00:01:00.000Z',
    ingestedAt: '2026-01-01T00:01:01.000Z',
  })
}

describe('component metric fixture parser', () => {
  it('registers one parser per component at version 1 and rejects unknown ids or versions', () => {
    const registry = createTestFixtureComponentMetricParserRegistry()
    for (const component of COMPONENTS) {
      const parserId = TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS[component]
      expect(registry.get(parserId, TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION)).toBeDefined()
      expect(registry.get(parserId, '2')).toBeUndefined()
    }
    expect(registry.get('parser-unknown', TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION)).toBeUndefined()
  })

  it('parses complete fixture outputs into one sample per required metric for all eight components', () => {
    for (const component of COMPONENTS) {
      const samples = parseComponentMetricFixture(JSON.stringify(completeFixtures[component]), manifestOf(component))
      expect(samples.map(sample => sample.metricKey)).toEqual(COMPONENT_REQUIRED_METRICS[component])
      for (const sample of samples) {
        expect(sample.value).not.toBeNull()
        expect(sample.value).not.toBeUndefined()
      }
    }
  })

  it('matches fixture keys case-insensitively across spaces, underscores, and hyphens', () => {
    const tomcat = manifestOf('TOMCAT')
    const samples = parseComponentMetricFixture(JSON.stringify({ metrics: { thread_pool: 12, connections: 8, qps: 3, response_time: 4, '5XX': 1 } }), tomcat)
    expect(samples.map(sample => sample.metricKey)).toEqual(COMPONENT_REQUIRED_METRICS.TOMCAT)
    expect(samples.find(sample => sample.metricKey === 'Thread Pool')?.value).toBe(12)
  })

  it('rejects invalid fixture documents instead of guessing values', () => {
    const java = manifestOf('JAVA')
    expect(() => parseComponentMetricFixture('not-json', java)).toThrow('Component metric fixture is not valid JSON')
    expect(() => parseComponentMetricFixture('[]', java)).toThrow('Component metric fixture must be a JSON object')
    expect(() => parseComponentMetricFixture('{"metrics":[]}', java)).toThrow('Component metric fixture must contain a metrics object')
    expect(() => parseComponentMetricFixture('{"metrics":{"CPU":{}}}', java)).toThrow('must be a number, string, or null')
    expect(() => parseComponentMetricFixture('{"metrics":{"CPU":1,"cpu":2}}', java)).toThrow('duplicate metric')
  })

  it('omits missing metrics so standardization records null PARTIAL instead of zero', () => {
    for (const component of COMPONENTS) {
      const mapping = manifestOf(component)
      const samples = parseComponentMetricFixture(JSON.stringify(missingFixtures[component]), mapping)
      expect(samples).toHaveLength(COMPONENT_REQUIRED_METRICS[component].length - 1)
      const results = standardize(component, missingFixtures[component], `fixture-${component}`)
      expect(results).toHaveLength(COMPONENT_REQUIRED_METRICS[component].length)
      const missing = results.filter(result =>
        result.outcome === 'EVENT'
        && result.event.eventType === 'SYSTEM_METRIC'
        && result.event.payload.value === null)
      expect(missing).toHaveLength(1)
      const missingResult = missing[0]!
      if (missingResult.outcome !== 'EVENT') throw new Error('expected event')
      expect(missingResult.event.quality.status).toBe('PARTIAL')
      expect(missingResult.event.quality.reasons).toEqual(['METRIC_MISSING'])
      const present = results.filter(result =>
        result.outcome === 'EVENT'
        && result.event.eventType === 'SYSTEM_METRIC'
        && result.event.payload.value !== null)
      expect(present).toHaveLength(COMPONENT_REQUIRED_METRICS[component].length - 1)
      for (const result of present) {
        if (result.outcome !== 'EVENT') throw new Error('expected event')
        if (result.event.eventType !== 'SYSTEM_METRIC') throw new Error('expected SYSTEM_METRIC event')
        expect(result.event.payload.value).not.toBe('0')
        expect(result.event.quality.status).toBe('NORMAL')
      }
    }
  })

  it('treats an explicit null fixture metric as missing, never zero', () => {
    const mapping = manifestOf('REDIS')
    const fixture = { metrics: { Memory: null, QPS: 1, HitRate: 1, Connections: 1, SlowLog: 1 } }
    const results = standardize('REDIS', fixture, 'fixture-redis')
    const memory = results.find(result =>
      result.outcome === 'EVENT'
      && result.event.eventType === 'SYSTEM_METRIC'
      && result.event.payload.metricKey === 'Memory')
    if (memory?.outcome !== 'EVENT' || memory.event.eventType !== 'SYSTEM_METRIC') throw new Error('expected memory event')
    expect(memory.event.payload.value).toBeNull()
    expect(memory.event.quality.status).toBe('PARTIAL')
    expect(memory.event.quality.reasons).toEqual(['METRIC_MISSING'])
    expect(parseComponentMetricFixture(JSON.stringify(fixture), mapping).find(sample => sample.metricKey === 'Memory')?.value).toBeNull()
  })

  it('serves the same parser behavior over SSH and HTTP inputs', () => {
    const registry = createTestFixtureComponentMetricParserRegistry()
    const java = manifestOf('JAVA')
    const commandTemplate = config.commandTemplates.find(template => template.commandTemplateId === java.commandTemplateId)!
    const sshParser = registry.get(
      TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS.JAVA,
      TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION,
    ) as SshOutputParser
    const sshSamples = sshParser.parse({ stdout: JSON.stringify(completeFixtures.JAVA), mapping: java, template: commandTemplate })
    expect(sshSamples).toHaveLength(COMPONENT_REQUIRED_METRICS.JAVA.length)

    const tomcat = manifestOf('TOMCAT')
    const httpTemplate = config.httpTemplates.find(template => template.httpTemplateId === tomcat.httpTemplateId)!
    const httpRegistry: HttpParserRegistry = registry
    const httpParser = httpRegistry.get(
      TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS.TOMCAT,
      TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION,
    )
    if (httpParser === undefined) throw new Error('expected HTTP parser')
    const httpSamples = httpParser.parse({ body: JSON.stringify(completeFixtures.TOMCAT), contentType: 'application/json', mapping: tomcat, template: httpTemplate })
    expect(httpSamples).toHaveLength(COMPONENT_REQUIRED_METRICS.TOMCAT.length)
    expect(httpSamples.map(sample => normalizeComponentMetricKey(sample.metricKey))).toContain('threadpool')
  })

  it('rejects parsing a mapping for a different component', () => {
    const registry = createTestFixtureComponentMetricParserRegistry()
    const parser = registry.get(
      TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS.JAVA,
      TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION,
    ) as SshOutputParser
    const redis = manifestOf('REDIS')
    const template = config.commandTemplates.find(candidate => candidate.commandTemplateId === redis.commandTemplateId)!
    expect(() => parser.parse({ stdout: '{}', mapping: redis, template })).toThrow('cannot parse mapping for REDIS')
  })
})
