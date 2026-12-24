import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  COMPONENTS,
  COMPONENT_COLLECTION_MODES,
  COMPONENT_REQUIRED_METRICS,
  businessConfigSchema,
  normalizeComponentMetricKey,
  validateBusinessConfig,
  validateComponentMappingManifest,
  validateComponentMappingSet,
  type Component,
  type ComponentMappingManifest,
} from '../src/index.ts'

const COMPONENT_METRICS_6_5: Readonly<Record<Component, readonly string[]>> = {
  JAVA: ['CPU', 'Heap', 'OldGen', 'GC', 'Thread', 'QPS', 'Error'],
  TOMCAT: ['Thread Pool', 'Connections', 'QPS', 'ResponseTime', '5xx'],
  REDIS: ['Memory', 'QPS', 'HitRate', 'Connections', 'SlowLog'],
  MYSQL: ['CPU', 'Connections', 'SlowSQL', 'Lock', 'QPS', 'Replication'],
  NGINX: ['QPS', '4xx', '5xx', 'ResponseTime', 'Connections'],
  DOCKER: ['Container Status', 'CPU', 'Memory', 'Restart'],
  ZOOKEEPER: ['Connections', 'Session', 'Latency', 'Znode'],
  APACHE: ['QPS', 'Connection', 'ResponseTime', '5xx'],
}

const HTTP_ALLOWED: readonly Component[] = ['JAVA', 'TOMCAT', 'NGINX', 'APACHE']
const SSH_ONLY: readonly Component[] = ['REDIS', 'MYSQL', 'DOCKER', 'ZOOKEEPER']

function loadYaml(relativePath: string): unknown {
  return load(readFileSync(new URL(relativePath, import.meta.url), 'utf8'))
}

function sampleManifests(): ComponentMappingManifest[] {
  return loadYaml('../config/samples/component-mappings.yaml') as ComponentMappingManifest[]
}

function loadJson(relativePath: string): Record<string, { metrics: Record<string, unknown> }> {
  return JSON.parse(readFileSync(new URL(relativePath, import.meta.url), 'utf8')) as Record<string, { metrics: Record<string, unknown> }>
}

function asHttp(manifest: ComponentMappingManifest): ComponentMappingManifest {
  return {
    ...manifest,
    collectionMode: 'HTTP',
    endpointRef: 'https://app-1:8443/metrics',
    commandTemplateId: null,
    httpTemplateId: 'tpl-http-metrics',
    sourceReference: { type: 'HTTP_TEMPLATE', id: 'tpl-http-metrics', version: '1' },
  }
}

function codes(issues: readonly { code: string }[]): string[] {
  return issues.map(issue => issue.code)
}

describe('eight-component minimal metric set (§6.5)', () => {
  it('freezes the §6.5 metric keys for all eight components', () => {
    expect(COMPONENTS).toHaveLength(8)
    for (const component of COMPONENTS) {
      expect(COMPONENT_REQUIRED_METRICS[component]).toEqual(COMPONENT_METRICS_6_5[component])
    }
  })

  it('allows SSH for every component and HTTP only for the four §6.5 HTTP-capable components', () => {
    for (const component of COMPONENTS) {
      expect(COMPONENT_COLLECTION_MODES[component]).toContain('SSH')
      expect(COMPONENT_COLLECTION_MODES[component].includes('HTTP')).toBe(HTTP_ALLOWED.includes(component))
    }
    for (const component of SSH_ONLY) expect(COMPONENT_COLLECTION_MODES[component]).toEqual(['SSH'])
  })

  it('accepts the eight sample manifests and the sample business configuration', () => {
    const manifests = sampleManifests()
    expect(manifests).toHaveLength(8)
    expect(manifests.map(manifest => manifest.component).sort()).toEqual([...COMPONENTS].sort())
    for (const manifest of manifests) {
      expect(validateComponentMappingManifest(manifest)).toEqual([])
      expect(manifest.requiredMetrics.map(metric => metric.metricKey)).toEqual(COMPONENT_METRICS_6_5[manifest.component])
      expect(manifest.requiredMetrics.every(metric => metric.required)).toBe(true)
    }
    expect(validateComponentMappingSet(manifests)).toEqual([])
    const config = businessConfigSchema.parse(loadYaml('../config/samples/business-config.yaml'))
    expect(validateBusinessConfig(config)).toEqual([])
    expect(config.targets[0]?.mapping).toHaveLength(8)
  })

  it('rejects HTTP collection on SSH-only components but accepts it on HTTP-capable components', () => {
    const manifests = sampleManifests()
    for (const component of SSH_ONLY) {
      const manifest = manifests.find(candidate => candidate.component === component)!
      expect(codes(validateComponentMappingManifest(asHttp(manifest)))).toContain('COMPONENT_COLLECTION_MODE_NOT_ALLOWED')
    }
    for (const component of HTTP_ALLOWED) {
      const manifest = manifests.find(candidate => candidate.component === component)!
      expect(validateComponentMappingManifest(asHttp(manifest))).toEqual([])
    }
  })

  it('rejects missing or non-required requiredMetrics coverage and keeps normalized key matching', () => {
    const tomcat = sampleManifests().find(manifest => manifest.component === 'TOMCAT')!
    const normalized: ComponentMappingManifest = {
      ...tomcat,
      requiredMetrics: tomcat.requiredMetrics.map(metric => metric.metricKey === 'Thread Pool' ? { ...metric, metricKey: 'thread_pool' } : metric),
    }
    expect(validateComponentMappingManifest(normalized)).toEqual([])
    const missing: ComponentMappingManifest = {
      ...tomcat,
      requiredMetrics: tomcat.requiredMetrics.filter(metric => metric.metricKey !== 'ResponseTime'),
    }
    expect(codes(validateComponentMappingManifest(missing))).toContain('MISSING_COMPONENT_METRIC')
  })
})

describe('eight-component metric fixtures', () => {
  it('provides complete fixture outputs with every required metric for all eight components', () => {
    const complete = loadJson('../config/samples/component-metrics.json')
    expect(Object.keys(complete).sort()).toEqual([...COMPONENTS].sort())
    for (const component of COMPONENTS) {
      const fixture = complete[component]
      expect(fixture).toBeDefined()
      const keys = Object.keys(fixture!.metrics).map(normalizeComponentMetricKey)
      for (const metric of COMPONENT_METRICS_6_5[component]) {
        expect(keys).toContain(normalizeComponentMetricKey(metric))
        expect(fixture!.metrics[metric]).not.toBeNull()
      }
    }
  })

  it('provides missing-metric fixtures that omit exactly one required metric per component', () => {
    const complete = loadJson('../config/samples/component-metrics.json')
    const missing = loadJson('../config/samples/component-metrics-missing.json')
    for (const component of COMPONENTS) {
      const completeKeys = new Set(Object.keys(complete[component]!.metrics).map(normalizeComponentMetricKey))
      const missingKeys = new Set(Object.keys(missing[component]!.metrics).map(normalizeComponentMetricKey))
      const omitted = [...completeKeys].filter(key => !missingKeys.has(key))
      expect(omitted).toHaveLength(1)
      for (const value of Object.values(missing[component]!.metrics)) expect(value).not.toBeNull()
    }
  })
})
