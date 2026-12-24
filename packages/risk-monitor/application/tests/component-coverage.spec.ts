import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  COMPONENTS,
  COMPONENT_REQUIRED_METRICS,
  type Component,
  type ComponentMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  componentMetricObservationsFromEvents,
  evaluateComponentCoverage,
  parseComponentMetricFixture,
  standardizeSystemMetrics,
  type ComponentMetricObservation,
} from '../src/index.ts'

const manifests = load(readFileSync(new URL('../../contracts/config/samples/component-mappings.yaml', import.meta.url), 'utf8')) as ComponentMappingManifest[]
const completeFixtures = JSON.parse(readFileSync(new URL('../../contracts/config/samples/component-metrics.json', import.meta.url), 'utf8')) as Record<Component, unknown>
const missingFixtures = JSON.parse(readFileSync(new URL('../../contracts/config/samples/component-metrics-missing.json', import.meta.url), 'utf8')) as Record<Component, unknown>
const NOW = '2026-01-01T00:02:00.000Z'
const OBSERVED_AT = '2026-01-01T00:01:00.000Z'
const STALE_AFTER_MS = 120_000

function manifestOf(component: Component): ComponentMappingManifest {
  const manifest = manifests.find(candidate => candidate.component === component)
  if (manifest === undefined) throw new Error(`missing manifest for ${component}`)
  return manifest
}

function completeObservations(component: Component): ComponentMetricObservation[] {
  return COMPONENT_REQUIRED_METRICS[component].map(metricKey => ({
    component,
    metricKey,
    value: '1',
    qualityStatus: 'NORMAL',
    observedAt: OBSERVED_AT,
  }))
}

describe('component coverage evaluation', () => {
  it('reports NOT_CONFIGURED when the component has no mapping and never treats it as healthy', () => {
    const coverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: null,
      observations: completeObservations('JAVA'),
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(coverage).toMatchObject({
      component: 'JAVA',
      status: 'NOT_CONFIGURED',
      observedMetrics: [],
      missingMetrics: COMPONENT_REQUIRED_METRICS.JAVA,
      reason: 'COMPONENT_MAPPING_NOT_CONFIGURED',
    })
    expect(coverage.requiredMetrics).toEqual(COMPONENT_REQUIRED_METRICS.JAVA)
  })

  it('reports NOT_ENABLED for a disabled component even with complete observations', () => {
    const coverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: false,
      mapping: manifestOf('JAVA'),
      observations: completeObservations('JAVA'),
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(coverage.status).toBe('NOT_ENABLED')
    expect(coverage.reason).toBe('COMPONENT_NOT_ENABLED')
  })

  it('reports NORMAL only when every required metric has a fresh non-null NORMAL observation', () => {
    for (const component of COMPONENTS) {
      const coverage = evaluateComponentCoverage({
        component,
        enabled: true,
        mapping: manifestOf(component),
        observations: completeObservations(component),
        lastSuccessAt: OBSERVED_AT,
        now: NOW,
        staleAfterMs: STALE_AFTER_MS,
      })
      expect(coverage.status).toBe('NORMAL')
      expect(coverage.missingMetrics).toEqual([])
      expect(coverage.observedMetrics).toEqual(COMPONENT_REQUIRED_METRICS[component])
      expect(coverage.reason).toBeNull()
    }
  })

  it('reports COLLECTION_FAILED when required metrics are missing, null, or non-NORMAL', () => {
    const observations = completeObservations('JAVA')
    const missing = observations.filter(observation => observation.metricKey !== 'Heap')
    const missingCoverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: manifestOf('JAVA'),
      observations: missing,
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(missingCoverage.status).toBe('COLLECTION_FAILED')
    expect(missingCoverage.missingMetrics).toEqual(['Heap'])
    expect(missingCoverage.reason).toBe('MISSING_REQUIRED_METRICS:Heap')

    const nullValue = observations.map(observation => observation.metricKey === 'Heap' ? { ...observation, value: null } : observation)
    const nullCoverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: manifestOf('JAVA'),
      observations: nullValue,
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(nullCoverage.status).toBe('COLLECTION_FAILED')
    expect(nullCoverage.missingMetrics).toEqual(['Heap'])
    expect(nullCoverage.observedMetrics).not.toContain('Heap')

    const partial = observations.map(observation => observation.metricKey === 'Heap' ? { ...observation, qualityStatus: 'PARTIAL' as const } : observation)
    const partialCoverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: manifestOf('JAVA'),
      observations: partial,
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(partialCoverage.status).toBe('COLLECTION_FAILED')
    expect(partialCoverage.missingMetrics).toEqual(['Heap'])
  })

  it('reports COLLECTION_FAILED when the last collection failed even if older metrics are fresh', () => {
    const coverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: manifestOf('JAVA'),
      observations: completeObservations('JAVA'),
      lastSuccessAt: OBSERVED_AT,
      lastFailureCode: 'QUERY_TIMEOUT',
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(coverage.status).toBe('COLLECTION_FAILED')
    expect(coverage.reason).toBe('COLLECTION_FAILED:QUERY_TIMEOUT')
  })

  it('reports STALE for no success, expired success, or expired required metric observations', () => {
    const noSuccess = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: manifestOf('JAVA'),
      observations: completeObservations('JAVA'),
      lastSuccessAt: null,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(noSuccess.status).toBe('STALE')
    expect(noSuccess.reason).toBe('NO_SUCCESSFUL_COLLECTION')

    const expiredSuccess = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: manifestOf('JAVA'),
      observations: completeObservations('JAVA'),
      lastSuccessAt: '2026-01-01T00:00:00.000Z',
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(expiredSuccess.status).toBe('STALE')
    expect(expiredSuccess.reason).toBe('LAST_SUCCESS_EXPIRED')

    const expiredMetrics = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping: manifestOf('JAVA'),
      observations: completeObservations('JAVA').map(observation => ({ ...observation, observedAt: '2026-01-01T00:00:00.000Z' })),
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(expiredMetrics.status).toBe('STALE')
    expect(expiredMetrics.missingMetrics).toEqual(COMPONENT_REQUIRED_METRICS.JAVA)
    expect(expiredMetrics.reason).toBe(`REQUIRED_METRICS_STALE:${COMPONENT_REQUIRED_METRICS.JAVA.join(',')}`)
  })

  it('evaluates coverage from standardized events, including missing metrics as insufficient', () => {
    const mapping = manifestOf('JAVA')
    const completeSamples = parseComponentMetricFixture(JSON.stringify(completeFixtures.JAVA), mapping)
    const completeResults = standardizeSystemMetrics({
      mapping,
      sourceId: 'fixture-java',
      samples: completeSamples,
      collectedAt: OBSERVED_AT,
      ingestedAt: '2026-01-01T00:01:01.000Z',
    })
    const completeEvents = completeResults.flatMap(result => result.outcome === 'EVENT' ? [result.event] : [])
    const completeCoverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping,
      observations: componentMetricObservationsFromEvents(completeEvents),
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(completeCoverage.status).toBe('NORMAL')

    const missingSamples = parseComponentMetricFixture(JSON.stringify(missingFixtures.JAVA), mapping)
    const missingResults = standardizeSystemMetrics({
      mapping,
      sourceId: 'fixture-java',
      samples: missingSamples,
      collectedAt: OBSERVED_AT,
      ingestedAt: '2026-01-01T00:01:01.000Z',
    })
    const missingEvents = missingResults.flatMap(result => result.outcome === 'EVENT' ? [result.event] : [])
    const missingCoverage = evaluateComponentCoverage({
      component: 'JAVA',
      enabled: true,
      mapping,
      observations: componentMetricObservationsFromEvents(missingEvents),
      lastSuccessAt: OBSERVED_AT,
      now: NOW,
      staleAfterMs: STALE_AFTER_MS,
    })
    expect(missingCoverage.status).toBe('COLLECTION_FAILED')
    expect(missingCoverage.missingMetrics).toEqual(['Heap'])
    expect(missingCoverage.observedMetrics).not.toContain('Heap')
  })
})
