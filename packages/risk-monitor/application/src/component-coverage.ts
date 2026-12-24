import {
  COMPONENT_REQUIRED_METRICS,
  normalizeComponentMetricKey,
  type Component,
  type ComponentCoverage,
  type ComponentMappingManifest,
  type DataQualityStatus,
  type RiskMonitorEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

/** One persisted metric observation used to evaluate component coverage. */
export interface ComponentMetricObservation {
  component: Component
  metricKey: string
  value: string | null
  qualityStatus: DataQualityStatus
  observedAt: string
}

/** Inputs for evaluating one component's coverage from persisted results. */
export interface ComponentCoverageInput {
  component: Component
  enabled: boolean
  mapping: ComponentMappingManifest | null | undefined
  observations: readonly ComponentMetricObservation[]
  lastSuccessAt: string | null
  lastFailureCode?: string | null
  now: string
  staleAfterMs: number
}

function uniqueMetricKeys(keys: readonly string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const key of keys) {
    const normalized = normalizeComponentMetricKey(key)
    if (seen.has(normalized)) continue
    seen.add(normalized)
    result.push(key)
  }
  return result
}

function latestObservationByMetric(
  component: Component,
  observations: readonly ComponentMetricObservation[],
): Map<string, ComponentMetricObservation> {
  const latest = new Map<string, ComponentMetricObservation>()
  for (const observation of observations) {
    if (observation.component !== component) continue
    const key = normalizeComponentMetricKey(observation.metricKey)
    const current = latest.get(key)
    if (current === undefined || Date.parse(observation.observedAt) >= Date.parse(current.observedAt)) {
      latest.set(key, observation)
    }
  }
  return latest
}

function isUsableObservation(observation: ComponentMetricObservation, cutoffMs: number): boolean {
  if (observation.value === null || observation.value.trim() === '') return false
  if (observation.qualityStatus !== 'NORMAL') return false
  return Date.parse(observation.observedAt) > cutoffMs
}

/**
 * Evaluate one component's coverage status from persisted collection results.
 * A missing mapping is NOT_CONFIGURED, a disabled component is NOT_ENABLED, and
 * neither is healthy. Missing, null, non-NORMAL, or stale required metrics never
 * count as observed. STALE is reported for expired success or expired metric
 * observations; otherwise missing required metrics report COLLECTION_FAILED.
 * @param input - mapping, enablement, observations, failure, and freshness inputs.
 * @returns component coverage entry matching the get_monitor_health contract.
 */
export function evaluateComponentCoverage(input: ComponentCoverageInput): ComponentCoverage {
  const { component, mapping, lastSuccessAt } = input
  const frozenMetrics = COMPONENT_REQUIRED_METRICS[component]
  if (mapping === undefined || mapping === null) {
    return {
      component,
      status: 'NOT_CONFIGURED',
      requiredMetrics: [...frozenMetrics],
      observedMetrics: [],
      missingMetrics: [...frozenMetrics],
      lastSuccessAt,
      reason: 'COMPONENT_MAPPING_NOT_CONFIGURED',
    }
  }
  const requiredMetrics = uniqueMetricKeys([
    ...frozenMetrics,
    ...mapping.requiredMetrics.filter(metric => metric.required).map(metric => metric.metricKey),
  ])
  const latest = latestObservationByMetric(component, input.observations)
  const nowMs = Date.parse(input.now)
  const cutoffMs = nowMs - input.staleAfterMs
  const observedMetrics: string[] = []
  const missingMetrics: string[] = []
  for (const metricKey of requiredMetrics) {
    const observation = latest.get(normalizeComponentMetricKey(metricKey))
    if (observation !== undefined && isUsableObservation(observation, cutoffMs)) observedMetrics.push(metricKey)
    else missingMetrics.push(metricKey)
  }
  if (!input.enabled) {
    return {
      component,
      status: 'NOT_ENABLED',
      requiredMetrics,
      observedMetrics,
      missingMetrics,
      lastSuccessAt,
      reason: 'COMPONENT_NOT_ENABLED',
    }
  }
  if (input.lastFailureCode !== undefined && input.lastFailureCode !== null && input.lastFailureCode.length > 0) {
    return {
      component,
      status: 'COLLECTION_FAILED',
      requiredMetrics,
      observedMetrics,
      missingMetrics,
      lastSuccessAt,
      reason: `COLLECTION_FAILED:${input.lastFailureCode}`,
    }
  }
  if (lastSuccessAt === null || Number.isNaN(Date.parse(lastSuccessAt))) {
    return {
      component,
      status: 'STALE',
      requiredMetrics,
      observedMetrics,
      missingMetrics,
      lastSuccessAt,
      reason: 'NO_SUCCESSFUL_COLLECTION',
    }
  }
  if (Date.parse(lastSuccessAt) <= cutoffMs) {
    return {
      component,
      status: 'STALE',
      requiredMetrics,
      observedMetrics,
      missingMetrics,
      lastSuccessAt,
      reason: 'LAST_SUCCESS_EXPIRED',
    }
  }
  if (missingMetrics.length === 0) {
    return { component, status: 'NORMAL', requiredMetrics, observedMetrics, missingMetrics, lastSuccessAt, reason: null }
  }
  const allMissingAreStale = missingMetrics.every((metricKey) => {
    const observation = latest.get(normalizeComponentMetricKey(metricKey))
    if (observation === undefined || observation.value === null || observation.value.trim() === '') return false
    if (observation.qualityStatus !== 'NORMAL') return false
    return Date.parse(observation.observedAt) <= cutoffMs
  })
  if (allMissingAreStale) {
    return {
      component,
      status: 'STALE',
      requiredMetrics,
      observedMetrics,
      missingMetrics,
      lastSuccessAt,
      reason: `REQUIRED_METRICS_STALE:${missingMetrics.join(',')}`,
    }
  }
  return {
    component,
    status: 'COLLECTION_FAILED',
    requiredMetrics,
    observedMetrics,
    missingMetrics,
    lastSuccessAt,
    reason: `MISSING_REQUIRED_METRICS:${missingMetrics.join(',')}`,
  }
}

/**
 * Extract component metric observations from persisted system metric events.
 * @param events - persisted risk-monitor events.
 * @returns observations for every SYSTEM_METRIC event.
 */
export function componentMetricObservationsFromEvents(
  events: readonly RiskMonitorEvent[],
): ComponentMetricObservation[] {
  const observations: ComponentMetricObservation[] = []
  for (const event of events) {
    if (event.eventType !== 'SYSTEM_METRIC') continue
    observations.push({
      component: event.payload.component,
      metricKey: event.payload.metricKey,
      value: event.payload.value,
      qualityStatus: event.quality.status,
      observedAt: event.collectedAt,
    })
  }
  return observations
}
