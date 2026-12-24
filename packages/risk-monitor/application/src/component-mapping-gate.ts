import {
  COMPONENTS,
  validateComponentMappingManifest,
  type BusinessConfig,
  type Component,
  type ComponentMappingManifest,
  type ConfigValidationIssue,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS } from './component-metric-parsers.ts'

/** Built-in SSH/HTTP template identifiers used by the eight-component test fixtures. */
export const TEST_FIXTURE_COMPONENT_TEMPLATE_IDS: Readonly<Record<Component, string>> = {
  JAVA: 'tpl-java-metrics',
  TOMCAT: 'tpl-tomcat-metrics',
  REDIS: 'tpl-redis-metrics',
  MYSQL: 'tpl-mysql-metrics',
  NGINX: 'tpl-nginx-metrics',
  DOCKER: 'tpl-docker-metrics',
  ZOOKEEPER: 'tpl-zookeeper-metrics',
  APACHE: 'tpl-apache-metrics',
}

const FIXTURE_PARSER_IDS = new Set(Object.values(TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS))
const FIXTURE_TEMPLATE_IDS = new Set(Object.values(TEST_FIXTURE_COMPONENT_TEMPLATE_IDS))

/** Production-readiness status of one component mapping. */
export type ComponentMappingGateStatus = 'READY' | 'NOT_CONFIGURED' | 'NOT_ENABLED' | 'INVALID' | 'TEST_FIXTURE'

/** Production-readiness result for one component. */
export interface ComponentMappingGateEntry {
  component: Component
  status: ComponentMappingGateStatus
  mappingId: string | null
  reason: string | null
}

/** TBD-002 production gate result for a business configuration. */
export interface ComponentMappingGateResult {
  accepted: boolean
  components: readonly ComponentMappingGateEntry[]
  issues: readonly ConfigValidationIssue[]
}

function isTestFixtureManifest(manifest: ComponentMappingManifest): boolean {
  if (FIXTURE_PARSER_IDS.has(manifest.parserId)) return true
  if (manifest.commandTemplateId !== undefined && manifest.commandTemplateId !== null
    && FIXTURE_TEMPLATE_IDS.has(manifest.commandTemplateId)) return true
  if (manifest.httpTemplateId !== undefined && manifest.httpTemplateId !== null
    && FIXTURE_TEMPLATE_IDS.has(manifest.httpTemplateId)) return true
  if (typeof manifest.sourceReference === 'string'
    && manifest.sourceReference === `ssh://app-1/${manifest.component.toLowerCase()}`) return true
  return false
}

/**
 * Evaluate whether a business configuration satisfies the TBD-002 production
 * mapping gate. Development/test fixtures are never production acceptance
 * evidence: TEST_FIXTURE provenance, built-in fixture parser/template/source
 * identifiers, missing mappings, disabled components, and invalid manifests all
 * block acceptance. A production configuration with eight enabled, valid,
 * non-fixture mappings is accepted; this models the mappings G1 must supply.
 * @param config - validated business configuration.
 * @returns per-component gate entries and blocking issues.
 */
export function evaluateComponentMappingGate(config: BusinessConfig): ComponentMappingGateResult {
  const issues: ConfigValidationIssue[] = []
  const entries: ComponentMappingGateEntry[] = []
  if (config.provenance !== 'PRODUCTION') {
    issues.push({
      code: 'TEST_FIXTURE_PROVENANCE',
      path: 'provenance',
      message: 'TEST_FIXTURE configuration is development evidence and cannot replace production acceptance',
    })
  }
  for (const component of COMPONENTS) {
    const candidates: { targetId: string; enabled: boolean; manifest: ComponentMappingManifest }[] = []
    for (const target of config.targets) {
      for (const manifest of target.mapping ?? []) {
        if (manifest.component === component && target.components.includes(component)) {
          candidates.push({ targetId: target.targetId, enabled: target.enabled, manifest })
        }
      }
    }
    const enabledCandidate = candidates.find(candidate => candidate.enabled)
    const candidate = enabledCandidate ?? candidates[0]
    if (candidate === undefined) {
      issues.push({
        code: 'MISSING_COMPONENT_MAPPING',
        path: `targets.componentMappings.${component}`,
        message: `Production mapping gate requires a configured mapping for component ${component}`,
      })
      entries.push({ component, status: 'NOT_CONFIGURED', mappingId: null, reason: 'COMPONENT_MAPPING_NOT_CONFIGURED' })
      continue
    }
    const { manifest, targetId } = candidate
    if (enabledCandidate === undefined) {
      issues.push({
        code: 'COMPONENT_MAPPING_NOT_ENABLED',
        path: `targets.${targetId}.mapping.${component}`,
        message: `Component ${component} has a mapping only on disabled target ${targetId}`,
      })
      entries.push({ component, status: 'NOT_ENABLED', mappingId: manifest.mappingId, reason: 'COMPONENT_MAPPING_NOT_ENABLED' })
      continue
    }
    const manifestIssues = validateComponentMappingManifest(manifest)
    if (manifestIssues.length > 0) {
      for (const issue of manifestIssues) {
        issues.push({ ...issue, path: `targets.${targetId}.mapping.${component}.${issue.path}` })
      }
      entries.push({ component, status: 'INVALID', mappingId: manifest.mappingId, reason: manifestIssues[0]?.code ?? 'INVALID_COMPONENT_MAPPING' })
      continue
    }
    const fixtureManifest = isTestFixtureManifest(manifest)
    if (fixtureManifest) {
      issues.push({
        code: 'TEST_FIXTURE_COMPONENT_MAPPING',
        path: `targets.${targetId}.mapping.${component}`,
        message: `Component ${component} mapping ${manifest.mappingId} uses built-in test fixture identifiers and cannot be production acceptance evidence`,
      })
    }
    if (config.provenance !== 'PRODUCTION' || fixtureManifest) {
      entries.push({
        component,
        status: 'TEST_FIXTURE',
        mappingId: manifest.mappingId,
        reason: config.provenance !== 'PRODUCTION' ? 'TEST_FIXTURE_PROVENANCE' : 'TEST_FIXTURE_COMPONENT_MAPPING',
      })
      continue
    }
    entries.push({ component, status: 'READY', mappingId: manifest.mappingId, reason: null })
  }
  return { accepted: issues.length === 0, components: entries, issues }
}

/**
 * Validate the TBD-002 production mapping gate for configuration loading.
 * Development/test configurations are not production evidence but remain
 * loadable; production configurations must pass every gate check.
 * @param config - business configuration to validate.
 * @returns blocking issues; empty for non-production configurations or a ready production configuration.
 */
export function validateProductionComponentMappings(config: BusinessConfig): ConfigValidationIssue[] {
  if (config.provenance !== 'PRODUCTION') return []
  return [...evaluateComponentMappingGate(config).issues]
}
