import {
  COMPONENTS,
  normalizeComponentMetricKey,
  windowSchema,
  type Component,
  type ComponentMappingManifest,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { SystemMetricSampleInput } from './events.ts'
import type { HttpOutputParser, HttpParseInput, HttpParserRegistry } from './http-collection-ports.ts'
import type { SshOutputParser, SshParseInput, SshParserRegistry } from './ssh-collection-ports.ts'

/** Version of the built-in component metric fixture parser. */
export const TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION = '1'

/**
 * Built-in parser identifiers for the eight-component test fixtures. Production
 * mappings must use identifiers supplied by TBD-002/G1, never these values.
 */
export const TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS: Readonly<Record<Component, string>> = {
  JAVA: 'parser-java',
  TOMCAT: 'parser-tomcat',
  REDIS: 'parser-redis',
  MYSQL: 'parser-mysql',
  NGINX: 'parser-nginx',
  DOCKER: 'parser-docker',
  ZOOKEEPER: 'parser-zookeeper',
  APACHE: 'parser-apache',
}

interface ComponentMetricFixtureDocument {
  metrics: Record<string, unknown>
  window?: unknown
  sampleCount?: unknown
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseFixtureDocument(raw: string): ComponentMetricFixtureDocument {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error('Component metric fixture is not valid JSON')
    throw error
  }
  if (!isRecord(parsed)) throw new Error('Component metric fixture must be a JSON object')
  const metrics = parsed.metrics
  if (!isRecord(metrics)) throw new Error('Component metric fixture must contain a metrics object')
  for (const [metricKey, value] of Object.entries(metrics)) {
    const valid = value === null || typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value))
    if (!valid) throw new Error(`Component metric fixture metric ${metricKey} must be a number, string, or null`)
  }
  if (parsed.window !== undefined && !windowSchema.safeParse(parsed.window).success) {
    throw new Error('Component metric fixture window must be a valid [start, end) window')
  }
  if (parsed.sampleCount !== undefined
    && (typeof parsed.sampleCount !== 'number' || !Number.isInteger(parsed.sampleCount) || parsed.sampleCount < 0)) {
    throw new Error('Component metric fixture sampleCount must be a non-negative integer')
  }
  return { metrics, window: parsed.window, sampleCount: parsed.sampleCount }
}

/**
 * Parse a test-fixture metric document against a component mapping. Fixture keys
 * match manifest metric keys after case, space, underscore, and hyphen
 * normalization. A metric absent from the fixture produces no sample so the
 * standardizer marks it missing with null value and PARTIAL quality; it is never
 * coerced to zero. Unknown fixture keys are ignored.
 * @param raw - JSON fixture document with a metrics object.
 * @param mapping - component mapping manifest that defines required metrics.
 * @returns one sample per metric present in the fixture, in manifest order.
 */
export function parseComponentMetricFixture(
  raw: string,
  mapping: ComponentMappingManifest,
): readonly SystemMetricSampleInput[] {
  const document = parseFixtureDocument(raw)
  const fixtureMetrics = new Map<string, unknown>()
  for (const [metricKey, value] of Object.entries(document.metrics)) {
    const normalized = normalizeComponentMetricKey(metricKey)
    if (fixtureMetrics.has(normalized)) throw new Error(`Component metric fixture contains duplicate metric ${metricKey}`)
    fixtureMetrics.set(normalized, value)
  }
  const window = document.window === undefined ? undefined : windowSchema.parse(document.window)
  const sampleCount = document.sampleCount === undefined ? undefined : document.sampleCount as number
  const samples: SystemMetricSampleInput[] = []
  for (const metric of mapping.requiredMetrics) {
    const normalized = normalizeComponentMetricKey(metric.metricKey)
    if (!fixtureMetrics.has(normalized)) continue
    const value = fixtureMetrics.get(normalized)
    samples.push({
      metricKey: metric.metricKey,
      value: value === null ? null : typeof value === 'number' ? value : value as string,
      ...(window !== undefined ? { window } : {}),
      ...(sampleCount !== undefined ? { sampleCount } : {}),
    })
  }
  return samples
}

function createFixtureParser(component: Component): SshOutputParser & HttpOutputParser {
  return {
    parse(input: SshParseInput | HttpParseInput): readonly SystemMetricSampleInput[] {
      if (input.mapping.component !== component) {
        throw new Error(`Parser for ${component} cannot parse mapping for ${input.mapping.component}`)
      }
      const raw = 'stdout' in input ? input.stdout : input.body
      return parseComponentMetricFixture(raw, input.mapping)
    },
  }
}

/**
 * Create the built-in test-fixture parser registry shared by SSH and HTTP
 * collection. Each component exposes parser-<component> version 1. Production
 * configuration must reject these identifiers through the TBD-002 gate.
 * @returns parser registry serving the eight component fixture parsers.
 */
export function createTestFixtureComponentMetricParserRegistry(): SshParserRegistry & HttpParserRegistry {
  const componentByParserId = new Map<string, Component>()
  for (const component of COMPONENTS) {
    componentByParserId.set(TEST_FIXTURE_COMPONENT_METRIC_PARSER_IDS[component], component)
  }
  const parsers = new Map<Component, SshOutputParser & HttpOutputParser>()
  return {
    get(parserId: string, parserVersion: string): (SshOutputParser & HttpOutputParser) | undefined {
      if (parserVersion !== TEST_FIXTURE_COMPONENT_METRIC_PARSER_VERSION) return undefined
      const component = componentByParserId.get(parserId)
      if (component === undefined) return undefined
      let parser = parsers.get(component)
      if (parser === undefined) {
        parser = createFixtureParser(component)
        parsers.set(component, parser)
      }
      return parser
    },
  }
}
