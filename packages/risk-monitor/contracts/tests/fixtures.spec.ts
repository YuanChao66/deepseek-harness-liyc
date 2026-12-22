import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { load } from 'js-yaml'
import { describe, expect, it } from 'vitest'
import {
  TOOL_NAMES,
  adminCommandFileSchema,
  adminSigningBytes,
  businessConfigSchema,
  componentMappingManifestSchema,
  computeIdempotencyKeyHash,
  deliveryAttemptSchema,
  dshRuntimeConfigSchema,
  eventSchema,
  piiLevelSchema,
  redactionLevelSchema,
  resolveIdempotency,
  ruleSchema,
  sourceMappingManifestSchema,
  toolEnvelopeSchema,
  validateAdminCommandPayload,
  validateBusinessConfig,
  validateComponentMappingSet,
  validateRuleSet,
  validateSourceMappingManifest,
  validateToolInput,
  validateToolOutput,
  verifyAdminCommandSignature,
  type CanonicalJsonValue,
  type IdempotencyRecord,
  type ToolName,
} from '../src/index.ts'

const fixturesDir = fileURLToPath(new URL('../fixtures/', import.meta.url))
const samplesDir = fileURLToPath(new URL('../config/samples/', import.meta.url))

interface Fixture {
  kind: string
  description: string
  valid?: boolean
  envelope?: unknown
  manifest?: unknown
  manifests?: unknown[]
  statusValues?: string[]
  expectedIssues?: string[]
  event?: Record<string, unknown>
  invalidTransactionStatus?: string
  metricDefinitions?: unknown[]
  rules?: unknown[]
  registeredOperations?: string[]
  idempotencyKind?: string
  fieldsA?: Record<string, unknown>
  fieldsB?: Record<string, unknown>
  existing?: { state: string; resultRef?: string; taskId?: string }
  expectedDecision?: string
  cases?: { toolName: string; input: unknown; valid: boolean }[]
  operationType?: string
  validPayload?: unknown
  invalidPayload?: unknown
  dshRuntime?: unknown
  business?: Record<string, unknown>
  mutation?: { path: (string | number)[]; value: unknown }
  expectedIssueCode?: string
  validPiiLevel?: string
  invalidPiiLevel?: string
  validRedactionLevel?: string
  invalidRedactionLevel?: string
  value?: unknown
  toolName?: string
  output?: unknown
  allowedTools?: string[]
  expectedBusinessToolCount?: number
  command?: Record<string, unknown>
  publicKeyPem?: string
  signatureValid?: boolean
  canonicalJson?: string
  maxAttachmentBytes?: number
}

const FIXTURE_NAMES = [
  'admin-signature',
  'authorization',
  'component-mapping',
  'config-invalid',
  'config-snapshot',
  'delivery-attempt',
  'event-dto',
  'health-coverage',
  'idempotency-conflict',
  'idempotency-same',
  'log-query',
  'notification-retry',
  'pagination',
  'pii-redaction',
  'preset-policy',
  'proposal-single',
  'recovery',
  'report-narrative',
  'rule-capabilities',
  'rule-unknown',
  'schema-invalid',
  'schema-valid',
  'source-mapping',
  'task-cancel',
  'unknown-coordination',
] as const

function fixture(name: string): Fixture {
  return JSON.parse(readFileSync(join(fixturesDir, `${name}.json`), 'utf8')) as Fixture
}

function sample<T>(name: string): T {
  return load(readFileSync(join(samplesDir, name), 'utf8')) as T
}

function issueCodes(issues: readonly { code: string }[]): string[] {
  return issues.map(issue => issue.code)
}

describe('risk-monitor contract fixtures', () => {
  it('ships the complete fixture set required by 03 §10.1', () => {
    const files = readdirSync(fixturesDir).filter(file => file.endsWith('.json')).map(file => file.replace(/\.json$/u, ''))
    expect(files.sort()).toEqual([...FIXTURE_NAMES].sort())
  })

  it('accepts the valid envelope and rejects the invalid envelope', () => {
    const valid = fixture('schema-valid')
    const invalid = fixture('schema-invalid')
    expect(toolEnvelopeSchema.safeParse(valid.envelope).success).toBe(true)
    const parsed = toolEnvelopeSchema.safeParse(invalid.envelope)
    expect(parsed.success).toBe(false)
    if (!parsed.success) {
      const paths = parsed.error.issues.map(issue => issue.path.join('.'))
      expect(paths).toContain('data')
    }
  })

  it('validates the transaction source mapping manifest', () => {
    const data = fixture('source-mapping')
    const manifest = sourceMappingManifestSchema.parse(data.manifest)
    expect(issueCodes(validateSourceMappingManifest(manifest, data.statusValues ?? []))).toEqual(data.expectedIssues ?? [])
  })

  it('validates all eight component mapping manifests', () => {
    const data = fixture('component-mapping')
    const manifests = (data.manifests ?? []).map(entry => componentMappingManifestSchema.parse(entry))
    expect(manifests).toHaveLength(8)
    expect(issueCodes(validateComponentMappingSet(manifests))).toEqual(data.expectedIssues ?? [])
  })

  it('validates the transaction event DTO and rejects an unknown transaction status', () => {
    const data = fixture('event-dto')
    const event = data.event ?? {}
    expect(eventSchema.safeParse(event).success).toBe(true)
    const payload = event.payload as Record<string, unknown>
    const invalid = { ...event, payload: { ...payload, transactionStatus: data.invalidTransactionStatus } }
    expect(eventSchema.safeParse(invalid).success).toBe(false)
  })

  it('validates the rule set against the closed DSL and metric definitions', () => {
    const data = fixture('rule-capabilities')
    const rules = (data.rules ?? []).map(entry => ruleSchema.parse(entry))
    const issues = validateRuleSet(rules, {
      metricDefinitions: (data.metricDefinitions ?? []) as never,
      registeredOperations: data.registeredOperations ?? [],
    })
    expect(issueCodes(issues)).toEqual(data.expectedIssues ?? [])
  })

  it('hashes equal idempotency fields identically and replays the original result', () => {
    const data = fixture('idempotency-same')
    const fieldsA = (data.fieldsA ?? {}) as Record<string, CanonicalJsonValue>
    const fieldsB = (data.fieldsB ?? {}) as Record<string, CanonicalJsonValue>
    const hashA = computeIdempotencyKeyHash(data.idempotencyKind as never, fieldsA)
    const hashB = computeIdempotencyKeyHash(data.idempotencyKind as never, fieldsB)
    expect(hashA).toBe(hashB)
    const existing: IdempotencyRecord = { hash: hashA, state: data.existing?.state as IdempotencyRecord['state'] }
    if (data.existing?.resultRef !== undefined) existing.resultRef = data.existing.resultRef as string
    const decision = resolveIdempotency(existing, hashA)
    expect(decision.kind).toBe(data.expectedDecision)
  })

  it('detects an idempotency conflict for a different hash under the same key', () => {
    const data = fixture('idempotency-conflict')
    const fieldsA = (data.fieldsA ?? {}) as Record<string, CanonicalJsonValue>
    const fieldsB = (data.fieldsB ?? {}) as Record<string, CanonicalJsonValue>
    const hashA = computeIdempotencyKeyHash(data.idempotencyKind as never, fieldsA)
    const hashB = computeIdempotencyKeyHash(data.idempotencyKind as never, fieldsB)
    expect(hashA).not.toBe(hashB)
    const existing: IdempotencyRecord = { hash: hashA, state: data.existing?.state as IdempotencyRecord['state'] }
    if (data.existing?.resultRef !== undefined) existing.resultRef = data.existing.resultRef as string
    const decision = resolveIdempotency(existing, hashB)
    expect(decision.kind).toBe(data.expectedDecision)
  })

  for (const name of ['authorization', 'pagination', 'report-narrative', 'log-query'] as const) {
    it(`validates tool input cases in ${name}`, () => {
      const data = fixture(name)
      for (const entry of data.cases ?? []) {
        const issues = validateToolInput(entry.toolName as ToolName, entry.input)
        expect(issues.length === 0, `${entry.toolName}: ${JSON.stringify(entry.input)}`).toBe(entry.valid)
      }
    })
  }

  it('rejects a narrative attachment larger than 16 KiB', () => {
    const data = fixture('report-narrative')
    const validCase = (data.cases ?? []).find(entry => entry.valid)
    const input = validCase?.input as { narrativeAttachment: { body: string } }
    const oversized = {
      ...input,
      narrativeAttachment: {
        ...input.narrativeAttachment,
        body: 'x'.repeat((data.maxAttachmentBytes ?? 16384) + 1),
      },
    }
    expect(validateToolInput('generate_risk_reports', oversized).length).toBeGreaterThan(0)
  })

  it('validates UNKNOWN_RESOLVE admin payloads', () => {
    const data = fixture('unknown-coordination')
    expect(validateAdminCommandPayload(data.operationType ?? '', data.validPayload).ok).toBe(true)
    expect(validateAdminCommandPayload(data.operationType ?? '', data.invalidPayload).ok).toBe(false)
  })

  it('validates the DSH runtime and business config samples', () => {
    const data = fixture('config-snapshot')
    dshRuntimeConfigSchema.parse(data.dshRuntime)
    const business = businessConfigSchema.parse(data.business)
    expect(validateBusinessConfig(business)).toEqual([])
  })

  it('reports UNKNOWN_QUERY_SOURCE for the invalid business config mutation', () => {
    const valid = fixture('config-snapshot')
    const invalid = fixture('config-invalid')
    const business = structuredClone(valid.business) as Record<string, unknown>
    let cursor: unknown = business
    const path = invalid.mutation?.path ?? []
    for (const key of path.slice(0, -1)) {
      cursor = (cursor as Record<string, unknown>)[String(key)]
    }
    ;(cursor as Record<string, unknown>)[String(path[path.length - 1])] = invalid.mutation?.value
    const parsed = businessConfigSchema.parse(business)
    const codes = issueCodes(validateBusinessConfig(parsed))
    expect(codes).toContain(invalid.expectedIssueCode)
  })

  it('keeps PII and redaction levels closed', () => {
    const data = fixture('pii-redaction')
    expect(piiLevelSchema.safeParse(data.validPiiLevel).success).toBe(true)
    expect(piiLevelSchema.safeParse(data.invalidPiiLevel).success).toBe(false)
    expect(redactionLevelSchema.safeParse(data.validRedactionLevel).success).toBe(true)
    expect(redactionLevelSchema.safeParse(data.invalidRedactionLevel).success).toBe(false)
  })

  it('validates the delivery attempt object', () => {
    const data = fixture('delivery-attempt')
    expect(deliveryAttemptSchema.safeParse(data.value).success).toBe(true)
  })

  it('validates tool output fixtures', () => {
    for (const name of ['task-cancel', 'health-coverage'] as const) {
      const data = fixture(name)
      expect(validateToolOutput(data.toolName as ToolName, data.output)).toEqual([])
    }
  })

  it('keeps the restricted session allowlist to the eleven tools plus ask_user_question', () => {
    const data = fixture('preset-policy')
    expect(TOOL_NAMES).toHaveLength(11)
    expect(TOOL_NAMES).toHaveLength(data.expectedBusinessToolCount ?? 0)
    expect([...TOOL_NAMES, 'ask_user_question'].sort()).toEqual([...(data.allowedTools ?? [])].sort())
  })

  it('verifies the admin command signature over RFC 8785 canonical bytes', () => {
    const data = fixture('admin-signature')
    const command = adminCommandFileSchema.parse(data.command)
    expect(new TextDecoder().decode(adminSigningBytes(command))).toBe(data.canonicalJson)
    expect(verifyAdminCommandSignature(command, data.publicKeyPem ?? '')).toBe(data.signatureValid)
    const tampered = { ...command, reason: 'tampered' }
    expect(verifyAdminCommandSignature(tampered, data.publicKeyPem ?? '')).toBe(false)
  })

  it('validates the YAML config samples', () => {
    const patch = sample<{ insert?: { id: string; config: unknown }[] }[]>('cordis.patch.yml')
    const entry = patch.flatMap(item => item.insert ?? []).find(item => item.id === 'risk-monitor')
    expect(entry).toBeDefined()
    dshRuntimeConfigSchema.parse(entry?.config)

    const business = businessConfigSchema.parse(sample<unknown>('business-config.yaml'))
    expect(validateBusinessConfig(business)).toEqual([])

    const sourceMapping = sourceMappingManifestSchema.parse(sample<unknown>('source-mapping.yaml'))
    expect(validateSourceMappingManifest(sourceMapping, ['SUCCESS', 'FAILED'])).toEqual([])

    const componentMappings = (sample<unknown[]>('component-mappings.yaml') ?? []).map(entry => componentMappingManifestSchema.parse(entry))
    expect(validateComponentMappingSet(componentMappings)).toEqual([])
  })
})
