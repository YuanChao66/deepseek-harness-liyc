import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  COMPONENTS,
  bindConfigSnapshotId,
  businessConfigSchema,
  componentMappingManifestSchema,
  normalizeConfigSnapshotIds,
  sourceMappingManifestSchema,
  validateBusinessConfig,
  validateComponentMappingManifest,
  validateComponentMappingSet,
  validateConfigSnapshotBinding,
  validateSourceMappingAgainstSchema,
  validateSourceMappingManifest,
  type BusinessConfig,
  type ComponentMappingManifest,
  type SourceMappingManifest,
  type SourceSchema,
} from '../src/index.ts'

function loadYaml(name: string): unknown {
  return load(readFileSync(new URL(`../config/samples/${name}`, import.meta.url), 'utf8'))
}

const sampleConfig = businessConfigSchema.parse(loadYaml('business-config.yaml'))
const sampleSource = sampleConfig.sources[0]!
const sampleManifest = sampleSource.mapping!
const sampleSchema = sampleSource.sourceSchema!
const sampleComponents = sampleConfig.targets[0]!.mapping!

function sourceWithUnknownColumn(column: string): SourceSchema {
  return { ...sampleSchema, columns: [...sampleSchema.columns, { name: column, type: 'string', nullable: true }] }
}

function cloneConfig(): BusinessConfig {
  return structuredClone(sampleConfig)
}

function codes(issues: readonly { code: string }[]): string[] {
  return issues.map(issue => issue.code)
}

describe('source mapping validation against source schema', () => {
  it('accepts the sample manifest against the sample source schema with no unknown columns', () => {
    expect(validateSourceMappingManifest(sampleManifest, sampleSchema.statusValues)).toEqual([])
    const result = validateSourceMappingAgainstSchema(sampleManifest, sampleSchema)
    expect(result.issues).toEqual([])
    expect(result.unknownColumns).toEqual([])
  })

  it('rejects table, column, primary key, event time, type, and precision mismatches', () => {
    const table = validateSourceMappingAgainstSchema({ ...sampleManifest, table: 'other_table' }, sampleSchema)
    expect(codes(table.issues)).toContain('SOURCE_TABLE_MISMATCH')

    const missingEventTime = validateSourceMappingAgainstSchema(
      sampleManifest,
      { ...sampleSchema, columns: sampleSchema.columns.filter(column => column.name !== 'created_at') },
    )
    expect(missingEventTime.issues).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: 'SOURCE_COLUMN_MISSING', path: 'eventTimeColumn' }),
        expect.objectContaining({ code: 'SOURCE_COLUMN_MISSING', path: 'fieldMappings.transactionTime.sourceColumn' }),
      ]),
    )

    const missingPrimaryKey = validateSourceMappingAgainstSchema(
      { ...sampleManifest, primaryKey: ['missing_pk'] },
      sampleSchema,
    )
    expect(missingPrimaryKey.issues).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: 'SOURCE_COLUMN_MISSING', path: 'primaryKey[0]' })]),
    )

    const wrongType = validateSourceMappingAgainstSchema(sampleManifest, {
      ...sampleSchema,
      columns: sampleSchema.columns.map(column => column.name === 'amount' ? { ...column, type: 'int' } : column),
    })
    expect(codes(wrongType.issues)).toContain('FIELD_TYPE_MISMATCH')

    const wrongPrecision = validateSourceMappingAgainstSchema(sampleManifest, {
      ...sampleSchema,
      columns: sampleSchema.columns.map(column => column.name === 'amount' ? { ...column, precision: 10 } : column),
    })
    expect(codes(wrongPrecision.issues)).toContain('FIELD_PRECISION_MISMATCH')
  })

  it('rejects status values the mapping does not cover', () => {
    const result = validateSourceMappingAgainstSchema(sampleManifest, {
      ...sampleSchema,
      statusValues: ['SUCCESS', 'FAILED', 'PENDING'],
    })
    expect(codes(result.issues)).toContain('UNCOVERED_STATUS_VALUE')
  })

  it('reports unknown columns and rejects them under FAIL drift mode', () => {
    const result = validateSourceMappingAgainstSchema(sampleManifest, sourceWithUnknownColumn('extra_col'))
    expect(result.unknownColumns).toEqual(['extra_col'])
    expect(result.issues).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: 'UNKNOWN_SOURCE_COLUMN', path: 'sourceSchema.columns.extra_col' }),
      ]),
    )
  })

  it('quarantines unknown columns above the limit but still reports them', () => {
    const quarantine: SourceMappingManifest = {
      ...sampleManifest,
      schemaDrift: { mode: 'QUARANTINE', maxUnknownColumns: 1 },
    }
    const within = validateSourceMappingAgainstSchema(quarantine, sourceWithUnknownColumn('extra_col'))
    expect(within.issues).toEqual([])
    expect(within.unknownColumns).toEqual(['extra_col'])

    const schema = {
      ...sampleSchema,
      columns: [
        ...sampleSchema.columns,
        { name: 'extra_col', type: 'string', nullable: true },
        { name: 'another_col', type: 'string', nullable: true },
      ],
    }
    const exceeded = validateSourceMappingAgainstSchema(quarantine, schema)
    expect(codes(exceeded.issues)).toContain('UNKNOWN_SOURCE_COLUMNS_EXCEED_LIMIT')
    expect(exceeded.unknownColumns).toEqual(['extra_col', 'another_col'])
  })

  it('rejects unsupported transforms, invalid types, invalid timezones, and PII mismatches', () => {
    const sqlTransform: SourceMappingManifest = {
      ...sampleManifest,
      fieldMappings: sampleManifest.fieldMappings.map(mapping =>
        mapping.targetField === 'transactionType' ? { ...mapping, transform: 'sql:select * from dual' } : mapping,
      ),
    }
    expect(codes(validateSourceMappingManifest(sqlTransform))).toContain('UNSUPPORTED_TRANSFORM')

    const expressionTransform: SourceMappingManifest = {
      ...sampleManifest,
      fieldMappings: sampleManifest.fieldMappings.map(mapping =>
        mapping.targetField === 'scale' ? { ...mapping, transform: 'expression:amount*100' } : mapping,
      ),
    }
    expect(codes(validateSourceMappingManifest(expressionTransform))).toContain('UNSUPPORTED_TRANSFORM')

    const badType: SourceMappingManifest = {
      ...sampleManifest,
      fieldMappings: sampleManifest.fieldMappings.map(mapping =>
        mapping.targetField === 'currency' ? { ...mapping, type: 'xml' } : mapping,
      ),
    }
    expect(codes(validateSourceMappingManifest(badType))).toContain('INVALID_FIELD_TYPE')

    expect(codes(validateSourceMappingManifest({ ...sampleManifest, timezone: 'Mars/Olympus' }))).toContain('INVALID_TIMEZONE')

    const piiMismatch: SourceMappingManifest = {
      ...sampleManifest,
      piiFields: sampleManifest.piiFields.map(field =>
        field.field === 'customerId' ? { ...field, class: 'ACCOUNT' } : field,
      ),
    }
    expect(codes(validateSourceMappingManifest(piiMismatch))).toContain('PII_CLASS_MISMATCH')

    const unknownPii: SourceMappingManifest = {
      ...sampleManifest,
      piiFields: [...sampleManifest.piiFields, { field: 'unmappedField', class: 'CUSTOMER_ID', tokenize: true, retention: '180d' }],
    }
    expect(codes(validateSourceMappingManifest(unknownPii))).toContain('UNKNOWN_PII_FIELD')
  })

  it('rejects duplicate source columns, target fields, status entries, and tombstone without delete columns', () => {
    const duplicateColumn: SourceMappingManifest = {
      ...sampleManifest,
      fieldMappings: sampleManifest.fieldMappings.map(mapping =>
        mapping.targetField === 'currency' ? { ...mapping, sourceColumn: 'type' } : mapping,
      ),
    }
    expect(codes(validateSourceMappingManifest(duplicateColumn))).toContain('DUPLICATE_SOURCE_COLUMN')

    const duplicateTarget: SourceMappingManifest = {
      ...sampleManifest,
      fieldMappings: [...sampleManifest.fieldMappings, { ...sampleManifest.fieldMappings[0]!, sourceColumn: 'currency' }],
    }
    expect(codes(validateSourceMappingManifest(duplicateTarget))).toContain('DUPLICATE_TARGET_FIELD')

    const duplicateStatus: SourceMappingManifest = {
      ...sampleManifest,
      statusMapping: [...sampleManifest.statusMapping, { sourceValue: 'SUCCESS', normalizedValue: 'SUCCESS' }],
    }
    expect(codes(validateSourceMappingManifest(duplicateStatus))).toContain('DUPLICATE_STATUS_MAPPING')

    const tombstone: SourceMappingManifest = { ...sampleManifest, deleteSemantics: 'TOMBSTONE' }
    expect(codes(validateSourceMappingManifest(tombstone))).toContain('TOMBSTONE_MISSING_COLUMNS')
  })

  it('parses eventTimeFormat and nullable or numeric watermark initial values', () => {
    expect(sourceMappingManifestSchema.safeParse({ ...sampleManifest, eventTimeFormat: undefined }).success).toBe(false)
    const numericWatermark = { ...sampleManifest, watermark: { ...sampleManifest.watermark, initialValue: 0 } }
    const nullWatermark = { ...sampleManifest, watermark: { ...sampleManifest.watermark, initialValue: null } }
    expect(sourceMappingManifestSchema.safeParse(numericWatermark).success).toBe(true)
    expect(sourceMappingManifestSchema.safeParse(nullWatermark).success).toBe(true)
  })
})

describe('business config mapping and component coverage validation', () => {
  it('accepts the sample fixture config with source and component mappings', () => {
    expect(validateBusinessConfig(sampleConfig)).toEqual([])
  })

  it('requires mappings and source schemas for enabled sources only', () => {
    const missing: BusinessConfig = cloneConfig()
    missing.sources[0] = { ...missing.sources[0]!, mapping: null, sourceSchema: null }
    expect(codes(validateBusinessConfig(missing))).toEqual(
      expect.arrayContaining(['MISSING_SOURCE_MAPPING', 'SOURCE_SCHEMA_MISSING']),
    )

    const disabled: BusinessConfig = cloneConfig()
    disabled.sources[0] = { ...disabled.sources[0]!, enabled: false, mapping: null, sourceSchema: null }
    expect(validateBusinessConfig(disabled)).toEqual([])
  })

  it('rejects mapping identity mismatches, duplicate mapping ids, and unwhitelisted columns', () => {
    const mismatch: BusinessConfig = cloneConfig()
    const source = mismatch.sources[0]!
    mismatch.sources[0] = {
      ...source,
      mapping: { ...source.mapping!, sourceId: 'other-source' },
      mappingId: 'other-mapping',
    }
    const mismatchCodes = codes(validateBusinessConfig(mismatch))
    expect(mismatchCodes).toContain('MAPPING_SOURCE_MISMATCH')
    expect(mismatchCodes).toContain('MAPPING_ID_MISMATCH')

    const duplicate: BusinessConfig = cloneConfig()
    const target = duplicate.targets[0]!
    duplicate.targets[0] = {
      ...target,
      mapping: target.mapping!.map((manifest, index) =>
        index === 0 ? { ...manifest, mappingId: duplicate.sources[0]!.mapping!.mappingId } : manifest,
      ),
    }
    expect(codes(validateBusinessConfig(duplicate))).toContain('DUPLICATE_MAPPING_ID')

    const whitelist: BusinessConfig = cloneConfig()
    const whitelistSource = whitelist.sources[0]!
    whitelist.sources[0] = {
      ...whitelistSource,
      fieldWhitelist: whitelistSource.fieldWhitelist.filter(column => column !== 'amount'),
    }
    expect(codes(validateBusinessConfig(whitelist))).toContain('SOURCE_COLUMN_NOT_WHITELISTED')
  })

  it('propagates source schema drift issues through business config validation', () => {
    const failing: BusinessConfig = cloneConfig()
    failing.sources[0] = { ...failing.sources[0]!, sourceSchema: sourceWithUnknownColumn('extra_col') }
    const issues = validateBusinessConfig(failing)
    expect(issues).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: 'UNKNOWN_SOURCE_COLUMN',
          path: 'sources.src-mysql-tx.mapping.sourceSchema.columns.extra_col',
        }),
      ]),
    )

    const quarantine: BusinessConfig = cloneConfig()
    const quarantineSource = quarantine.sources[0]!
    quarantine.sources[0] = {
      ...quarantineSource,
      sourceSchema: sourceWithUnknownColumn('extra_col'),
      mapping: { ...quarantineSource.mapping!, schemaDrift: { mode: 'QUARANTINE', maxUnknownColumns: 1 } },
    }
    expect(validateBusinessConfig(quarantine)).toEqual([])
  })

  it('requires component mappings for enabled targets and all eight components in production', () => {
    const missingTargetMapping: BusinessConfig = cloneConfig()
    const target = missingTargetMapping.targets[0]!
    missingTargetMapping.targets[0] = { ...target, mapping: target.mapping!.filter(manifest => manifest.component !== 'JAVA') }
    expect(codes(validateBusinessConfig(missingTargetMapping))).toContain('MISSING_COMPONENT_MAPPING')

    const mismatch: BusinessConfig = cloneConfig()
    const mismatchTarget = mismatch.targets[0]!
    mismatch.targets[0] = {
      ...mismatchTarget,
      mapping: mismatchTarget.mapping!.map((manifest, index) =>
        index === 0 ? { ...manifest, targetId: 'other-target' } : manifest,
      ),
    }
    expect(codes(validateBusinessConfig(mismatch))).toContain('MAPPING_TARGET_MISMATCH')

    const unknownComponent: BusinessConfig = cloneConfig()
    const unknownTarget = unknownComponent.targets[0]!
    unknownComponent.targets[0] = {
      ...unknownTarget,
      components: unknownTarget.components.filter(component => component !== 'APACHE'),
    }
    expect(codes(validateBusinessConfig(unknownComponent))).toContain('UNKNOWN_TARGET_COMPONENT')

    const duplicateComponent: BusinessConfig = cloneConfig()
    const duplicateTarget = duplicateComponent.targets[0]!
    duplicateComponent.targets[0] = {
      ...duplicateTarget,
      mapping: [...duplicateTarget.mapping!, { ...duplicateTarget.mapping![0]!, mappingId: 'cm-java-dup' }],
    }
    expect(codes(validateBusinessConfig(duplicateComponent))).toContain('DUPLICATE_COMPONENT_MAPPING')

    const fixtureSubset: BusinessConfig = cloneConfig()
    const subsetTarget = fixtureSubset.targets[0]!
    fixtureSubset.targets[0] = {
      ...subsetTarget,
      components: ['JAVA'],
      mapping: subsetTarget.mapping!.filter(manifest => manifest.component === 'JAVA'),
    }
    expect(validateBusinessConfig(fixtureSubset)).toEqual([])

    const productionSubset: BusinessConfig = cloneConfig()
    productionSubset.provenance = 'PRODUCTION'
    const prodTarget = productionSubset.targets[0]!
    productionSubset.targets[0] = {
      ...prodTarget,
      components: ['JAVA'],
      mapping: prodTarget.mapping!.filter(manifest => manifest.component === 'JAVA'),
    }
    const productionIssues = validateBusinessConfig(productionSubset).filter(issue => issue.code === 'MISSING_COMPONENT_MAPPING')
    expect(productionIssues).toHaveLength(COMPONENTS.length - 1)
  })
})

describe('component mapping manifest validation', () => {
  it('accepts all eight sample component manifests', () => {
    expect(sampleComponents).toHaveLength(8)
    for (const manifest of sampleComponents) {
      expect(validateComponentMappingManifest(manifest)).toEqual([])
    }
    expect(validateComponentMappingSet(sampleComponents)).toEqual([])
  })

  it('requires failure routing for connect failure, timeout, output limit, and parse failure', () => {
    const base = sampleComponents[0]!
    const missing: ComponentMappingManifest = {
      ...base,
      failureMapping: { connectFailed: 'TASK_ERROR', timeout: 'TASK_ERROR', outputLimit: 'DATA_QUALITY' },
    }
    expect(codes(validateComponentMappingManifest(missing))).toContain('MISSING_FAILURE_MAPPING')

    const invalid: ComponentMappingManifest = {
      ...base,
      failureMapping: { ...base.failureMapping, timeout: 'IGNORED' },
    }
    expect(codes(validateComponentMappingManifest(invalid))).toContain('INVALID_FAILURE_MAPPING')

    const unknownKey: ComponentMappingManifest = {
      ...base,
      failureMapping: { ...base.failureMapping, other: 'TASK_ERROR' },
    }
    expect(codes(validateComponentMappingManifest(unknownKey))).toContain('UNKNOWN_FAILURE_MAPPING_KEY')
  })

  it('matches metric keys ignoring case, spaces, underscores, and hyphens', () => {
    const tomcat = sampleComponents.find(manifest => manifest.component === 'TOMCAT')!
    const normalized: ComponentMappingManifest = {
      ...tomcat,
      requiredMetrics: tomcat.requiredMetrics.map(metric =>
        metric.metricKey === 'Thread Pool' ? { ...metric, metricKey: 'thread_pool' } : metric.metricKey === '5xx' ? { ...metric, metricKey: '5XX' } : metric,
      ),
    }
    expect(validateComponentMappingManifest(normalized)).toEqual([])

    const missing: ComponentMappingManifest = {
      ...tomcat,
      requiredMetrics: tomcat.requiredMetrics.filter(metric => metric.metricKey !== 'QPS'),
    }
    expect(codes(validateComponentMappingManifest(missing))).toContain('MISSING_COMPONENT_METRIC')

    const notRequired: ComponentMappingManifest = {
      ...tomcat,
      requiredMetrics: tomcat.requiredMetrics.map(metric => metric.metricKey === 'QPS' ? { ...metric, required: false } : metric),
    }
    expect(codes(validateComponentMappingManifest(notRequired))).toContain('COMPONENT_METRIC_NOT_REQUIRED')

    const duplicate: ComponentMappingManifest = {
      ...tomcat,
      requiredMetrics: [...tomcat.requiredMetrics, { ...tomcat.requiredMetrics[0]!, metricKey: 'threadpool' }],
    }
    expect(codes(validateComponentMappingManifest(duplicate))).toContain('DUPLICATE_COMPONENT_METRIC')
  })

  it('validates source reference objects against collection mode and template ids', () => {
    const base = sampleComponents[0]!
    const valid: ComponentMappingManifest = {
      ...base,
      sourceReference: { type: 'SSH_TEMPLATE', id: base.commandTemplateId! },
    }
    expect(validateComponentMappingManifest(valid)).toEqual([])

    const wrongType: ComponentMappingManifest = {
      ...base,
      sourceReference: { type: 'HTTP_TEMPLATE', id: base.commandTemplateId! },
    }
    expect(codes(validateComponentMappingManifest(wrongType))).toContain('SOURCE_REFERENCE_MODE_MISMATCH')

    const wrongId: ComponentMappingManifest = {
      ...base,
      sourceReference: { type: 'SSH_TEMPLATE', id: 'other-template' },
    }
    expect(codes(validateComponentMappingManifest(wrongId))).toContain('SOURCE_REFERENCE_TEMPLATE_MISMATCH')
  })

  it('requires HTTPS HTTP endpoints without embedded credentials or invalid URLs', () => {
    const tomcat = sampleComponents.find(manifest => manifest.component === 'TOMCAT')!
    expect(codes(validateComponentMappingManifest({ ...tomcat, endpointRef: 'http://app-1:8080/metrics' }))).toContain('HTTP_ENDPOINT_REQUIRES_TLS')
    expect(codes(validateComponentMappingManifest({ ...tomcat, endpointRef: 'https://user:pass@app-1/metrics' }))).toContain('HTTP_ENDPOINT_EMBEDDED_CREDENTIALS')
    expect(codes(validateComponentMappingManifest({ ...tomcat, endpointRef: 'https://[bad' }))).toContain('INVALID_HTTP_ENDPOINT')
    expect(validateComponentMappingManifest({ ...tomcat, endpointRef: 'endpoint-ref/http-app-1' })).toEqual([])
  })

  it('rejects duplicate component manifests in a set', () => {
    const duplicate = { ...sampleComponents[0]!, mappingId: 'cm-java-dup' }
    expect(codes(validateComponentMappingSet([...sampleComponents, duplicate]))).toContain('DUPLICATE_COMPONENT_MAPPING')
  })

  it('parses numeric sample intervals and failure mapping records', () => {
    expect(componentMappingManifestSchema.safeParse({ ...sampleComponents[0]!, sampleInterval: 60 }).success).toBe(true)
    expect(componentMappingManifestSchema.safeParse({ ...sampleComponents[0]!, sampleInterval: 0 }).success).toBe(false)
    expect(componentMappingManifestSchema.safeParse({ ...sampleComponents[0]!, failureMapping: {} }).success).toBe(true)
  })
})

describe('config snapshot binding', () => {
  it('stamps every source and manifest with the snapshot id and clears it on normalization', () => {
    const bound = bindConfigSnapshotId(sampleConfig, 'config_7')
    expect(bound.sources[0]!.configSnapshotId).toBe('config_7')
    expect(bound.sources[0]!.mapping!.configSnapshotId).toBe('config_7')
    for (const manifest of bound.targets[0]!.mapping!) {
      expect(manifest.configSnapshotId).toBe('config_7')
    }
    expect(validateConfigSnapshotBinding(bound, 'config_7')).toEqual([])
    const mismatches = validateConfigSnapshotBinding(bound, 'config_8')
    expect(mismatches.length).toBe(1 + 1 + sampleComponents.length)
    expect(codes(mismatches)).toEqual(mismatches.map(() => 'CONFIG_SNAPSHOT_BINDING_MISMATCH'))

    const cleared = normalizeConfigSnapshotIds(bound)
    expect(cleared.sources[0]!.configSnapshotId).toBeNull()
    expect(cleared.sources[0]!.mapping!.configSnapshotId).toBeNull()
    expect(cleared.targets[0]!.mapping![0]!.configSnapshotId).toBeNull()
    expect(normalizeConfigSnapshotIds(cleared)).toEqual(cleared)
  })

  it('does not add mapping fields to a source that has no mapping', () => {
    const config = cloneConfig()
    config.sources[0] = { ...config.sources[0]!, enabled: false, mapping: undefined, sourceSchema: undefined }
    const bound = bindConfigSnapshotId(config, 'config_1')
    expect('mapping' in bound.sources[0]!).toBe(false)
    expect(bound.sources[0]!.configSnapshotId).toBe('config_1')
  })
})
