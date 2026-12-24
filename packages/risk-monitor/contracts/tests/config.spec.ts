import { describe, expect, it } from 'vitest'
import {
  COMPONENT_REQUIRED_METRICS,
  COMPONENTS,
  businessConfigSchema,
  componentMappingManifestSchema,
  dshRuntimeConfigSchema,
  scoringConfigSchema,
  sourceMappingManifestSchema,
  validateBusinessConfig,
  validateComponentMappingManifest,
  validateComponentMappingSet,
  validateProposalCatalog,
  validateRuleSet,
  validateScoringConfig,
  validateSourceMappingManifest,
  type BusinessConfig,
  type ComponentMappingManifest,
  type MetricProfileConfig,
  type ScoringConfig,
  type SourceMappingManifest,
} from '../src/index.ts'

const runtimeConfig = {
  enabled: true,
  dataDir: './data/risk-monitor',
  sqlitePath: './data/risk-monitor/risk-monitor.sqlite',
  businessConfigPath: './config/risk-monitor.yml',
  scheduler: { enabled: true },
  admin: {
    authMode: 'SIGNATURE',
    commandDir: './data/risk-monitor/admin/commands',
    acl: 'admin-only',
    allowedCommands: ['CONFIG_RELOAD', 'TASK_CANCEL'],
    signingKeyRef: 'RISK_MONITOR_ADMIN_KEY',
    clockSkewSeconds: 300,
    nonceTtlSeconds: 600,
  },
  notification: { agentTarget: { sessionId: 'session-1' } },
  logLevel: 'INFO',
  logging: { maxFileBytes: 1048576, maxFiles: 5 },
}

const metricDefinitions: MetricProfileConfig['metrics'] = [
  {
    metricKey: 'login_fail_count',
    version: '1',
    type: 'COUNTER',
    unit: 'count',
    precision: 0,
    aggregation: 'SUM',
    inputRefs: [],
    status: 'ACTIVE',
  },
  {
    metricKey: 'login_volume',
    version: '1',
    type: 'COUNTER',
    unit: 'count',
    precision: 0,
    aggregation: 'SUM',
    inputRefs: [],
    status: 'ACTIVE',
  },
  {
    metricKey: 'login_fail_rate',
    version: '1',
    type: 'DERIVED',
    unit: 'ratio',
    precision: 4,
    aggregation: 'AVG',
    formulaRef: 'login_fail_count/login_volume',
    inputRefs: ['login_fail_count', 'login_volume'],
    status: 'ACTIVE',
  },
]

const businessConfig: BusinessConfig = {
  schemaVersion: '1.0',
  provenance: 'TEST_FIXTURE',
  schedule: {
    scheduleId: 'default',
    timezone: 'Asia/Shanghai',
    trigger: { mode: 'rrule', rrule: 'FREQ=MINUTELY;INTERVAL=5' },
    window: '5m',
    missedWindowPolicy: 'MARK_MISSED',
    catchUpPolicy: 'LATEST_ONLY',
    enabled: true,
  },
  concurrency: {
    global: 8,
    collection: 3,
    evaluation: 2,
    notification: 1,
    report: 1,
  },
  sources: [
    {
      sourceId: 'biz-mysql',
      sourceType: 'MYSQL',
      endpointRef: 'env:RISK_MONITOR_MYSQL_ENDPOINT',
      credentialRef: 'RISK_MONITOR_MYSQL',
      queryTemplateId: 'login-query',
      mappingId: 'login-mapping',
      timeoutMs: 5000,
      maxRows: 10000,
      maxBytes: 1048576,
      readOnly: true,
      fieldWhitelist: [
        'id', 'subject_id', 'account_id', 'auth_result', 'source_ip', 'channel', 'application_id', 'event_time', 'updated_at',
      ],
      enabled: true,
      mapping: {
        mappingId: 'login-mapping',
        version: '1',
        sourceId: 'biz-mysql',
        eventType: 'LOGIN',
        table: 'login_events',
        primaryKey: ['id'],
        eventTimeColumn: 'event_time',
        eventTimeFormat: 'Asia/Shanghai timestamp',
        sourceVersionColumn: 'updated_at',
        watermark: { type: 'TIMESTAMP', column: 'updated_at', initialValue: '1970-01-01T00:00:00.000Z', overlapMs: 5000 },
        deleteSemantics: 'NONE',
        statusMapping: [
          { sourceValue: 'OK', normalizedValue: 'SUCCESS' },
          { sourceValue: 'FAIL', normalizedValue: 'AUTH_FAILURE' },
        ],
        fieldMappings: [
          { sourceColumn: 'subject_id', targetField: 'subjectId', type: 'string', transform: 'trim', required: true, piiClass: 'SUBJECT' },
          { sourceColumn: 'account_id', targetField: 'accountId', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
          { sourceColumn: 'auth_result', targetField: 'authResult', type: 'enum', transform: 'statusMapping', required: true, piiClass: 'NONE' },
          { sourceColumn: 'source_ip', targetField: 'sourceIp', type: 'string', transform: 'trim', required: true, piiClass: 'SUBJECT' },
          { sourceColumn: 'channel', targetField: 'channel', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
          { sourceColumn: 'application_id', targetField: 'applicationId', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
        ],
        piiFields: [
          { field: 'subjectId', class: 'SUBJECT', tokenize: true, retention: '90d' },
          { field: 'sourceIp', class: 'SUBJECT', tokenize: true, retention: '90d' },
        ],
        schemaDrift: { mode: 'QUARANTINE', maxUnknownColumns: 0 },
        timezone: 'Asia/Shanghai',
        configSnapshotId: null,
      },
      sourceSchema: {
        table: 'login_events',
        statusValues: ['OK', 'FAIL'],
        columns: [
          { name: 'id', type: 'string', nullable: false },
          { name: 'subject_id', type: 'string', nullable: false },
          { name: 'account_id', type: 'string', nullable: false },
          { name: 'auth_result', type: 'enum', nullable: false },
          { name: 'source_ip', type: 'string', nullable: false },
          { name: 'channel', type: 'string', nullable: false },
          { name: 'application_id', type: 'string', nullable: false },
          { name: 'event_time', type: 'datetime', nullable: false },
          { name: 'updated_at', type: 'datetime', nullable: false },
        ],
      },
    },
    {
      sourceId: 'app-log-mysql',
      sourceType: 'MYSQL_LOG_TABLE',
      endpointRef: 'env:RISK_MONITOR_LOG_MYSQL_ENDPOINT',
      credentialRef: 'RISK_MONITOR_LOG_MYSQL',
      queryTemplateId: 'app-log-query',
      mappingId: 'app-log-mapping',
      timeoutMs: 5000,
      maxRows: 5000,
      maxBytes: 1048576,
      readOnly: true,
      fieldWhitelist: ['id', 'application_id', 'ts', 'level', 'logger', 'message'],
      enabled: true,
      mapping: {
        mappingId: 'app-log-mapping',
        version: '1',
        sourceId: 'app-log-mysql',
        eventType: 'APPLICATION_LOG',
        table: 'app_logs',
        primaryKey: ['id'],
        eventTimeColumn: 'ts',
        eventTimeFormat: 'UTC timestamp',
        watermark: { type: 'TIMESTAMP', column: 'ts', initialValue: '1970-01-01T00:00:00.000Z', overlapMs: 60000 },
        deleteSemantics: 'NONE',
        statusMapping: [],
        fieldMappings: [
          { sourceColumn: 'application_id', targetField: 'applicationId', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
          { sourceColumn: 'ts', targetField: 'timestamp', type: 'datetime', transform: 'toUtcIso', required: true, piiClass: 'NONE' },
          { sourceColumn: 'level', targetField: 'level', type: 'enum', transform: 'none', required: true, piiClass: 'NONE' },
          { sourceColumn: 'logger', targetField: 'logger', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
          { sourceColumn: 'message', targetField: 'message', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
        ],
        piiFields: [],
        schemaDrift: { mode: 'QUARANTINE', maxUnknownColumns: 0 },
        timezone: 'UTC',
        configSnapshotId: null,
      },
      sourceSchema: {
        table: 'app_logs',
        columns: [
          { name: 'id', type: 'string', nullable: false },
          { name: 'application_id', type: 'string', nullable: false },
          { name: 'ts', type: 'datetime', nullable: false },
          { name: 'level', type: 'enum', nullable: false },
          { name: 'logger', type: 'string', nullable: false },
          { name: 'message', type: 'string', nullable: false },
        ],
      },
    },
  ],
  targets: [
    {
      targetId: 'app-1',
      hostRef: 'host:app-1',
      components: ['JAVA', 'TOMCAT'],
      enabled: true,
      mapping: [componentManifest('JAVA'), componentManifest('TOMCAT')],
    },
  ],
  commandTemplates: [
    {
      commandTemplateId: 'template-java',
      version: '1',
      command: ['cat', '/opt/risk-monitor/metrics/java.json'],
      params: [],
      readOnly: true,
      timeoutMs: 5000,
      maxBytes: 65536,
    },
    {
      commandTemplateId: 'template-tomcat',
      version: '1',
      command: ['cat', '/opt/risk-monitor/metrics/tomcat.json'],
      params: [],
      readOnly: true,
      timeoutMs: 5000,
      maxBytes: 65536,
    },
  ],
  ssh: {
    connectTimeoutMs: 5000,
    maxConcurrentConnections: 4,
    maxAttempts: 2,
    retryBackoffMs: 200,
    endpoints: [
      {
        endpointRef: 'host:java',
        host: '127.0.0.1',
        port: 22,
        username: 'risk-monitor',
        hostKeyFingerprints: ['SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'],
      },
      {
        endpointRef: 'host:tomcat',
        host: '127.0.0.1',
        port: 22,
        username: 'risk-monitor',
        hostKeyFingerprints: ['SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'],
      },
    ],
  },
  metricProfiles: [
    {
      metricProfileId: 'default-metrics',
      metrics: metricDefinitions,
    },
  ],
  ruleProfiles: [
    {
      ruleProfileId: 'default-rules',
      version: '1',
      status: 'ACTIVE',
      rules: [
        {
          ruleId: 'r-login-fail',
          version: '1',
          name: 'High login failure rate',
          category: 'BR-001',
          entityType: 'RISK_EVENT',
          when: { kind: 'threshold', metric: 'login_fail_rate', op: 'gte', value: 0.5 },
          score: 60,
          priority: 50,
          proposalType: 'ACCOUNT_REVIEW',
          enabled: true,
        },
      ],
    },
  ],
  scoring: {
    scoreFormulaVersion: '1',
    multiHitBonus: { byRiskType: {} },
    severityBands: [
      { minScore: 0, severity: 'INFO' },
      { minScore: 20, severity: 'LOW' },
      { minScore: 40, severity: 'MEDIUM' },
      { minScore: 60, severity: 'HIGH' },
      { minScore: 80, severity: 'CRITICAL' },
    ],
  },
  risk: { requiredNoHitWindows: 2, dataQualityRequired: 'NORMAL' },
  proposalExpiry: { submittedTtl: '7d', sweepInterval: '1m' },
  httpTemplates: [],
  proposalCatalog: [
    { category: 'ACCOUNT', proposalTypes: ['ACCOUNT_REVIEW', 'ACCOUNT_LOCK'], allowedTargets: ['ACCOUNT'] },
    { category: 'GENERAL', proposalTypes: ['ESCALATE'], allowedTargets: ['SERVICE', 'ACCOUNT'] },
  ],
  notification: {
    types: ['CYCLE_COMPLETED', 'RISK_ALERT', 'COVERAGE_ALERT', 'DELIVERY_FAILURE'],
    webhook: { endpointRef: 'env:RISK_MONITOR_WEBHOOK_ENDPOINT', credentialRef: null, enabled: true, timeoutMs: 5000 },
    retry: { maxAttempts: 3, backoffSeconds: 30 },
    dedupeWindowSeconds: 300,
  },
  retention: { factsDays: 180, evidenceDays: 365, proposalDays: 365, reportDays: 365, auditDays: 730 },
  pii: {
    classes: [
      { piiClass: 'SUBJECT', fields: ['sourceIp', 'subjectId'], redaction: 'TOKENIZE', retentionDays: 90 },
    ],
  },
  queries: {
    templates: [
      {
        queryTemplateId: 'login-query',
        sourceId: 'biz-mysql',
        template: 'SELECT subject_id, account_id, auth_result, source_ip, channel, application_id FROM login_events WHERE event_time >= ? AND event_time < ?',
        fieldWhitelist: ['subject_id', 'account_id', 'auth_result', 'source_ip', 'channel', 'application_id'],
        timeColumn: 'event_time',
      },
      {
        queryTemplateId: 'app-log-query',
        sourceId: 'app-log-mysql',
        template: 'SELECT ts, level, logger, message, application_id, trace_id FROM app_logs WHERE ts >= ? AND ts < ?',
        fieldWhitelist: ['ts', 'level', 'logger', 'message', 'application_id', 'trace_id'],
        timeColumn: 'ts',
      },
    ],
    limits: {
      risksDefault: 50,
      risksMax: 200,
      logsDefault: 100,
      logsMax: 500,
      logsMaxBytes: 2097152,
      logsMaxRangeSeconds: 86400,
      risksSyncMs: 5000,
      logsSyncMs: 10000,
      otherSyncMs: 5000,
      asyncCreateMs: 5000,
    },
    sortWhitelist: ['UPDATED_DESC', 'CREATED_DESC', 'SEVERITY_DESC'],
  },
  reportTrigger: {
    enabled: true,
    triggers: { newRisk: true, cycleCompleted: true, recovery: true, manualClose: true },
  },
  logSources: [],
}

const transactionManifest: SourceMappingManifest = {
  mappingId: 'login-mapping',
  version: '1',
  sourceId: 'biz-mysql',
  eventType: 'LOGIN',
  table: 'login_events',
  primaryKey: ['id'],
  eventTimeColumn: 'event_time',
  eventTimeFormat: 'Asia/Shanghai timestamp',
  sourceVersionColumn: 'updated_at',
  watermark: { type: 'TIMESTAMP', column: 'updated_at', initialValue: '1970-01-01T00:00:00.000Z', overlapMs: 5000 },
  deleteSemantics: 'NONE',
  statusMapping: [
    { sourceValue: 'OK', normalizedValue: 'SUCCESS' },
    { sourceValue: 'FAIL', normalizedValue: 'AUTH_FAILURE' },
  ],
  fieldMappings: [
    { sourceColumn: 'subject_id', targetField: 'subjectId', type: 'string', transform: 'trim', required: true, piiClass: 'SUBJECT' },
    { sourceColumn: 'account_id', targetField: 'accountId', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
    { sourceColumn: 'auth_result', targetField: 'authResult', type: 'enum', transform: 'statusMapping', required: true, piiClass: 'NONE' },
    { sourceColumn: 'source_ip', targetField: 'sourceIp', type: 'string', transform: 'trim', required: true, piiClass: 'SUBJECT' },
    { sourceColumn: 'channel', targetField: 'channel', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
    { sourceColumn: 'application_id', targetField: 'applicationId', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
  ],
  piiFields: [
    { field: 'subjectId', class: 'SUBJECT', tokenize: true, retention: '90d' },
    { field: 'sourceIp', class: 'SUBJECT', tokenize: true, retention: '90d' },
  ],
  schemaDrift: { mode: 'QUARANTINE', maxUnknownColumns: 0 },
  timezone: 'Asia/Shanghai',
}

function componentManifest(component: ComponentMappingManifest['component']): ComponentMappingManifest {
  return {
    mappingId: `mapping-${component.toLowerCase()}`,
    version: '1',
    component,
    targetId: 'app-1',
    collectionMode: 'SSH',
    endpointRef: `host:${component.toLowerCase()}`,
    credentialRef: 'RISK_MONITOR_SSH',
    commandTemplateId: `template-${component.toLowerCase()}`,
    parserId: `parser-${component.toLowerCase()}`,
    parserVersion: '1',
    requiredMetrics: COMPONENT_REQUIRED_METRICS[component].map(metricKey => ({
      metricKey,
      unit: 'count',
      aggregation: 'AVG' as const,
      window: '1m',
      required: true,
    })),
    failureMapping: { connectFailed: 'TASK_ERROR', timeout: 'TASK_ERROR', outputLimit: 'DATA_QUALITY', parseFailed: 'DATA_QUALITY' },
    sampleInterval: '1m',
    timeoutMs: 5000,
    maxBytes: 65536,
    sourceReference: `metric:${component.toLowerCase()}`,
  }
}

describe('DSH runtime config', () => {
  it('accepts runtime-only settings and rejects business values', () => {
    expect(dshRuntimeConfigSchema.safeParse(runtimeConfig).success).toBe(true)
    expect(dshRuntimeConfigSchema.safeParse({ ...runtimeConfig, rules: [] }).success).toBe(false)
    expect(dshRuntimeConfigSchema.safeParse({ ...runtimeConfig, tenantId: 'tenant-1' }).success).toBe(false)
    expect(dshRuntimeConfigSchema.safeParse({ ...runtimeConfig, admin: { ...runtimeConfig.admin, authMode: 'PASSWORD' } }).success).toBe(false)
    expect(
      dshRuntimeConfigSchema.safeParse({ ...runtimeConfig, admin: { ...runtimeConfig.admin, allowedCommands: [] } }).success,
    ).toBe(false)
  })

  it('defaults admin clock skew and nonce TTL', () => {
    const { clockSkewSeconds: _clock, nonceTtlSeconds: _ttl, ...admin } = runtimeConfig.admin
    const parsed = dshRuntimeConfigSchema.parse({ ...runtimeConfig, admin })
    expect(parsed.admin.clockSkewSeconds).toBe(300)
    expect(parsed.admin.nonceTtlSeconds).toBe(600)
  })

  it('accepts only POSIX credential reference names for admin.signingKeyRef', () => {
    const nullKey = { ...runtimeConfig, admin: { ...runtimeConfig.admin, signingKeyRef: null } }
    expect(dshRuntimeConfigSchema.safeParse(nullKey).success).toBe(true)
    for (const signingKeyRef of [
      'plaintext-secret-value',
      'postgres://user:password@host/db',
      'credential-ref/admin-signing-key',
      '-----BEGIN PRIVATE KEY-----',
      'RISK_MONITOR_ADMIN_KEY with spaces',
    ]) {
      expect(
        dshRuntimeConfigSchema.safeParse({ ...runtimeConfig, admin: { ...runtimeConfig.admin, signingKeyRef } }).success,
        signingKeyRef,
      ).toBe(false)
    }
  })
})

describe('business config', () => {
  it('parses and validates a complete business config', () => {
    const parsed = businessConfigSchema.parse(businessConfig)
    expect(validateBusinessConfig(parsed)).toEqual([])
    expect(businessConfigSchema.safeParse({ ...businessConfig, admin: {} }).success).toBe(false)
    expect(businessConfigSchema.safeParse({ ...businessConfig, tenantId: 'tenant-1' }).success).toBe(false)
  })

  it('requires five positive integer concurrency budgets and rejects unknown keys', () => {
    const { concurrency: _concurrency, ...withoutConcurrency } = businessConfig
    expect(businessConfigSchema.safeParse(withoutConcurrency).success).toBe(false)
    for (const bad of [
      { ...businessConfig.concurrency, global: 0 },
      { ...businessConfig.concurrency, collection: -1 },
      { ...businessConfig.concurrency, evaluation: 1.5 },
      { global: 8, collection: 3, evaluation: 2, notification: 1 },
      { ...businessConfig.concurrency, extra: 1 },
    ]) {
      expect(businessConfigSchema.safeParse({ ...businessConfig, concurrency: bad }).success).toBe(false)
    }
    const parsed = businessConfigSchema.parse(businessConfig)
    expect(parsed.concurrency).toEqual({ global: 8, collection: 3, evaluation: 2, notification: 1, report: 1 })
  })

  it('accepts an optional late-data policy and defaults version retention to two', () => {
    const withoutLateData = businessConfigSchema.parse(businessConfig)
    expect(withoutLateData.lateData).toBeUndefined()
    const withThreshold = businessConfigSchema.parse({
      ...businessConfig,
      lateData: { threshold: '1h' },
    })
    expect(withThreshold.lateData).toEqual({ threshold: '1h', recalcVersionRetention: 2 })
    const explicit = businessConfigSchema.parse({
      ...businessConfig,
      lateData: { threshold: '30m', recalcVersionRetention: 3 },
    })
    expect(explicit.lateData).toEqual({ threshold: '30m', recalcVersionRetention: 3 })
  })

  it('rejects an invalid late-data threshold or retention limit', () => {
    expect(businessConfigSchema.safeParse({ ...businessConfig, lateData: { threshold: '0m' } }).success).toBe(false)
    expect(businessConfigSchema.safeParse({ ...businessConfig, lateData: { threshold: '1h', recalcVersionRetention: 0 } }).success).toBe(false)
    expect(businessConfigSchema.safeParse({ ...businessConfig, lateData: { threshold: '1h', extra: true } }).success).toBe(false)
  })

  it('defaults the risk recovery policy and rejects invalid values', () => {
    const { risk: _risk, ...withoutRisk } = businessConfig
    const defaults = businessConfigSchema.parse(withoutRisk)
    expect(defaults.risk).toEqual({ requiredNoHitWindows: 2, dataQualityRequired: 'NORMAL' })
    const explicit = businessConfigSchema.parse({
      ...businessConfig,
      risk: { requiredNoHitWindows: 3, dataQualityRequired: 'NORMAL' },
    })
    expect(explicit.risk).toEqual({ requiredNoHitWindows: 3, dataQualityRequired: 'NORMAL' })
    for (const bad of [
      { requiredNoHitWindows: 0 },
      { requiredNoHitWindows: -1 },
      { requiredNoHitWindows: 1.5 },
      { requiredNoHitWindows: '2' },
      { dataQualityRequired: 'STALE' },
      { dataQualityRequired: 'NORMAL', extra: true },
    ]) {
      expect(businessConfigSchema.safeParse({ ...businessConfig, risk: bad }).success).toBe(false)
    }
  })

  it('rejects non-POSIX credential reference values', () => {
    const invalidRefs = [
      'plaintext-secret-value',
      'postgres://user:password@host/db',
      'credential-ref/mysql-ro',
      '-----BEGIN PRIVATE KEY-----',
      'sk-live-test-only-value',
    ]
    for (const credentialRef of invalidRefs) {
      const brokenSource = {
        ...businessConfig,
        sources: [{ ...businessConfig.sources[0]!, credentialRef }],
      }
      expect(businessConfigSchema.safeParse(brokenSource).success, `source ${credentialRef}`).toBe(false)
      const brokenWebhook = {
        ...businessConfig,
        notification: {
          ...businessConfig.notification,
          webhook: { ...businessConfig.notification.webhook, credentialRef },
        },
      }
      expect(businessConfigSchema.safeParse(brokenWebhook).success, `webhook ${credentialRef}`).toBe(false)
      const brokenTarget = {
        ...businessConfig,
        targets: [{ ...businessConfig.targets[0]!, credentialRef }],
      }
      expect(businessConfigSchema.safeParse(brokenTarget).success, `target ${credentialRef}`).toBe(false)
    }
  })

  it('accepts target credential references and rejects non-POSIX component mapping references', () => {
    const withTargetRef = {
      ...businessConfig,
      targets: [{ ...businessConfig.targets[0]!, credentialRef: 'RISK_MONITOR_SSH_RO' }],
    }
    expect(businessConfigSchema.safeParse(withTargetRef).success).toBe(true)
    const withoutTargetRef = {
      ...businessConfig,
      targets: [{ ...businessConfig.targets[0]!, credentialRef: null }],
    }
    expect(businessConfigSchema.safeParse(withoutTargetRef).success).toBe(true)
    expect(componentMappingManifestSchema.safeParse({
      ...componentManifest('JAVA'),
      credentialRef: 'plaintext-secret-value',
    }).success).toBe(false)
    expect(componentMappingManifestSchema.safeParse({
      ...componentManifest('JAVA'),
      credentialRef: 'RISK_MONITOR_SSH_RO',
    }).success).toBe(true)
  })

  it('rejects invalid scoring bands and proposal catalogs', () => {
    expect(
      validateScoringConfig({
        scoreFormulaVersion: '1',
        multiHitBonus: { byRiskType: {} },
        severityBands: [
          { minScore: 20, severity: 'LOW' },
          { minScore: 20, severity: 'MEDIUM' },
        ],
      }).map(issue => issue.code),
    ).toEqual(expect.arrayContaining(['SCORING_BANDS_COVERAGE', 'SCORING_BANDS_ORDER']))
    expect(
      validateProposalCatalog([
        { category: 'ACCOUNT', proposalTypes: ['IP_BLOCK'], allowedTargets: ['ACCOUNT'] },
        { category: 'ACCOUNT', proposalTypes: ['ACCOUNT_REVIEW'], allowedTargets: ['ACCOUNT'] },
      ]).map(issue => issue.code),
    ).toEqual(expect.arrayContaining(['INVALID_PROPOSAL_TYPE', 'DUPLICATE_PROPOSAL_CATEGORY']))
  })

  it('defaults the proposal expiry policy and requires allowed targets in the catalog', () => {
    expect(businessConfigSchema.parse(businessConfig).proposalExpiry).toEqual({ submittedTtl: '7d', sweepInterval: '1m' })
    expect(() =>
      businessConfigSchema.parse({
        ...businessConfig,
        proposalCatalog: [{ category: 'GENERAL', proposalTypes: ['ESCALATE'] }],
      }),
    ).toThrow()
    expect(() =>
      businessConfigSchema.parse({
        ...businessConfig,
        proposalExpiry: { submittedTtl: 'forever' },
      }),
    ).toThrow()
  })

  it('parses per-risk-type multi-hit bonuses with a default and 0-20 bounds', () => {
    const bands: ScoringConfig['severityBands'] = [
      { minScore: 0, severity: 'INFO' },
      { minScore: 20, severity: 'LOW' },
      { minScore: 40, severity: 'MEDIUM' },
      { minScore: 60, severity: 'HIGH' },
      { minScore: 80, severity: 'CRITICAL' },
    ]
    expect(scoringConfigSchema.parse({ scoreFormulaVersion: '1', severityBands: bands }).multiHitBonus)
      .toEqual({ byRiskType: {} })
    expect(scoringConfigSchema.parse({
      scoreFormulaVersion: '1',
      multiHitBonus: { byRiskType: { 'BR-001': 0, APP_LOG_ERROR: 20 } },
      severityBands: bands,
    }).multiHitBonus.byRiskType).toEqual({ 'BR-001': 0, APP_LOG_ERROR: 20 })
    for (const byRiskType of [
      { 'BR-001': -1 },
      { 'BR-001': 21 },
      { 'BR-001': 1.5 },
      { 'BR-999': 10 },
    ]) {
      expect(scoringConfigSchema.safeParse({
        scoreFormulaVersion: '1',
        multiHitBonus: { byRiskType },
        severityBands: bands,
      }).success).toBe(false)
    }
    expect(validateScoringConfig({
      scoreFormulaVersion: '1',
      multiHitBonus: { byRiskType: { 'BR-001': 21 } },
      severityBands: bands,
    }).map(issue => issue.code)).toContain('SCORING_MULTI_HIT_BONUS')
  })

  it('rejects unknown references and invalid rules in a business config', () => {
    const broken: BusinessConfig = {
      ...businessConfig,
      sources: [
        { ...businessConfig.sources[0]!, queryTemplateId: 'missing-template' },
        ...businessConfig.sources.slice(1),
      ],
      ruleProfiles: [
        {
          ...businessConfig.ruleProfiles[0]!,
          rules: [
            {
              ...businessConfig.ruleProfiles[0]!.rules[0]!,
              when: { kind: 'threshold', metric: 'unknown_metric', op: 'gt', value: 1 },
            },
          ],
        },
      ],
    }
    const codes = validateBusinessConfig(broken).map(issue => issue.code)
    expect(codes).toContain('UNKNOWN_QUERY_TEMPLATE')
    expect(codes).toContain('UNKNOWN_METRIC_REF')
  })

  it('rejects duplicate IDs and query templates pointing at unknown sources', () => {
    const broken: BusinessConfig = {
      ...businessConfig,
      sources: [...businessConfig.sources, businessConfig.sources[0]!],
      queries: {
        ...businessConfig.queries,
        templates: [
          ...businessConfig.queries.templates,
          { ...businessConfig.queries.templates[0]!, queryTemplateId: 'orphan', sourceId: 'no-source' },
        ],
      },
    }
    const codes = validateBusinessConfig(broken).map(issue => issue.code)
    expect(codes).toContain('DUPLICATE_SOURCE_ID')
    expect(codes).toContain('UNKNOWN_QUERY_SOURCE')
  })

  it('defaults the query sort whitelist and report trigger flags', () => {
    const parsed = businessConfigSchema.parse({
      ...businessConfig,
      queries: {
        templates: businessConfig.queries.templates,
        limits: businessConfig.queries.limits,
      },
      reportTrigger: undefined,
    })
    expect(parsed.queries.sortWhitelist).toEqual(['UPDATED_DESC', 'CREATED_DESC', 'SEVERITY_DESC'])
    expect(parsed.reportTrigger).toEqual({
      enabled: true,
      triggers: { newRisk: true, cycleCompleted: true, recovery: true, manualClose: true },
    })
  })

  it('rejects an empty, duplicate, or unknown query sort whitelist', () => {
    for (const sortWhitelist of [[], ['UPDATED_DESC', 'UPDATED_DESC'], ['SEVERITY_ASC']]) {
      const result = businessConfigSchema.safeParse({
        ...businessConfig,
        queries: { ...businessConfig.queries, sortWhitelist },
      })
      expect(result.success).toBe(false)
    }
  })

  it('rejects risk query limits above the hard cap or with default above max', () => {
    const overDefault = validateBusinessConfig({
      ...businessConfig,
      queries: {
        ...businessConfig.queries,
        limits: { ...businessConfig.queries.limits, risksDefault: 201 },
      },
    })
    expect(overDefault.map(issue => issue.code)).toContain('RISK_QUERY_LIMIT_INVALID')
    const overMax = validateBusinessConfig({
      ...businessConfig,
      queries: {
        ...businessConfig.queries,
        limits: { ...businessConfig.queries.limits, risksMax: 201 },
      },
    })
    expect(overMax.map(issue => issue.code)).toContain('RISK_QUERY_LIMIT_INVALID')
  })

  it('rejects unknown report trigger flags and keys', () => {
    expect(businessConfigSchema.safeParse({
      ...businessConfig,
      reportTrigger: { enabled: true, triggers: { newRisk: true, extra: true } },
    }).success).toBe(false)
    expect(businessConfigSchema.safeParse({
      ...businessConfig,
      reportTrigger: { enabled: true, templates: [] },
    }).success).toBe(false)
  })

  it('rejects unregistered operation references at config load', () => {
    const withOperationRule: BusinessConfig = {
      ...businessConfig,
      ruleProfiles: [
        {
          ...businessConfig.ruleProfiles[0]!,
          rules: [
            {
              ...businessConfig.ruleProfiles[0]!.rules[0]!,
              when: {
                kind: 'operationCombination',
                operations: ['op-withdraw', 'op-transfer'],
                mode: 'ALL',
                window: '5m',
                groupBy: ['SUBJECT'],
              },
            },
          ],
        },
      ],
    }
    expect(validateBusinessConfig(withOperationRule).map(issue => issue.code)).toContain('UNKNOWN_OPERATION')
    const registered: BusinessConfig = {
      ...withOperationRule,
      operationCatalog: [
        { operationId: 'op-withdraw', name: 'Withdraw' },
        { operationId: 'op-transfer', name: 'Transfer' },
      ],
    }
    expect(validateBusinessConfig(registered)).toEqual([])
    const metricDefinitions = withOperationRule.metricProfiles.flatMap(profile =>
      profile.metrics.map(metric => ({
        metricKey: metric.metricKey,
        version: metric.version,
        type: metric.type,
        unit: metric.unit,
        aggregation: metric.aggregation,
        inputRefs: metric.inputRefs,
        formulaRef: metric.formulaRef ?? null,
      })),
    )
    const rules = withOperationRule.ruleProfiles.flatMap(profile => profile.rules)
    expect(
      validateRuleSet(rules, { metricDefinitions, registeredOperations: ['op-transfer'] }).map(issue => issue.code),
    ).toContain('UNKNOWN_OPERATION')
  })
})

describe('mapping manifests', () => {
  it('validates a source mapping manifest covering required DTO fields and PII', () => {
    expect(sourceMappingManifestSchema.safeParse(transactionManifest).success).toBe(true)
    expect(validateSourceMappingManifest(transactionManifest, ['OK', 'FAIL'])).toEqual([])
  })

  it('rejects missing required fields, uncovered statuses, and unclassified PII', () => {
    const broken: SourceMappingManifest = {
      ...transactionManifest,
      fieldMappings: transactionManifest.fieldMappings.filter(mapping => mapping.targetField !== 'sourceIp'),
      statusMapping: [{ sourceValue: 'OK', normalizedValue: 'SUCCESS' }],
      piiFields: transactionManifest.piiFields.filter(field => field.field !== 'sourceIp'),
    }
    const codes = validateSourceMappingManifest(broken, ['OK', 'FAIL']).map(issue => issue.code)
    expect(codes).toContain('MISSING_REQUIRED_FIELD_MAPPING')
    expect(codes).toContain('UNCOVERED_STATUS_VALUE')
  })

  it('rejects unclassified PII and application logs with status mapping', () => {
    const unclassified: SourceMappingManifest = {
      ...transactionManifest,
      fieldMappings: transactionManifest.fieldMappings.map(mapping =>
        mapping.targetField === 'sourceIp' ? { ...mapping, piiClass: 'SUBJECT' } : mapping,
      ),
      piiFields: transactionManifest.piiFields.filter(field => field.field !== 'sourceIp'),
    }
    expect(validateSourceMappingManifest(unclassified).map(issue => issue.code)).toContain('UNCLASSIFIED_PII_FIELD')

    const appLog: SourceMappingManifest = {
      ...transactionManifest,
      eventType: 'APPLICATION_LOG',
      statusMapping: [{ sourceValue: 'OK', normalizedValue: 'SUCCESS' }],
      fieldMappings: [
        { sourceColumn: 'application_id', targetField: 'applicationId', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
        { sourceColumn: 'ts', targetField: 'timestamp', type: 'datetime', transform: 'utc', required: true, piiClass: 'NONE' },
        { sourceColumn: 'level', targetField: 'level', type: 'enum', transform: 'uppercase', required: true, piiClass: 'NONE' },
        { sourceColumn: 'logger', targetField: 'logger', type: 'string', transform: 'trim', required: true, piiClass: 'NONE' },
        { sourceColumn: 'message', targetField: 'message', type: 'string', transform: 'redact', required: true, piiClass: 'NONE' },
      ],
      piiFields: [],
    }
    expect(validateSourceMappingManifest(appLog).map(issue => issue.code)).toContain('UNEXPECTED_STATUS_MAPPING')
  })

  it('requires delete columns for soft delete', () => {
    const softDelete: SourceMappingManifest = { ...transactionManifest, deleteSemantics: 'SOFT_DELETE' }
    expect(validateSourceMappingManifest(softDelete).map(issue => issue.code)).toContain('SOFT_DELETE_MISSING_COLUMNS')
  })

  it('validates component mapping manifests for all eight components', () => {
    const manifests = COMPONENTS.map(component => componentManifest(component))
    for (const manifest of manifests) {
      expect(componentMappingManifestSchema.safeParse(manifest).success).toBe(true)
      expect(validateComponentMappingManifest(manifest)).toEqual([])
    }
    expect(validateComponentMappingSet(manifests)).toEqual([])
    expect(validateComponentMappingSet(manifests.slice(1)).map(issue => issue.code)).toContain('MISSING_COMPONENT_MAPPING')
  })

  it('rejects missing templates and missing required component metrics', () => {
    const noTemplate = componentManifest('JAVA')
    delete (noTemplate as Partial<ComponentMappingManifest>).commandTemplateId
    expect(validateComponentMappingManifest(noTemplate).map(issue => issue.code)).toEqual(
      expect.arrayContaining(['MISSING_COMMAND_TEMPLATE', 'MISSING_COLLECTION_TEMPLATE']),
    )
    const partial = { ...componentManifest('JAVA'), requiredMetrics: componentManifest('JAVA').requiredMetrics.slice(1) }
    expect(validateComponentMappingManifest(partial).map(issue => issue.code)).toContain('MISSING_COMPONENT_METRIC')
  })
})
