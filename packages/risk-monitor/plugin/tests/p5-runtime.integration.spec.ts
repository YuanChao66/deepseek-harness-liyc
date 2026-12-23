/** P5 runtime integration: SQLite audit, structured JSONL logs, PII vault, and retention. */
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import {
  TOOL_OUTPUT_SCHEMAS,
  toolEnvelopeSchema,
  type DataQuality,
  type Evidence,
  type RiskCycle,
  type RiskEvent,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type {
  ToolRegistrarPort,
  ToolUseCaseContext,
  ToolUseCasePort,
  ToolUseCaseResult,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { SequentialIdGenerator, makeTestRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'
import { MemoryCredentials } from '../../../credentials/credentials/tests/memory.ts'
import { createRiskMonitorRuntime } from '../src/runtime.ts'

const SAMPLE_BUSINESS_CONFIG = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const T0 = '2026-01-01T00:00:00.000Z'
const RETENTION_NOW = '2026-07-01T00:00:00.000Z'
const DATA_QUALITY: DataQuality = {
  status: 'NORMAL',
  completeness: 1,
  freshness: null,
  parseErrorRate: 0,
  missingFields: [],
  reasons: [],
  sampledAt: T0,
}

const tempDirs: string[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'risk-monitor-p5-runtime-'))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

function realConfig(dir: string) {
  return makeTestRuntimeConfig({
    dataDir: dir,
    sqlitePath: join(dir, 'risk-monitor.sqlite'),
    businessConfigPath: SAMPLE_BUSINESS_CONFIG,
    admin: {
      authMode: 'OS_ACL',
      commandDir: join(dir, 'admin'),
      acl: join(dir, 'admin-acl'),
      allowedCommands: ['CONFIG_RELOAD'],
      signingKeyRef: null,
      clockSkewSeconds: 300,
      nonceTtlSeconds: 600,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
  })
}

function recordingRegistrar(): ToolRegistrarPort {
  return {
    registerAll: async () => undefined,
    unregisterAll: async () => undefined,
  }
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex')
}

function adminCommand() {
  const payload = { expectedVersion: 1, reason: 'audit rejection' }
  return {
    commandId: 'cmd-audit-1',
    schemaVersion: '1.0',
    operationType: 'CONFIG_RELOAD',
    targetId: 'business-config',
    operator: 'admin-1',
    reason: 'audit rejection',
    expectedVersion: 1,
    payload,
    issuedAt: T0,
    nonce: 'nonce-audit-1',
    payloadHash: sha256Json({ expectedVersion: 2, reason: 'different payload' }),
    authMode: 'OS_ACL',
    keyId: null,
    signature: null,
  }
}

class P5ToolUseCases implements ToolUseCasePort {
  execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
    if (context.toolName === 'evaluate_risk_rules') {
      return Promise.resolve({
        output: {
          evaluationId: 'eval-1',
          evaluationStatus: 'HIT',
          matchedRules: [{ customerId: 'customer-12345', note: 'contact alice@example.com' }],
          riskRefs: [],
          evidenceRefs: [],
          score: 60,
          severity: 'HIGH',
          dataQuality: DATA_QUALITY,
        },
        warnings: ['contact alice@example.com'],
        objectRefs: [],
      })
    }
    if (context.toolName === 'query_task_status') {
      return Promise.resolve({
        output: {
          taskId: 'task-1',
          taskType: 'COLLECTION',
          taskStatus: 'QUEUED',
          collectionStatus: null,
          progress: 0,
          cycleId: null,
          windowStart: null,
          windowEnd: null,
          resultRef: null,
          error: null,
          configSnapshotId: null,
          attempt: null,
          deadlineAt: null,
          cancelRequestedAt: null,
          cancelReason: null,
          createdAt: T0,
          startedAt: null,
          finishedAt: null,
        },
        warnings: [],
        objectRefs: [],
      })
    }
    return Promise.resolve({ output: {}, warnings: [], objectRefs: [] })
  }
}

function parseJsonl(text: string): Record<string, unknown>[] {
  return text.trim().split('\n').filter(line => line.length > 0).map(line => JSON.parse(line) as Record<string, unknown>)
}

describe('risk-monitor P5 runtime integration', () => {
  it('persists tool, admin, and system audit records and correlated JSONL logs', async () => {
    const dir = await makeTempDir()
    const ctx = new Context()
    await ctx.plugin(MemoryCredentials, {
      RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
      RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
    })
    const clock = { now: () => T0 }
    const runtime = createRiskMonitorRuntime(ctx, {
      tools: recordingRegistrar(),
      toolUseCases: new P5ToolUseCases(),
      clock,
      idGenerator: new SequentialIdGenerator(),
    })
    await runtime.start(realConfig(dir))
    try {
      const snapshot = await runtime.getActiveSnapshot()
      expect(snapshot).not.toBeNull()
      const configSnapshotId = snapshot!.configSnapshotId

      const envelope = toolEnvelopeSchema.parse(await runtime.toolService.invoke(
        'evaluate_risk_rules',
        {
          ruleProfileId: 'rp-1',
          window: { start: T0, end: '2026-01-01T00:05:00.000Z' },
          input: { cycleId: 'cycle-1' },
        },
        'session-agent-1',
      ))
      expect(envelope.ok).toBe(true)
      const output = TOOL_OUTPUT_SCHEMAS.evaluate_risk_rules.parse(envelope.data)
      const token = output.matchedRules[0]?.customerId
      expect(typeof token).toBe('string')
      expect(token).toMatch(/^pii_[0-9a-f]{32}$/)
      expect(output.matchedRules[0]?.note).toBe('contact [REDACTED]')
      expect(envelope.meta.warnings).toEqual(['contact [REDACTED]'])
      expect(JSON.stringify(envelope)).not.toContain('customer-12345')
      expect(JSON.stringify(envelope)).not.toContain('alice@example.com')

      const vault = runtime.vault
      expect(vault).not.toBeNull()
      expect(vault!.resolveToken(token as string)).toBe('customer-12345')
      const vaultFile = join(dir, 'pii-vault', `${token as string}.json`)
      expect(existsSync(vaultFile)).toBe(true)
      expect(await readFile(vaultFile, 'utf8')).not.toContain('customer-12345')
      expect(vault!.deleteToken(token as string)).toBe(true)
      expect(vault!.resolveToken(token as string)).toBeNull()
      expect(existsSync(vaultFile)).toBe(false)

      const taskEnvelope = toolEnvelopeSchema.parse(await runtime.toolService.invoke(
        'query_task_status',
        { taskId: 'task-1', taskType: 'COLLECTION' },
        'session-agent-1',
      ))
      expect(taskEnvelope.ok).toBe(true)

      const adminResult = await runtime.adminCommands.handle(adminCommand())
      expect(adminResult.status).toBe('REJECTED')

      const resolved = await runtime.credentialAdapter.resolveForAccess('RISK_MONITOR_MYSQL_RO', 'source')
      expect(resolved.value).toBe('test-only-mysql-value')
      await expect(runtime.credentialAdapter.resolveForAccess('RISK_MONITOR_MISSING', 'source')).rejects.toMatchObject({
        code: 'CREDENTIAL_REF_NOT_CONFIGURED',
      })

      const persistence = runtime.persistence
      expect(persistence).not.toBeNull()
      const agentAudit = await persistence!.queryAuditRecords({ actorType: 'AGENT' })
      const evaluateAudit = agentAudit.find(record => record.action === 'evaluate_risk_rules')
      expect(evaluateAudit).toMatchObject({
        actorType: 'AGENT',
        actorId: 'session-agent-1',
        action: 'evaluate_risk_rules',
        resultStatus: 'SUCCESS',
        at: T0,
        requestId: envelope.meta.requestId,
        configSnapshotId,
        piiLevel: 'NONE',
        beforeState: null,
        afterState: null,
      })
      expect(evaluateAudit?.traceId).toMatch(/^trace_/)
      expect(evaluateAudit?.paramsHash).toMatch(/^[0-9a-f]{64}$/)
      expect(evaluateAudit?.objectRefs).toEqual([])
      expect(evaluateAudit?.auditId).toBe(envelope.meta.auditRef)
      const taskAudit = agentAudit.find(record => record.action === 'query_task_status')
      expect(taskAudit).toMatchObject({
        actorType: 'AGENT',
        actorId: 'session-agent-1',
        resultStatus: 'SUCCESS',
        requestId: taskEnvelope.meta.requestId,
      })

      const adminAudit = await persistence!.queryAuditRecords({ actorType: 'ADMIN' })
      expect(adminAudit).toHaveLength(1)
      expect(adminAudit[0]).toMatchObject({
        actorType: 'ADMIN',
        actorId: 'admin-1',
        action: 'admin.command.rejected',
        objectRefs: [{ type: 'admin_command', id: 'cmd-audit-1' }],
        resultStatus: 'REJECTED',
        traceId: 'cmd-audit-1',
        configSnapshotId,
        piiLevel: 'NONE',
        afterState: { result: 'REJECTED', code: 'VALIDATION_ERROR' },
      })
      expect(adminAudit[0]?.requestId).toBe(`cmd-audit-1:rejected:${adminAudit[0]?.auditId}`)
      expect(adminAudit[0]?.beforeState).toMatchObject({ configSnapshotId, version: 1, status: 'ACTIVE' })

      const systemAudit = await persistence!.queryAuditRecords({ actorType: 'SYSTEM' })
      const credentialAudit = systemAudit.find(record => record.action === 'credential.resolve')
      expect(credentialAudit).toMatchObject({
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-host',
        action: 'credential.resolve',
        objectRefs: [{ type: 'credential_reference', id: 'RISK_MONITOR_MISSING' }],
        resultStatus: 'REJECTED',
        configSnapshotId,
        afterState: { credentialRef: 'RISK_MONITOR_MISSING', purpose: 'source', code: 'CREDENTIAL_REF_NOT_CONFIGURED' },
      })
      expect(credentialAudit?.traceId).toBe(credentialAudit?.auditId)
      expect(credentialAudit?.requestId).toBe(credentialAudit?.auditId)
      expect(systemAudit.every(record => record.actorId !== 'session-agent-1' && record.actorId !== 'admin-1')).toBe(true)

      const logLines = parseJsonl(await readFile(join(dir, 'logs', 'risk-monitor.jsonl'), 'utf8'))
      expect(logLines.length).toBeGreaterThan(0)
      for (const line of logLines) {
        expect(line).toHaveProperty('level')
        expect(line).toHaveProperty('traceId')
        expect(line).toHaveProperty('correlationId')
        expect(line).toHaveProperty('taskId')
        expect(line).toHaveProperty('cycleId')
        expect(line).toHaveProperty('configSnapshotId')
      }
      const invocation = logLines.find(line => line.message === 'risk-monitor tool invocation completed' && line.toolName === 'evaluate_risk_rules')
      expect(invocation).toMatchObject({
        level: 'INFO',
        traceId: evaluateAudit?.traceId,
        correlationId: envelope.meta.requestId,
        taskId: null,
        cycleId: null,
        configSnapshotId,
        toolName: 'evaluate_risk_rules',
        auditId: envelope.meta.auditRef,
        resultStatus: 'SUCCESS',
      })
      const taskInvocation = logLines.find(line => line.message === 'risk-monitor tool invocation completed' && line.toolName === 'query_task_status')
      expect(taskInvocation).toMatchObject({
        traceId: taskAudit?.traceId,
        correlationId: taskEnvelope.meta.requestId,
        taskId: 'task-1',
        cycleId: null,
        configSnapshotId,
      })
      const serializedLogs = JSON.stringify(logLines)
      expect(serializedLogs).not.toContain('customer-12345')
      expect(serializedLogs).not.toContain('alice@example.com')
      expect(serializedLogs).not.toContain('test-only-mysql-value')
      expect(serializedLogs).not.toContain('test-only-webhook-value')
    } finally {
      await runtime.stop()
    }

    const db = new DatabaseSync(join(dir, 'risk-monitor.sqlite'))
    try {
      const rows = db.prepare('SELECT actor_type, actor_id, action, result_status, pii_level FROM audit_log ORDER BY rowid').all() as { actor_type: string; actor_id: string; action: string; result_status: string; pii_level: string }[]
      expect(rows.filter(row => row.actor_type === 'AGENT').map(row => row.action)).toEqual(['evaluate_risk_rules', 'query_task_status'])
      expect(rows.filter(row => row.actor_type === 'ADMIN').map(row => row.action)).toEqual(['admin.command.rejected'])
      expect(rows.filter(row => row.actor_type === 'SYSTEM').some(row => row.action === 'credential.resolve')).toBe(true)
      expect(rows.find(row => row.action === 'evaluate_risk_rules')).toMatchObject({ actor_id: 'session-agent-1', result_status: 'SUCCESS', pii_level: 'NONE' })
      expect(rows.find(row => row.action === 'admin.command.rejected')).toMatchObject({ actor_id: 'admin-1', result_status: 'REJECTED' })
      const serializedRows = JSON.stringify(rows)
      expect(serializedRows).not.toContain('customer-12345')
      expect(serializedRows).not.toContain('alice@example.com')
      expect(serializedRows).not.toContain('test-only-mysql-value')
    } finally {
      db.close()
    }
  })

  it('archives and deletes expired Evidence and purges expired PII tokens with audit records', async () => {
    const dir = await makeTempDir()
    const ctx = new Context()
    await ctx.plugin(MemoryCredentials, {
      RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
      RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
    })
    let now = T0
    const runtime = createRiskMonitorRuntime(ctx, {
      tools: recordingRegistrar(),
      clock: { now: () => now },
      idGenerator: new SequentialIdGenerator(),
    })
    await runtime.start(realConfig(dir))
    try {
      const persistence = runtime.persistence
      expect(persistence).not.toBeNull()
      const riskEvent: RiskEvent = {
        schemaVersion: '1.0',
        createdAt: T0,
        updatedAt: T0,
        piiLevel: 'NONE',
        auditRef: 'audit-ref-1',
        riskEventId: 'risk-event-1',
        subjectType: 'ACCOUNT',
        subjectId: 'account-1',
        riskType: 'BR-001',
        firstDetectedAt: T0,
        lastDetectedAt: T0,
        currentSeverity: 'HIGH',
        activeRiskCycleId: 'risk-cycle-1',
        riskCycleIds: ['risk-cycle-1'],
        dataQuality: DATA_QUALITY,
        sourceRefs: ['source:mysql'],
      }
      const riskCycle: RiskCycle = {
        schemaVersion: '1.0',
        createdAt: T0,
        updatedAt: T0,
        piiLevel: 'NONE',
        auditRef: 'audit-ref-1',
        riskCycleId: 'risk-cycle-1',
        riskEventId: 'risk-event-1',
        windowStart: T0,
        windowEnd: '2026-01-01T00:05:00.000Z',
        status: 'TRIGGERED',
        score: 80,
        severity: 'HIGH',
        consecutiveNoHitWindows: 0,
        requiredNoHitWindows: 2,
        dataQualityStreak: ['NORMAL'],
        snapshotId: 'snapshot-1',
      }
      const evidence: Evidence = {
        schemaVersion: '1.0',
        createdAt: T0,
        updatedAt: T0,
        piiLevel: 'MASKED',
        auditRef: 'audit-ref-1',
        evidenceId: 'evidence-1',
        riskEventId: 'risk-event-1',
        riskCycleId: 'risk-cycle-1',
        evidenceType: 'RULE_HIT',
        ruleRefs: [{ ruleId: 'rule-1', ruleVersion: '1' }],
        metricRefs: [{ metricId: 'metric-1', metricVersion: '1', calculationVersion: '1' }],
        calculationVersion: '1',
        keyInputSnapshotRef: 'snapshot-input-1',
        relationRefs: [],
        sourceRefs: ['source:mysql'],
        summary: 'Rule hit summary',
        contentRef: 'content-1',
        contentHash: 'a'.repeat(64),
        dataQuality: DATA_QUALITY,
        computedAt: T0,
        ruleSetVersion: '1',
        scoreFormulaVersion: '1',
        version: 1,
        appendedAt: '2024-01-01T00:00:00.000Z',
      }
      await persistence!.runWriteTransaction((tx) => {
        tx.putRiskEvent(riskEvent)
        tx.putRiskCycle(riskCycle)
        tx.insertEvidence(evidence)
      })
      expect(await persistence!.listEvidence('risk-event-1')).toHaveLength(1)

      const vault = runtime.vault
      expect(vault).not.toBeNull()
      const token = vault!.tokenize('customer-12345', 'CUSTOMER_ID')
      expect(vault!.resolveToken(token)).toBe('customer-12345')

      now = RETENTION_NOW
      const result = await runtime.retention!.run()
      expect(result).toMatchObject({ expiredEvidence: 1, deletedEvidence: 1 })
      expect(result.purgedTokens).toEqual([token])
      expect(result.archive?.count).toBe(1)
      expect(existsSync(result.archive!.path)).toBe(true)
      expect(await readFile(result.archive!.path, 'utf8')).toContain('evidence-1')
      expect(await persistence!.listEvidence('risk-event-1')).toEqual([])
      expect(vault!.resolveToken(token)).toBeNull()
      expect(existsSync(join(dir, 'pii-vault', `${token}.json`))).toBe(false)

      const retentionAudit = await persistence!.queryAuditRecords({ action: 'retention.evidence.delete' })
      expect(retentionAudit).toHaveLength(1)
      expect(retentionAudit[0]).toMatchObject({
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-retention',
        action: 'retention.evidence.delete',
        objectRefs: [{ type: 'evidence', id: 'evidence-1:1' }],
        resultStatus: 'SUCCESS',
        piiLevel: 'MASKED',
        beforeState: {
          evidenceId: 'evidence-1',
          version: 1,
          riskEventId: 'risk-event-1',
          riskCycleId: 'risk-cycle-1',
          appendedAt: '2024-01-01T00:00:00.000Z',
        },
        afterState: {
          evidenceId: 'evidence-1',
          version: 1,
          riskEventId: 'risk-event-1',
          riskCycleId: 'risk-cycle-1',
          reason: 'retention_expired',
          archiveHash: result.archive!.hash,
        },
      })
      expect(retentionAudit[0]?.paramsHash).toMatch(/^[0-9a-f]{64}$/)
      const purgeAudit = await persistence!.queryAuditRecords({ action: 'retention.pii_vault.purge' })
      expect(purgeAudit).toHaveLength(1)
      expect(purgeAudit[0]).toMatchObject({
        actorType: 'SYSTEM',
        actorId: 'risk-monitor-retention',
        objectRefs: [{ type: 'pii_token', id: token }],
        resultStatus: 'SUCCESS',
        piiLevel: 'TOKENIZED',
        afterState: { purgedTokens: [token] },
      })

      const logLines = parseJsonl(await readFile(join(dir, 'logs', 'risk-monitor.jsonl'), 'utf8'))
      const completion = logLines.find(line => line.message === 'risk-monitor retention run completed')
      expect(completion).toMatchObject({
        level: 'INFO',
        expiredEvidence: 1,
        deletedEvidence: 1,
        purgedTokenCount: 1,
        archiveHash: result.archive!.hash,
      })
      const serializedLogs = JSON.stringify(logLines)
      expect(serializedLogs).not.toContain('customer-12345')
    } finally {
      await runtime.stop()
    }

    const db = new DatabaseSync(join(dir, 'risk-monitor.sqlite'))
    try {
      const evidenceRows = db.prepare('SELECT COUNT(*) AS count FROM evidence').get() as { count: number }
      expect(evidenceRows.count).toBe(0)
      const auditRows = db.prepare("SELECT action, actor_type, result_status, pii_level FROM audit_log WHERE action LIKE 'retention.%' ORDER BY rowid").all() as { action: string; actor_type: string; result_status: string; pii_level: string }[]
      expect(auditRows).toEqual([
        { action: 'retention.evidence.delete', actor_type: 'SYSTEM', result_status: 'SUCCESS', pii_level: 'MASKED' },
        { action: 'retention.pii_vault.purge', actor_type: 'SYSTEM', result_status: 'SUCCESS', pii_level: 'TOKENIZED' },
      ])
    } finally {
      db.close()
    }
  })
})
