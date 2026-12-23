import { readFileSync } from 'node:fs'
import { load } from 'js-yaml'
import { describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { businessConfigSchema, type AuditRecord, type BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { ApplicationLogQueryService } from '../src/application-log-query.ts'
import type { MySqlConnectionSpec, MySqlQueryRequest, MySqlQueryResult, MySqlSourceClient, MySqlSourceClientFactory } from '../src/collection-ports.ts'
import type { SshBoundCommand, SshConnectionSpec, SshExecutionResult, SshSourceClient, SshSourceClientFactory } from '../src/ssh-collection-ports.ts'
import type { LoggerPort } from '../src/ports.ts'

const NOW = '2026-01-01T12:00:00.000Z'
const CONTEXT = { sessionId: 'session-1', requestId: 'req-1', traceId: 'trace-req-1' }
const SSH_FINGERPRINT = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'

function loadSample(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

class MemoryAuditPersistence {
  readonly records: AuditRecord[] = []
  async runWriteTransaction<T>(action: (tx: { insertAuditRecord(record: AuditRecord): void }) => T | Promise<T>): Promise<T> {
    return await action({ insertAuditRecord: (record) => { this.records.push(record) } })
  }
}

class FakeCredentials {
  readonly calls: { ref: string; purpose: string }[] = []
  fail = false
  async resolveForAccess(ref: string, purpose: 'source' | 'target'): Promise<{ readonly value: string }> {
    this.calls.push({ ref, purpose })
    if (this.fail) throw new Error('credential backend unavailable')
    return { value: 'secret-value' }
  }
}

class FakeMySqlFactory implements MySqlSourceClientFactory {
  readonly specs: MySqlConnectionSpec[] = []
  readonly requests: MySqlQueryRequest[] = []
  rows: readonly Readonly<Record<string, unknown>>[] = []
  truncated = false
  failWith: Error | null = null
  async create(spec: MySqlConnectionSpec): Promise<MySqlSourceClient> {
    this.specs.push(spec)
    return {
      query: async (request: MySqlQueryRequest): Promise<MySqlQueryResult> => {
        this.requests.push(request)
        if (this.failWith !== null) throw this.failWith
        return { rows: this.rows, truncated: this.truncated }
      },
      close: async () => {},
    }
  }
}

class FakeSshFactory implements SshSourceClientFactory {
  readonly specs: SshConnectionSpec[] = []
  readonly commands: SshBoundCommand[] = []
  stdout = ''
  truncated = false
  hostKeyVerified = true
  matchedHostKeyFingerprint: string | null = SSH_FINGERPRINT
  failWith: Error | null = null
  async create(spec: SshConnectionSpec): Promise<SshSourceClient> {
    this.specs.push(spec)
    return {
      execute: async (command: SshBoundCommand): Promise<SshExecutionResult> => {
        this.commands.push(command)
        if (this.failWith !== null) throw this.failWith
        return {
          stdout: this.stdout,
          stderr: '',
          truncated: this.truncated,
          hostKeyVerified: this.hostKeyVerified,
          matchedHostKeyFingerprint: this.matchedHostKeyFingerprint,
          attempts: 1,
          elapsedMs: 3,
        }
      },
      close: async () => {},
    }
  }
}

const silentLogger: LoggerPort = { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} }

function setup(configure?: (config: BusinessConfig) => void) {
  const config = structuredClone(loadSample())
  configure?.(config)
  const persistence = new MemoryAuditPersistence()
  const credentials = new FakeCredentials()
  const mysql = new FakeMySqlFactory()
  const ssh = new FakeSshFactory()
  const service = new ApplicationLogQueryService({
    persistence,
    businessConfig: { loadAndValidate: async () => config },
    credentials,
    mysqlClientFactory: mysql,
    sshClientFactory: ssh,
    clock: { now: () => NOW },
    idGenerator: { nextId: prefix => `${prefix}-1` },
    logger: silentLogger,
  })
  return { config, persistence, credentials, mysql, ssh, service }
}

async function expectHarnessError(promise: Promise<unknown>, code: string): Promise<HarnessError> {
  try {
    await promise
  } catch (error) {
    expect(error).toBeInstanceOf(HarnessError)
    const harness = error as HarnessError
    expect(harness.code).toBe(code)
    return harness
  }
  throw new Error(`Expected HarnessError ${code}`)
}

function mysqlRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    log_id: '1',
    app_id: 'app-payments',
    logged_at: '2026-01-01T11:30:00.000Z',
    level: 'error',
    logger: 'com.acme.db',
    message: 'SQLTimeoutException for alice@example.com',
    trace_id: 'trace-1',
    ...overrides,
  }
}

describe('ApplicationLogQueryService MySQL log table', () => {
  it('uses the default [now-1h, now) range, default limit 100, and parameterized filters', async () => {
    const { service, mysql, persistence, credentials } = setup()
    mysql.rows = [mysqlRow()]
    const output = await service.query({
      logSourceId: 'src-mysql-app-log',
      levels: ['ERROR'],
      keyword: 'path/to/file; rm -rf / $(whoami)',
      logger: 'com.acme.db',
      traceId: 'trace-1',
      limit: 10,
    }, CONTEXT)
    const request = mysql.requests[0]!
    expect(request.sql).toContain('`logged_at` >= ?')
    expect(request.sql).toContain('LOCATE(?, `message`)')
    expect(request.sql).not.toContain('rm -rf')
    expect(request.params.slice(0, 2)).toEqual(['2026-01-01 11:00:00.000', '2026-01-01 12:00:00.000'])
    expect(request.params).toContain('path/to/file; rm -rf / $(whoami)')
    expect(request.params[request.params.length - 1]).toBe(11)
    expect(request.maxRows).toBe(11)
    expect(mysql.specs[0]!.readOnly).toBe(true)
    expect(mysql.specs[0]!.credentialValue).toBe('secret-value')
    expect(credentials.calls).toEqual([{ ref: 'RISK_MONITOR_MYSQL_RO', purpose: 'source' }])
    expect(output.entries).toHaveLength(1)
    expect(output.entries[0]!.level).toBe('ERROR')
    expect(output.entries[0]!.message).toContain('[REDACTED]')
    expect(output.entries[0]!.message).not.toContain('alice@example.com')
    expect(output.entries[0]!.sourceReference).toBe('src-mysql-app-log:1')
    expect(output.truncated).toBe(false)
    expect(output.nextCursor).toBeNull()
    expect(output.matchedLines).toBe(1)
    expect(persistence.records).toHaveLength(1)
    expect(persistence.records[0]!.action).toBe('application_log.query')
    expect(persistence.records[0]!.resultStatus).toBe('SUCCESS')
    expect(persistence.records[0]!.paramsHash).not.toContain('rm -rf')
  })

  it('defaults to 100 rows when limit is omitted and uses now-1h', async () => {
    const { service, mysql } = setup()
    await service.query({ logSourceId: 'src-mysql-app-log' }, CONTEXT)
    const request = mysql.requests[0]!
    expect(request.params[request.params.length - 1]).toBe(101)
    expect(request.params[0]).toBe('2026-01-01 11:00:00.000')
    expect(request.params[1]).toBe('2026-01-01 12:00:00.000')
  })

  it('rejects ranges above the per-source or 24h maximum with LIMIT_EXCEEDED', async () => {
    const { service } = setup()
    await expectHarnessError(service.query({
      logSourceId: 'src-mysql-app-log',
      range: { start: '2026-01-01T09:00:00.000Z', end: '2026-01-01T12:00:00.000Z' },
    }, CONTEXT), 'LIMIT_EXCEEDED')
    const wide = setup((config) => {
      const source = config.logSources[0]!
      delete source.queryLimits
    })
    await expectHarnessError(wide.service.query({
      logSourceId: 'src-mysql-app-log',
      range: { start: '2026-01-01T00:00:00.000Z', end: '2026-01-02T00:00:01.000Z' },
    }, CONTEXT), 'LIMIT_EXCEEDED')
  })

  it('rejects limits above the configured maximum and invalid keyword input', async () => {
    const { service } = setup()
    await expectHarnessError(service.query({ logSourceId: 'src-mysql-app-log', limit: 201 }, CONTEXT), 'LIMIT_EXCEEDED')
    await expectHarnessError(service.query({ logSourceId: 'src-mysql-app-log', keyword: 'line\nbreak' }, CONTEXT), 'VALIDATION_ERROR')
    await expectHarnessError(service.query({ logSourceId: 'src-mysql-app-log', keyword: 'a'.repeat(257) }, CONTEXT), 'VALIDATION_ERROR')
    await expectHarnessError(service.query({ logSourceId: 'src-mysql-app-log', path: '/etc/passwd' }, CONTEXT), 'VALIDATION_ERROR')
    await expectHarnessError(service.query({ logSourceId: 'src-mysql-app-log', command: 'cat /etc/passwd' }, CONTEXT), 'VALIDATION_ERROR')
  })

  it('marks truncated results as partial and returns a stable keyset cursor without duplicates', async () => {
    const { service, mysql, persistence } = setup()
    mysql.rows = [mysqlRow({ log_id: '1' }), mysqlRow({ log_id: '2' })]
    const first = await service.query({ logSourceId: 'src-mysql-app-log', limit: 1 }, CONTEXT)
    expect(first.truncated).toBe(true)
    expect(first.nextCursor).not.toBeNull()
    expect(first.dataQuality.status).toBe('PARTIAL')
    expect(first.dataQuality.reasons).toContain('ROW_LIMIT')
    expect(first.entries[0]!.sourceReference).toBe('src-mysql-app-log:1')
    mysql.rows = [mysqlRow({ log_id: '2' })]
    const second = await service.query({ logSourceId: 'src-mysql-app-log', limit: 1, cursor: first.nextCursor! }, CONTEXT)
    const request = mysql.requests[1]!
    expect(request.sql).toContain('`logged_at` > ?')
    expect(request.params).toContain('2026-01-01 11:30:00.000')
    expect(request.params).toContain('1')
    expect(second.entries[0]!.sourceReference).toBe('src-mysql-app-log:2')
    expect(second.truncated).toBe(false)
    expect(persistence.records).toHaveLength(2)
  })

  it('reports adapter truncation and parse failures as partial', async () => {
    const { service, mysql } = setup()
    mysql.truncated = true
    mysql.rows = [mysqlRow(), mysqlRow({ log_id: '2', logged_at: 'not-a-timestamp' })]
    const output = await service.query({ logSourceId: 'src-mysql-app-log' }, CONTEXT)
    expect(output.entries).toHaveLength(1)
    expect(output.truncated).toBe(true)
    expect(output.dataQuality.status).toBe('PARTIAL')
    expect(output.dataQuality.reasons).toEqual(expect.arrayContaining(['QUERY_TRUNCATED', 'PARSE_ERROR']))
    expect(output.dataQuality.parseErrorRate).toBeCloseTo(0.5)
  })

  it('rejects a cursor issued for another log source and maps client errors', async () => {
    const { service, mysql } = setup()
    const cursor = Buffer.from(JSON.stringify({ v: 1, s: 'other-source', t: NOW, p: ['1'] })).toString('base64url')
    await expectHarnessError(service.query({ logSourceId: 'src-mysql-app-log', cursor }, CONTEXT), 'CURSOR_INVALID')
    mysql.failWith = new Error('boom')
    await expectHarnessError(service.query({ logSourceId: 'src-mysql-app-log' }, CONTEXT), 'INTERNAL_ERROR')
  })
})

describe('ApplicationLogQueryService SSH file', () => {
  it('binds keyword literally to the configured template without accepting paths or commands', async () => {
    const { service, ssh, credentials, persistence } = setup()
    ssh.stdout = [
      '2026-01-01T11:30:00.000Z ERROR com.acme.db traceId=trace-1 payment declined; $(whoami) for bob@example.com',
      '2026-01-01T11:40:00.000Z INFO com.acme.web health check traceId=trace-2',
    ].join('\n')
    const output = await service.query({
      logSourceId: 'log-ssh-app-1',
      keyword: 'declined; $(whoami)',
      levels: ['ERROR'],
      logger: 'com.acme.db',
      traceId: 'trace-1',
      limit: 5,
    }, CONTEXT)
    const command = ssh.commands[0]!
    expect(command.commandTemplateId).toBe('tpl-app-log-query')
    expect(command.argv).toEqual(['grep', '-F', '-e', 'declined; $(whoami)', '/var/log/risk-monitor/app.log'])
    expect(credentials.calls).toEqual([{ ref: 'RISK_MONITOR_SSH_RO', purpose: 'target' }])
    expect(ssh.specs[0]!.hostKeyFingerprints).toEqual([SSH_FINGERPRINT])
    expect(output.entries).toHaveLength(1)
    expect(output.entries[0]!.message).toContain('[REDACTED]')
    expect(output.entries[0]!.message).not.toContain('bob@example.com')
    expect(output.entries[0]!.traceId).toBe('trace-1')
    expect(output.truncated).toBe(false)
    expect(output.nextCursor).toBeNull()
    expect(persistence.records[0]!.action).toBe('application_log.query')
  })

  it('paginates filtered SSH entries with offset cursor', async () => {
    const { service, ssh } = setup()
    ssh.stdout = [
      '2026-01-01T11:10:00.000Z ERROR com.acme.db first',
      '2026-01-01T11:20:00.000Z ERROR com.acme.db second',
      '2026-01-01T11:30:00.000Z ERROR com.acme.db third',
    ].join('\n')
    const first = await service.query({ logSourceId: 'log-ssh-app-1', limit: 2 }, CONTEXT)
    expect(first.entries.map(entry => entry.message)).toEqual(['first', 'second'])
    expect(first.truncated).toBe(true)
    expect(first.nextCursor).not.toBeNull()
    const second = await service.query({ logSourceId: 'log-ssh-app-1', limit: 2, cursor: first.nextCursor! }, CONTEXT)
    expect(second.entries.map(entry => entry.message)).toEqual(['third'])
    expect(second.truncated).toBe(false)
    expect(second.nextCursor).toBeNull()
    expect(second.matchedLines).toBe(3)
  })

  it('reports rotation, truncation, encoding, and head parse issues as partial', async () => {
    const { service, ssh } = setup()
    ssh.stdout = [
      'garbled prefix line',
      '2026-01-01T11:10:00.000Z ERROR com.acme.db bad bytes \uFFFD',
      '[risk-monitor:file-rotated]',
      '[risk-monitor:file-truncated]',
    ].join('\n')
    const output = await service.query({ logSourceId: 'log-ssh-app-1' }, CONTEXT)
    expect(output.truncated).toBe(true)
    expect(output.dataQuality.status).toBe('PARTIAL')
    expect(output.dataQuality.reasons).toEqual(expect.arrayContaining([
      'FILE_TRUNCATED_HEAD', 'FILE_ROTATED', 'FILE_TRUNCATED', 'ENCODING_REPLACEMENT', 'PARSE_ERROR',
    ]))
  })

  it('marks output-limit truncation as partial without issuing a cursor', async () => {
    const { service, ssh } = setup()
    ssh.truncated = true
    ssh.stdout = '2026-01-01T11:10:00.000Z ERROR com.acme.db one'
    const output = await service.query({ logSourceId: 'log-ssh-app-1', limit: 1 }, CONTEXT)
    expect(output.truncated).toBe(true)
    expect(output.nextCursor).toBeNull()
    expect(output.dataQuality.reasons).toContain('BYTE_LIMIT')
  })

  it('rejects unverified host keys and failed credentials without leaking values', async () => {
    const { service, ssh, credentials, persistence } = setup()
    ssh.hostKeyVerified = false
    await expectHarnessError(service.query({ logSourceId: 'log-ssh-app-1' }, CONTEXT), 'AUTHORIZATION_ERROR')
    ssh.hostKeyVerified = true
    ssh.matchedHostKeyFingerprint = 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
    await expectHarnessError(service.query({ logSourceId: 'log-ssh-app-1' }, CONTEXT), 'AUTHORIZATION_ERROR')
    ssh.matchedHostKeyFingerprint = SSH_FINGERPRINT
    credentials.fail = true
    const error = await expectHarnessError(service.query({ logSourceId: 'log-ssh-app-1' }, CONTEXT), 'AUTHORIZATION_ERROR')
    expect(error.message).not.toContain('secret-value')
    expect(persistence.records.every(record => record.resultStatus === 'REJECTED')).toBe(true)
  })

  it('rejects an SSH query without keyword control characters or invalid cursor', async () => {
    const { service } = setup()
    await expectHarnessError(service.query({ logSourceId: 'log-ssh-app-1', keyword: 'bad\u0007bell' }, CONTEXT), 'VALIDATION_ERROR')
    const badCursor = Buffer.from(JSON.stringify({ v: 1, s: 'log-ssh-app-1', o: 99 })).toString('base64url')
    await expectHarnessError(service.query({ logSourceId: 'log-ssh-app-1', cursor: badCursor }, CONTEXT), 'CURSOR_INVALID')
  })
})

describe('ApplicationLogQueryService safety', () => {
  it('audits only logical references and never writes risks, evidence, or checkpoints', async () => {
    const { service, persistence, ssh } = setup()
    ssh.stdout = '2026-01-01T11:10:00.000Z ERROR com.acme.db one traceId=trace-9'
    await service.query({ logSourceId: 'log-ssh-app-1', keyword: 'needle' }, CONTEXT)
    expect(persistence.records).toHaveLength(1)
    const record = persistence.records[0]!
    expect(record.actorType).toBe('AGENT')
    expect(record.actorId).toBe('session-1')
    expect(record.objectRefs).toEqual([{ type: 'log_source', id: 'log-ssh-app-1' }])
    expect(record.afterState).toMatchObject({ logSourceId: 'log-ssh-app-1', logSourceType: 'SSH_FILE', truncated: false })
    const serialized = JSON.stringify(record)
    expect(serialized).not.toContain('needle')
    expect(serialized).not.toContain('secret-value')
    expect(serialized).not.toContain('/var/log')
  })

  it('rejects unknown and disabled log sources', async () => {
    const { service } = setup((config) => { config.logSources[1]!.enabled = false })
    await expectHarnessError(service.query({ logSourceId: 'missing' }, CONTEXT), 'NOT_FOUND')
    await expectHarnessError(service.query({ logSourceId: 'log-ssh-app-1' }, CONTEXT), 'AUTHORIZATION_ERROR')
  })
})
