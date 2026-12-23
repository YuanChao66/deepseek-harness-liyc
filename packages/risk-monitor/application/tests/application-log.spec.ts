import { describe, expect, it } from 'vitest'
import type { CommandTemplateConfig, LogSourceErrorClassRule, PiiConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  LOG_MESSAGE_MAX_CHARS,
  bindLogQueryCommand,
  mapErrorClass,
  parseSshLogOutput,
  redactApplicationLogMessage,
  truncateLogMessage,
} from '../src/application-log.ts'

const pii: PiiConfig = {
  classes: [
    { piiClass: 'LOG_CUSTOMER_DATA', fields: ['message', 'customerId', 'accountId'], redaction: 'MASK', retentionDays: 180 },
  ],
}

const template: CommandTemplateConfig = {
  commandTemplateId: 'tpl-app-log-query',
  version: '1',
  command: ['grep', '-F', '-e', '{keyword}', '/var/log/risk-monitor/app.log'],
  params: [{ name: 'keyword', type: 'STRING', required: false, maxLength: 256 }],
  readOnly: true,
  timeoutMs: 5000,
  maxBytes: 262144,
}

const rules: readonly LogSourceErrorClassRule[] = [
  { errorClass: 'DATABASE_TIMEOUT', level: 'ERROR', messageContains: ['SQLTimeoutException'] },
  { errorClass: 'PAYMENT_DECLINED', loggerPrefix: 'com.acme.payments', messageContains: ['declined'] },
  { errorClass: 'AUTH_FAILURE', level: 'WARN', messageContains: ['authentication failed'] },
]

describe('redactApplicationLogMessage', () => {
  it('redacts generic sensitive values and configured field assignments', () => {
    const message = 'contact alice@example.com phone 13800138000 customerId=CUST-123 accountId: ACC-9'
    const redacted = redactApplicationLogMessage(message, pii)
    expect(redacted).not.toContain('alice@example.com')
    expect(redacted).not.toContain('13800138000')
    expect(redacted).toContain('customerId=[REDACTED]')
    expect(redacted).toContain('accountId=[REDACTED]')
  })

  it('leaves messages unchanged when redaction is NONE', () => {
    const none: PiiConfig = {
      classes: [{ piiClass: 'LOG_CUSTOMER_DATA', fields: ['message'], redaction: 'NONE', retentionDays: 180 }],
    }
    expect(redactApplicationLogMessage('alice@example.com', none)).toBe('alice@example.com')
  })
})

describe('truncateLogMessage', () => {
  it('truncates messages beyond the maximum length', () => {
    const long = 'x'.repeat(LOG_MESSAGE_MAX_CHARS + 50)
    expect(truncateLogMessage(long)).toHaveLength(LOG_MESSAGE_MAX_CHARS)
  })
})

describe('mapErrorClass', () => {
  it('returns the first matching rule with all conditions satisfied', () => {
    expect(mapErrorClass('ERROR', 'com.acme.db', 'SQLTimeoutException: slow', rules)).toBe('DATABASE_TIMEOUT')
    expect(mapErrorClass('ERROR', 'com.acme.payments', 'payment declined', rules)).toBe('PAYMENT_DECLINED')
    expect(mapErrorClass('WARN', 'com.acme.auth', 'authentication failed for user', rules)).toBe('AUTH_FAILURE')
  })

  it('returns null when no rule matches', () => {
    expect(mapErrorClass('INFO', 'com.acme.db', 'SQLTimeoutException', rules)).toBeNull()
    expect(mapErrorClass('ERROR', 'com.acme.db', 'ok', rules)).toBeNull()
    expect(mapErrorClass('ERROR', 'com.acme.db', 'SQLTimeoutException', [])).toBeNull()
  })
})

describe('parseSshLogOutput', () => {
  it('parses headers, trace ids, and multiline continuations', () => {
    const stdout = [
      '2026-01-01 10:00:00.000 ERROR com.acme.db traceId=trace-1 SQLTimeoutException: first',
      '  at com.acme.Db.call(Db.java:10)',
      '2026-01-01T10:00:01Z WARN com.acme.auth [traceId=trace-2] authentication failed',
      '2026-01-01 10:00:02 INFO com.acme.app plain message',
    ].join('\n')
    const parsed = parseSshLogOutput(stdout)
    expect(parsed.entries).toHaveLength(3)
    expect(parsed.entries[0]).toMatchObject({ level: 'ERROR', logger: 'com.acme.db', traceId: 'trace-1' })
    expect(parsed.entries[0]!.message).toContain('at com.acme.Db.call')
    expect(parsed.entries[1]).toMatchObject({ level: 'WARN', logger: 'com.acme.auth', traceId: 'trace-2' })
    expect(parsed.entries[2]).toMatchObject({ level: 'INFO', logger: 'com.acme.app', traceId: null })
    expect(parsed.parseErrors).toBe(0)
  })

  it('flags a truncated head, rotation, truncation marker, and encoding replacement', () => {
    const stdout = [
      'continuation before any header',
      '2026-01-01 10:00:00 INFO com.acme.app line one',
      '[risk-monitor:file-rotated]',
      '2026-01-01 10:00:01 ERROR com.acme.db bad \uFFFD bytes',
      '[risk-monitor:file-truncated]',
    ].join('\n')
    const parsed = parseSshLogOutput(stdout)
    expect(parsed.truncatedHead).toBe(true)
    expect(parsed.rotationDetected).toBe(true)
    expect(parsed.truncationMarker).toBe(true)
    expect(parsed.encodingReplacement).toBe(true)
    expect(parsed.parseErrors).toBe(1)
    expect(parsed.entries).toHaveLength(2)
  })
})

describe('bindLogQueryCommand', () => {
  it('binds keyword as a literal argument and keeps the template path fixed', () => {
    const bound = bindLogQueryCommand(template, 'path/to/file; rm -rf / $(whoami)')
    expect(bound.argv).toEqual(['grep', '-F', '-e', 'path/to/file; rm -rf / $(whoami)', '/var/log/risk-monitor/app.log'])
    expect(bound.commandTemplateId).toBe('tpl-app-log-query')
  })

  it('binds an empty keyword', () => {
    expect(bindLogQueryCommand(template, '').argv[3]).toBe('')
  })

  it('rejects newlines, control characters, and overlong keywords', () => {
    expect(() => bindLogQueryCommand(template, 'a\nb')).toThrow('Keyword must be at most 256 characters without control characters')
    expect(() => bindLogQueryCommand(template, 'a\u0000b')).toThrow('Keyword must be at most 256 characters without control characters')
    expect(() => bindLogQueryCommand(template, 'a'.repeat(257))).toThrow('Keyword must be at most 256 characters without control characters')
  })

  it('rejects templates that require unsupported parameters or reference them', () => {
    const unsupported: CommandTemplateConfig = {
      ...template,
      command: ['grep', '-F', '-e', '{keyword}', '{path}'],
      params: [
        { name: 'keyword', type: 'STRING', required: false, maxLength: 256 },
        { name: 'path', type: 'STRING', required: true, maxLength: 256 },
      ],
    }
    expect(() => bindLogQueryCommand(unsupported, 'x')).toThrow('requires unsupported parameter path')
    const referenced: CommandTemplateConfig = {
      ...template,
      command: ['cat', '{path}'],
      params: [{ name: 'path', type: 'STRING', required: false, maxLength: 256 }],
    }
    expect(() => bindLogQueryCommand(referenced, 'x')).toThrow('references unsupported parameter path')
  })
})
