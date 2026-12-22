import { describe, expect, it } from 'vitest'
import {
  collectSystemMetricsInputSchema,
  type CommandTemplateConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { bindSshCommand, RiskMonitorCollectionError } from '../src/index.ts'

const JAVA_PATH = '/opt/risk-monitor/metrics/java.json'

function template(overrides: Partial<CommandTemplateConfig> = {}): CommandTemplateConfig {
  return {
    commandTemplateId: 'tpl-java-metrics',
    version: '3',
    command: ['head', '-n', '{lines}', JAVA_PATH],
    params: [{ name: 'lines', type: 'INTEGER', required: true, maxLength: 4 }],
    readOnly: true,
    timeoutMs: 2000,
    maxBytes: 4096,
    ...overrides,
  }
}

function expectCode(run: () => unknown, code: string): void {
  try {
    run()
  } catch (error) {
    expect(error).toBeInstanceOf(RiskMonitorCollectionError)
    expect((error as RiskMonitorCollectionError).code).toBe(code)
    return
  }
  throw new Error(`expected ${code}`)
}

describe('bindSshCommand', () => {
  it('binds declared parameters into the fixed read-only argv and keeps template version and limits', () => {
    const bound = bindSshCommand(template(), { lines: '20' })
    expect(bound).toEqual({
      commandTemplateId: 'tpl-java-metrics',
      templateVersion: '3',
      argv: ['head', '-n', '20', JAVA_PATH],
      timeoutMs: 2000,
      maxBytes: 4096,
    })
  })

  it('rejects undeclared and missing parameters without echoing supplied values', () => {
    expectCode(() => bindSshCommand(template(), { lines: '20', extra: 'x' }), 'QUERY_REJECTED')
    expectCode(() => bindSshCommand(template(), {}), 'QUERY_REJECTED')
    try {
      bindSshCommand(template(), { lines: 'secret-marker;id' })
    } catch (error) {
      expect((error as Error).message).not.toContain('secret-marker')
    }
  })

  it.each([
    '20; rm -rf /',
    '20|cat',
    '20&&id',
    '$(id)',
    '`id`',
    '../etc/passwd',
    '-n',
    '1 2',
    '20\nid',
    '20>out',
    '20$HOME',
    '20#comment',
  ])('rejects unsafe parameter value %j', (value) => {
    expectCode(() => bindSshCommand(template(), { lines: value }), 'QUERY_REJECTED')
  })

  it('validates integer, enum, pattern, and maximum length constraints', () => {
    expectCode(() => bindSshCommand(template(), { lines: '20a' }), 'QUERY_REJECTED')
    expectCode(() => bindSshCommand(template(), { lines: '12345' }), 'QUERY_REJECTED')
    const enumTemplate = template({
      command: ['grep', '-c', '{level}', '/opt/risk-monitor/metrics/app.log'],
      params: [{ name: 'level', type: 'ENUM', required: true, allowedValues: ['ERROR', 'WARN'] }],
    })
    expect(bindSshCommand(enumTemplate, { level: 'ERROR' }).argv).toEqual(['grep', '-c', 'ERROR', '/opt/risk-monitor/metrics/app.log'])
    expectCode(() => bindSshCommand(enumTemplate, { level: 'DEBUG' }), 'QUERY_REJECTED')
    const patternTemplate = template({
      params: [{ name: 'lines', type: 'STRING', required: true, pattern: '[0-9]{1,3}', maxLength: 3 }],
    })
    expect(bindSshCommand(patternTemplate, { lines: '42' }).argv).toEqual(['head', '-n', '42', JAVA_PATH])
    expectCode(() => bindSshCommand(patternTemplate, { lines: '4a' }), 'QUERY_REJECTED')
  })

  it('omits an optional exact placeholder argument but rejects an embedded optional omission', () => {
    const optional = template({ params: [{ name: 'lines', type: 'INTEGER', required: false, maxLength: 4 }] })
    expect(bindSshCommand(optional, {}).argv).toEqual(['head', '-n', JAVA_PATH])
    const embedded = template({
      command: ['head', '--lines={lines}', JAVA_PATH],
      params: [{ name: 'lines', type: 'INTEGER', required: false, maxLength: 4 }],
    })
    expectCode(() => bindSshCommand(embedded, {}), 'QUERY_REJECTED')
    expect(bindSshCommand(embedded, { lines: '5' }).argv).toEqual(['head', '--lines=5', JAVA_PATH])
  })

  it('rejects templates that are not fixed read-only commands', () => {
    expectCode(() => bindSshCommand(template({ command: ['rm', '-rf', '/'] }), {}), 'MAPPING_INVALID')
    expectCode(() => bindSshCommand(template({ command: ['bash', '-c', 'id'] }), {}), 'MAPPING_INVALID')
    expectCode(() => bindSshCommand(template({ command: ['cat', '/opt/x;id'] }), {}), 'MAPPING_INVALID')
    expectCode(() => bindSshCommand(template({ command: ['cat', '/opt/../secret'] }), {}), 'MAPPING_INVALID')
  })
})

describe('collect_system_metrics input surface', () => {
  it('accepts only logical target, component, metric, range, and mode fields', () => {
    const base = { targetIds: ['target-app-1'], components: ['JAVA'], mode: 'WINDOW' }
    expect(collectSystemMetricsInputSchema.safeParse(base).success).toBe(true)
    for (const forbidden of [
      { host: '10.0.0.1' },
      { path: '/etc/passwd' },
      { command: 'cat /etc/passwd' },
      { commandTemplateId: 'tpl-java-metrics' },
      { endpointRef: 'endpoint-ref/ssh-app-1' },
      { credentialRef: 'RISK_MONITOR_SSH_RO' },
    ]) {
      expect(collectSystemMetricsInputSchema.safeParse({ ...base, ...forbidden }).success).toBe(false)
    }
  })
})
