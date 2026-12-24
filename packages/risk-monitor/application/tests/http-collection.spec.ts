import { describe, expect, it } from 'vitest'
import {
  collectSystemMetricsInputSchema,
  type HttpTemplateConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import { bindHttpRequest, RiskMonitorCollectionError } from '../src/index.ts'

function template(overrides: Partial<HttpTemplateConfig> = {}): HttpTemplateConfig {
  return {
    httpTemplateId: 'tpl-tomcat-metrics',
    version: '2',
    method: 'GET',
    readOnly: true,
    path: '/metrics/{service}',
    query: [
      { name: 'window', value: '{window}' },
      { name: 'static', value: 'fixed' },
    ],
    params: [
      { name: 'service', type: 'STRING', required: true, pattern: '^[a-z0-9&=]+$', maxLength: 16 },
      { name: 'window', type: 'ENUM', required: true, allowedValues: ['1m', '5m'] },
    ],
    parserId: 'parser-tomcat',
    parserVersion: '1',
    timeoutMs: 2000,
    maxBytes: 4096,
    maxRequestsPerMinute: 30,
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

describe('bindHttpRequest', () => {
  it('binds declared parameters into a fixed GET path and query and keeps version and limits', () => {
    const bound = bindHttpRequest(template(), { service: 'tomcat', window: '5m' })
    expect(bound).toEqual({
      httpTemplateId: 'tpl-tomcat-metrics',
      templateVersion: '2',
      method: 'GET',
      path: '/metrics/tomcat',
      query: [
        { name: 'window', value: '5m' },
        { name: 'static', value: 'fixed' },
      ],
      timeoutMs: 2000,
      maxBytes: 4096,
      maxRequestsPerMinute: 30,
      parserId: 'parser-tomcat',
      parserVersion: '1',
    })
  })

  it('percent-encodes bound values so they cannot alter the path or query structure', () => {
    const bound = bindHttpRequest(template(), { service: 'a&b=c', window: '1m' })
    expect(bound.path).toBe('/metrics/a%26b%3Dc')
    expect(bound.query[0]).toEqual({ name: 'window', value: '1m' })
  })

  it('rejects undeclared and missing parameters without echoing supplied values', () => {
    expectCode(() => bindHttpRequest(template(), { service: 'tomcat', window: '1m', extra: 'x' }), 'QUERY_REJECTED')
    expectCode(() => bindHttpRequest(template(), { service: 'tomcat' }), 'QUERY_REJECTED')
    try {
      bindHttpRequest(template(), { service: 'secret-marker', window: '1m' })
    } catch (error) {
      expect((error as Error).message).not.toContain('secret-marker')
    }
  })

  it.each([
    '../etc',
    'a/b',
    'a b',
    'a?b',
    'a#b',
    'a\\b',
    'a%2fb',
    'A',
  ])('rejects unsafe or pattern-violating parameter value %j', (value) => {
    expectCode(() => bindHttpRequest(template(), { service: value, window: '1m' }), 'QUERY_REJECTED')
  })

  it('validates integer, enum, pattern, and maximum length constraints', () => {
    const integerTemplate = template({
      path: '/metrics/{service}',
      params: [{ name: 'service', type: 'INTEGER', required: true, maxLength: 4 }],
      query: [],
    })
    expect(bindHttpRequest(integerTemplate, { service: '42' }).path).toBe('/metrics/42')
    expectCode(() => bindHttpRequest(integerTemplate, { service: '42a' }), 'QUERY_REJECTED')
    expectCode(() => bindHttpRequest(integerTemplate, { service: '12345' }), 'QUERY_REJECTED')
    expectCode(() => bindHttpRequest(template(), { service: 'tomcat', window: '10m' }), 'QUERY_REJECTED')
    expectCode(() => bindHttpRequest(template(), { service: 'toolongservicename', window: '1m' }), 'QUERY_REJECTED')
  })

  it('rejects writable or non-GET templates', () => {
    const writable = structuredClone(template())
    ;(writable as { method: string }).method = 'POST'
    expectCode(() => bindHttpRequest(writable, { service: 'tomcat', window: '1m' }), 'MAPPING_INVALID')
    const nonReadOnly = structuredClone(template())
    ;(nonReadOnly as { readOnly: boolean }).readOnly = false
    expectCode(() => bindHttpRequest(nonReadOnly, { service: 'tomcat', window: '1m' }), 'MAPPING_INVALID')
  })
})

describe('collect_system_metrics input surface for HTTP', () => {
  it('accepts only logical target, component, metric, range, and mode fields', () => {
    const base = { targetIds: ['target-app-1'], components: ['TOMCAT'], mode: 'WINDOW' }
    expect(collectSystemMetricsInputSchema.safeParse(base).success).toBe(true)
    for (const forbidden of [
      { url: 'https://169.254.169.254/latest/meta-data/' },
      { endpoint: 'https://metrics.example.com' },
      { method: 'POST' },
      { httpMethod: 'POST' },
      { headers: { Authorization: 'Bearer x' } },
      { body: '{}' },
      { endpointRef: 'endpoint-ref/http-app-1' },
      { credentialRef: 'RISK_MONITOR_HTTP_RO' },
      { httpTemplateId: 'tpl-tomcat-metrics' },
      { parserId: 'parser-tomcat' },
    ]) {
      expect(collectSystemMetricsInputSchema.safeParse({ ...base, ...forbidden }).success, JSON.stringify(forbidden)).toBe(false)
    }
  })
})
