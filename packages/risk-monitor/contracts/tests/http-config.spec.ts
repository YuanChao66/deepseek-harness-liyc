import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  businessConfigSchema,
  cidrOverlapsBlockedAddress,
  classifyIpAddress,
  httpConfigSchema,
  httpTemplateConfigSchema,
  ipAddressInCidr,
  isAddressAllowedByPolicy,
  isHostnameBlocked,
  isSafeHttpParameterValue,
  normalizeHttpHostname,
  parseCidrBlock,
  parseIpAddress,
  validateBusinessConfig,
  validateHttpConfig,
  validateHttpTemplateConfig,
  type BusinessConfig,
} from '../src/index.ts'

function loadSample(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

const baseEndpoint = {
  endpointRef: 'endpoint-ref/http-app-1',
  baseUrl: 'https://metrics.example.com:8443',
  allowedHosts: ['metrics.example.com'],
  allowedCidrs: ['93.184.216.0/24'],
}

const validTemplate = {
  httpTemplateId: 'tpl-metrics',
  version: '1',
  method: 'GET' as const,
  readOnly: true as const,
  path: '/metrics/{service}',
  query: [{ name: 'window', value: '{window}' }],
  params: [
    { name: 'service', type: 'STRING' as const, pattern: '^[a-z]+$' },
    { name: 'window', type: 'ENUM' as const, allowedValues: ['1m', '5m'] },
  ],
  parserId: 'parser-tomcat',
  parserVersion: '1',
  timeoutMs: 5000,
  maxBytes: 65536,
}

describe('HTTP endpoint and template configuration', () => {
  it('parses and validates the sample HTTP template and endpoint', () => {
    const config = loadSample()
    expect(validateBusinessConfig(config)).toEqual([])
    expect(config.httpTemplates.map(template => template.httpTemplateId)).toContain('tpl-tomcat-metrics')
    expect(config.http?.endpoints.map(endpoint => endpoint.endpointRef)).toContain('endpoint-ref/http-app-1')
    const tomcat = config.targets.flatMap(target => target.mapping ?? []).find(manifest => manifest.component === 'TOMCAT')
    expect(tomcat?.collectionMode).toBe('HTTP')
    expect(tomcat?.endpointRef).toBe('endpoint-ref/http-app-1')
    expect(tomcat?.sourceReference).toEqual({ type: 'HTTP_TEMPLATE', id: 'tpl-tomcat-metrics', version: '1' })
  })

  it('rejects non-HTTPS, credential-bearing, non-allowlisted, and invalid-CIDR endpoints', () => {
    const http = httpConfigSchema.parse({ endpoints: [baseEndpoint] })
    expect(validateHttpConfig(http, 'PRODUCTION')).toEqual([])
    const cases: Array<{ endpoint: Record<string, unknown>; code: string; provenance?: 'PRODUCTION' | 'TEST_FIXTURE' }> = [
      { endpoint: { ...baseEndpoint, baseUrl: 'http://metrics.example.com/metrics' }, code: 'HTTP_ENDPOINT_REQUIRES_TLS' },
      { endpoint: { ...baseEndpoint, baseUrl: 'https://user:pass@metrics.example.com/metrics' }, code: 'HTTP_ENDPOINT_EMBEDDED_CREDENTIALS' },
      { endpoint: { ...baseEndpoint, baseUrl: 'https://metrics.example.com/metrics?x=1' }, code: 'INVALID_HTTP_ENDPOINT' },
      { endpoint: { ...baseEndpoint, allowedHosts: ['other.example.com'] }, code: 'HTTP_ENDPOINT_HOST_NOT_ALLOWED' },
      { endpoint: { ...baseEndpoint, allowedHosts: ['not a host'] }, code: 'HTTP_ALLOWED_HOST_INVALID' },
      { endpoint: { ...baseEndpoint, allowedCidrs: ['203.0.113.0/99'] }, code: 'HTTP_ALLOWED_CIDR_INVALID' },
      { endpoint: { ...baseEndpoint, baseUrl: 'https://10.0.0.5/metrics', allowedHosts: ['10.0.0.5'], allowedCidrs: ['10.0.0.0/8'] }, code: 'HTTP_ENDPOINT_ADDRESS_BLOCKED' },
      { endpoint: { ...baseEndpoint, allowedHosts: ['metrics.example.com', '169.254.169.254'] }, code: 'HTTP_ALLOWED_HOST_BLOCKED' },
      { endpoint: { ...baseEndpoint, allowedHosts: ['metrics.example.com', 'localhost'] }, code: 'HTTP_ALLOWED_HOST_BLOCKED' },
      { endpoint: { ...baseEndpoint, allowedCidrs: ['93.184.216.0/24', '10.0.0.0/8'] }, code: 'HTTP_ALLOWED_CIDR_BLOCKED' },
      { endpoint: { ...baseEndpoint, allowedCidrs: ['93.184.216.0/24', '169.254.0.0/16'] }, code: 'HTTP_ALLOWED_CIDR_BLOCKED', provenance: 'TEST_FIXTURE' },
      { endpoint: { ...baseEndpoint, tls: { serverName: 'bad name' } }, code: 'HTTP_TLS_SERVER_NAME_INVALID' },
    ]
    for (const { endpoint, code, provenance } of cases) {
      const parsed = httpConfigSchema.parse({ endpoints: [endpoint] })
      expect(validateHttpConfig(parsed, provenance ?? 'PRODUCTION').map(issue => issue.code), JSON.stringify(endpoint)).toContain(code)
    }
    const duplicate = httpConfigSchema.parse({ endpoints: [baseEndpoint, baseEndpoint] })
    expect(validateHttpConfig(duplicate, 'PRODUCTION').map(issue => issue.code)).toContain('DUPLICATE_HTTP_ENDPOINT')
  })

  it('allows loopback and private fixtures only under TEST_FIXTURE provenance', () => {
    const fixture = httpConfigSchema.parse({
      endpoints: [{
        endpointRef: 'endpoint-ref/local',
        baseUrl: 'https://127.0.0.1:8443',
        allowedHosts: ['127.0.0.1'],
        allowedCidrs: ['127.0.0.1/32'],
      }],
    })
    expect(validateHttpConfig(fixture, 'TEST_FIXTURE')).toEqual([])
    expect(validateHttpConfig(fixture, 'PRODUCTION').map(issue => issue.code)).toEqual(
      expect.arrayContaining(['HTTP_ENDPOINT_ADDRESS_BLOCKED', 'HTTP_ALLOWED_HOST_BLOCKED', 'HTTP_ALLOWED_CIDR_BLOCKED']),
    )
  })

  it('rejects non-GET and writable HTTP templates', () => {
    expect(httpTemplateConfigSchema.safeParse({ ...validTemplate, method: 'POST' }).success).toBe(false)
    expect(httpTemplateConfigSchema.safeParse({ ...validTemplate, method: 'DELETE' }).success).toBe(false)
    expect(httpTemplateConfigSchema.safeParse({ ...validTemplate, readOnly: false }).success).toBe(false)
    expect(httpTemplateConfigSchema.safeParse({ ...validTemplate, body: '{}' }).success).toBe(false)
    const parsed = httpTemplateConfigSchema.parse(validTemplate)
    expect(validateHttpTemplateConfig(parsed)).toEqual([])
    const writable = structuredClone(parsed)
    ;(writable as { method: string }).method = 'POST'
    ;(writable as { readOnly: boolean }).readOnly = false
    expect(validateHttpTemplateConfig(writable).map(issue => issue.code)).toEqual(
      expect.arrayContaining(['HTTP_TEMPLATE_METHOD_NOT_READ_ONLY', 'HTTP_TEMPLATE_READ_ONLY_REQUIRED']),
    )
  })

  it('rejects unsafe paths, query strings, and parameter declarations', () => {
    const unsafeTemplates: Array<{ patch: Record<string, unknown>; code: string }> = [
      { patch: { path: 'metrics/tomcat' }, code: 'HTTP_TEMPLATE_PATH_INVALID' },
      { patch: { path: '/metrics/../admin' }, code: 'HTTP_TEMPLATE_PATH_INVALID' },
      { patch: { path: '/metrics//tomcat' }, code: 'HTTP_TEMPLATE_PATH_INVALID' },
      { patch: { path: 'https://evil.example/metrics' }, code: 'HTTP_TEMPLATE_PATH_INVALID' },
      { patch: { path: '/metrics/%2e%2e/admin' }, code: 'HTTP_TEMPLATE_PATH_INVALID' },
      { patch: { path: '/metrics/{service' }, code: 'HTTP_TEMPLATE_PLACEHOLDER_INVALID' },
      { patch: { query: [{ name: 'window', value: '{window}&admin=true' }] }, code: 'HTTP_TEMPLATE_QUERY_INVALID' },
      { patch: { query: [{ name: 'window', value: '{window}' }, { name: 'window', value: '1m' }] }, code: 'HTTP_TEMPLATE_QUERY_DUPLICATE' },
      { patch: { params: [{ name: 'service', type: 'ENUM' }, { name: 'window', type: 'ENUM', allowedValues: ['1m'] }] }, code: 'HTTP_TEMPLATE_ENUM_VALUES_MISSING' },
      { patch: { params: [{ name: 'service', type: 'ENUM', allowedValues: ['a/b'] }, { name: 'window', type: 'ENUM', allowedValues: ['1m'] }] }, code: 'HTTP_TEMPLATE_PARAM_VALUE_UNSAFE' },
      { patch: { params: [{ name: 'service', type: 'STRING', pattern: '[' }, { name: 'window', type: 'ENUM', allowedValues: ['1m'] }] }, code: 'HTTP_TEMPLATE_PATTERN_INVALID' },
      { patch: { params: [{ name: 'service', type: 'INTEGER', pattern: '^[0-9]+$' }, { name: 'window', type: 'ENUM', allowedValues: ['1m'] }] }, code: 'HTTP_TEMPLATE_PATTERN_UNEXPECTED' },
      { patch: { params: [{ name: 'window', type: 'ENUM', allowedValues: ['1m'] }] }, code: 'HTTP_TEMPLATE_PARAM_UNDECLARED' },
      { patch: { params: [{ name: 'service', type: 'STRING' }, { name: 'window', type: 'ENUM', allowedValues: ['1m'] }, { name: 'unused', type: 'STRING' }] }, code: 'HTTP_TEMPLATE_PARAM_UNUSED' },
      { patch: { params: [{ name: 'service', type: 'STRING' }, { name: 'service', type: 'STRING' }, { name: 'window', type: 'ENUM', allowedValues: ['1m'] }] }, code: 'DUPLICATE_HTTP_TEMPLATE_PARAM' },
    ]
    for (const { patch, code } of unsafeTemplates) {
      const template = httpTemplateConfigSchema.parse({ ...validTemplate, ...patch })
      expect(validateHttpTemplateConfig(template).map(issue => issue.code), JSON.stringify(patch)).toContain(code)
    }
  })

  it('requires registered HTTP templates, endpoints, and matching parser versions', () => {
    const config = loadSample()
    expect(validateBusinessConfig({ ...config, httpTemplates: [] }).map(issue => issue.code)).toContain('UNKNOWN_HTTP_TEMPLATE')
    const template = config.httpTemplates.find(entry => entry.httpTemplateId === 'tpl-tomcat-metrics')!
    expect(validateBusinessConfig({ ...config, httpTemplates: [...config.httpTemplates, template] }).map(issue => issue.code)).toContain('DUPLICATE_HTTP_TEMPLATE')
    expect(validateBusinessConfig({ ...config, http: { ...config.http!, endpoints: [] } }).map(issue => issue.code)).toContain('UNKNOWN_HTTP_ENDPOINT')
    const versionMismatch = { ...config, httpTemplates: config.httpTemplates.map(entry => entry.httpTemplateId === template.httpTemplateId ? { ...entry, version: '2' } : entry) }
    expect(validateBusinessConfig(versionMismatch).map(issue => issue.code)).toContain('HTTP_TEMPLATE_VERSION_MISMATCH')
    const parserMismatch = { ...config, httpTemplates: config.httpTemplates.map(entry => entry.httpTemplateId === template.httpTemplateId ? { ...entry, parserVersion: '2' } : entry) }
    expect(validateBusinessConfig(parserMismatch).map(issue => issue.code)).toContain('HTTP_PARSER_MISMATCH')
    const duplicateEndpoint = { ...config, http: { ...config.http!, endpoints: [...config.http!.endpoints, config.http!.endpoints[0]!] } }
    expect(validateBusinessConfig(duplicateEndpoint).map(issue => issue.code)).toContain('DUPLICATE_HTTP_ENDPOINT')
  })

  it('accepts safe HTTP parameter values and rejects unsafe ones', () => {
    for (const value of ['tomcat', 'app-1', '1m', '10.0.0.1']) {
      expect(isSafeHttpParameterValue(value), value).toBe(true)
    }
    for (const value of ['', 'a b', 'a/b', 'a\\b', 'a?b', 'a#b', '../etc', 'a\nb', 'a\u0000b']) {
      expect(isSafeHttpParameterValue(value), value).toBe(false)
    }
  })
})

describe('HTTP address policy', () => {
  it('classifies IPv4 and IPv6 addresses', () => {
    const expectClass = (value: string, expected: string): void => {
      const parsed = parseIpAddress(value)
      expect(parsed, value).toBeDefined()
      if (parsed === undefined) return
      expect(classifyIpAddress(parsed), value).toBe(expected)
    }
    expectClass('169.254.169.254', 'METADATA')
    expectClass('100.100.100.200', 'METADATA')
    expectClass('127.0.0.1', 'LOOPBACK')
    expectClass('10.0.0.5', 'PRIVATE')
    expectClass('172.16.0.1', 'PRIVATE')
    expectClass('192.168.1.1', 'PRIVATE')
    expectClass('169.254.1.1', 'LINK_LOCAL')
    expectClass('0.0.0.0', 'UNSPECIFIED')
    expectClass('224.0.0.1', 'MULTICAST')
    expectClass('100.64.0.1', 'RESERVED')
    expectClass('8.8.8.8', 'PUBLIC')
    expectClass('::1', 'LOOPBACK')
    expectClass('::', 'UNSPECIFIED')
    expectClass('fd00:ec2::254', 'METADATA')
    expectClass('fe80::1', 'LINK_LOCAL')
    expectClass('fd12:3456::1', 'PRIVATE')
    expectClass('::ffff:127.0.0.1', 'LOOPBACK')
    expectClass('::ffff:169.254.169.254', 'METADATA')
    expectClass('2606:4700:4700::1111', 'PUBLIC')
    expect(parseIpAddress('999.1.1.1')).toBeUndefined()
    expect(parseIpAddress('example.com')).toBeUndefined()
    expect(parseIpAddress('fe80::1%eth0')).toBeUndefined()
  })

  it('matches addresses against CIDR allowlists', () => {
    const v4 = parseIpAddress('93.184.216.34')!
    expect(ipAddressInCidr(v4, parseCidrBlock('93.184.216.0/24')!)).toBe(true)
    expect(ipAddressInCidr(v4, parseCidrBlock('93.184.216.128/25')!)).toBe(false)
    expect(ipAddressInCidr(v4, parseCidrBlock('10.0.0.0/8')!)).toBe(false)
    const v6 = parseIpAddress('2001:db8::1')!
    expect(ipAddressInCidr(v6, parseCidrBlock('2001:db8::/32')!)).toBe(true)
    expect(ipAddressInCidr(v6, parseCidrBlock('2001:db9::/32')!)).toBe(false)
    expect(parseCidrBlock('10.0.0.0')).toBeUndefined()
    expect(parseCidrBlock('10.0.0.0/33')).toBeUndefined()
  })

  it('applies allowlist policy by provenance', () => {
    const publicIp = parseIpAddress('93.184.216.34')!
    const loopback = parseIpAddress('127.0.0.1')!
    const privateIp = parseIpAddress('10.0.0.5')!
    const metadata = parseIpAddress('169.254.169.254')!
    expect(isAddressAllowedByPolicy(publicIp, 'PRODUCTION')).toBe(true)
    expect(isAddressAllowedByPolicy(loopback, 'PRODUCTION')).toBe(false)
    expect(isAddressAllowedByPolicy(privateIp, 'PRODUCTION')).toBe(false)
    expect(isAddressAllowedByPolicy(metadata, 'PRODUCTION')).toBe(false)
    expect(isAddressAllowedByPolicy(loopback, 'TEST_FIXTURE')).toBe(true)
    expect(isAddressAllowedByPolicy(privateIp, 'TEST_FIXTURE')).toBe(true)
    expect(isAddressAllowedByPolicy(metadata, 'TEST_FIXTURE')).toBe(false)
    expect(isAddressAllowedByPolicy(parseIpAddress('fe80::1')!, 'TEST_FIXTURE')).toBe(false)
  })

  it('blocks metadata hostnames always and localhost in production', () => {
    expect(isHostnameBlocked('metadata.google.internal', 'PRODUCTION')).toBe(true)
    expect(isHostnameBlocked('metadata.google.internal', 'TEST_FIXTURE')).toBe(true)
    expect(isHostnameBlocked('instance-data.ec2.internal', 'TEST_FIXTURE')).toBe(true)
    expect(isHostnameBlocked('localhost', 'PRODUCTION')).toBe(true)
    expect(isHostnameBlocked('localhost', 'TEST_FIXTURE')).toBe(false)
    expect(isHostnameBlocked('metrics.example.com', 'PRODUCTION')).toBe(false)
    expect(normalizeHttpHostname('Metrics.Example.COM.')).toBe('metrics.example.com')
    expect(normalizeHttpHostname('[::1]')).toBe('::1')
    expect(normalizeHttpHostname('bad host')).toBeUndefined()
  })

  it('rejects allowlisted CIDRs overlapping blocked ranges', () => {
    const metadataCidr = parseCidrBlock('169.254.0.0/16')!
    expect(cidrOverlapsBlockedAddress(metadataCidr, 'TEST_FIXTURE')).toBe(true)
    const privateCidr = parseCidrBlock('10.0.0.0/8')!
    expect(cidrOverlapsBlockedAddress(privateCidr, 'PRODUCTION')).toBe(true)
    expect(cidrOverlapsBlockedAddress(privateCidr, 'TEST_FIXTURE')).toBe(false)
    const publicCidr = parseCidrBlock('93.184.216.0/24')!
    expect(cidrOverlapsBlockedAddress(publicCidr, 'PRODUCTION')).toBe(false)
    const wide = parseCidrBlock('0.0.0.0/0')!
    expect(cidrOverlapsBlockedAddress(wide, 'TEST_FIXTURE')).toBe(true)
  })
})
