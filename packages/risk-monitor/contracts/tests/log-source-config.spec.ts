import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import { businessConfigSchema, validateBusinessConfig, type BusinessConfig } from '../src/index.ts'

const samplePath = fileURLToPath(new URL('../config/samples/business-config.yaml', import.meta.url))

function sample(): BusinessConfig {
  const raw = load(readFileSync(samplePath, 'utf8'))
  return businessConfigSchema.parse(raw)
}

function codes(config: BusinessConfig): string[] {
  return validateBusinessConfig(config).map(issue => issue.code)
}

function clone(config: BusinessConfig): BusinessConfig {
  return structuredClone(config)
}

describe('logSources configuration validation', () => {
  it('accepts the sample log sources', () => {
    expect(validateBusinessConfig(sample())).toEqual([])
  })

  it('rejects duplicate log source ids', () => {
    const config = clone(sample())
    config.logSources.push(structuredClone(config.logSources[0]!))
    expect(codes(config)).toContain('DUPLICATE_LOG_SOURCE_ID')
  })

  it('rejects an SSH_FILE source with a source mapping', () => {
    const config = clone(sample())
    const ssh = config.logSources.find(source => source.type === 'SSH_FILE')!
    ssh.mapping = structuredClone(config.logSources.find(source => source.type === 'MYSQL_LOG_TABLE')!.mapping)
    expect(codes(config)).toContain('LOG_SOURCE_MAPPING_UNEXPECTED')
  })

  it('rejects an SSH_FILE source whose command template does not declare keyword', () => {
    const config = clone(sample())
    const template = config.commandTemplates.find(item => item.commandTemplateId === 'tpl-app-log-query')!
    template.params = []
    expect(codes(config)).toContain('LOG_SOURCE_KEYWORD_PARAM_MISSING')
  })

  it('rejects an SSH_FILE source with an unknown command template or endpoint', () => {
    const config = clone(sample())
    const ssh = config.logSources.find(source => source.type === 'SSH_FILE')!
    ssh.commandTemplateId = 'tpl-missing'
    ssh.endpointRef = 'endpoint-ref/missing'
    const result = codes(config)
    expect(result).toContain('UNKNOWN_COMMAND_TEMPLATE')
    expect(result).toContain('UNKNOWN_SSH_ENDPOINT')
  })

  it('rejects a MYSQL_LOG_TABLE source with a command template', () => {
    const config = clone(sample())
    const mysql = config.logSources.find(source => source.type === 'MYSQL_LOG_TABLE')!
    mysql.commandTemplateId = 'tpl-app-log-query'
    expect(codes(config)).toContain('LOG_SOURCE_COMMAND_TEMPLATE_UNEXPECTED')
  })

  it('rejects a MYSQL_LOG_TABLE source missing its mapping or query template', () => {
    const config = clone(sample())
    const mysql = config.logSources.find(source => source.type === 'MYSQL_LOG_TABLE')!
    mysql.mapping = null
    mysql.sourceSchema = null
    mysql.queryTemplateId = null
    const result = codes(config)
    expect(result).toContain('MISSING_LOG_SOURCE_MAPPING')
    expect(result).toContain('SOURCE_SCHEMA_MISSING')
    expect(result).toContain('MISSING_LOG_SOURCE_QUERY_TEMPLATE')
  })

  it('rejects a field whitelist that omits a referenced source column', () => {
    const config = clone(sample())
    const mysql = config.logSources.find(source => source.type === 'MYSQL_LOG_TABLE')!
    mysql.fieldWhitelist = mysql.fieldWhitelist.filter(column => column !== 'message')
    expect(codes(config)).toContain('SOURCE_COLUMN_NOT_WHITELISTED')
  })

  it('rejects query limits that exceed the global query limits', () => {
    const config = clone(sample())
    const mysql = config.logSources.find(source => source.type === 'MYSQL_LOG_TABLE')!
    mysql.queryLimits = { maxRangeSeconds: 90000, maxLimit: 501, maxBytes: 1, timeoutMs: 60001 }
    expect(codes(config)).toContain('LOG_SOURCE_LIMIT_EXCEEDS_GLOBAL')
  })

  it('rejects invalid global log query limits', () => {
    const config = clone(sample())
    config.queries.limits.logsDefault = 600
    config.queries.limits.logsMax = 501
    config.queries.limits.logsMaxRangeSeconds = 86401
    config.queries.limits.logsSyncMs = 60001
    const result = codes(config)
    expect(result.filter(code => code === 'LOG_QUERY_LIMIT_INVALID').length).toBeGreaterThanOrEqual(4)
  })

  it('requires at least one condition per errorClass rule', () => {
    const config = clone(sample())
    const mysql = config.logSources.find(source => source.type === 'MYSQL_LOG_TABLE')!
    mysql.errorClassMapping = [{ errorClass: 'BROKEN' }]
    expect(codes(config)).toContain('LOG_SOURCE_ERROR_CLASS_RULE_EMPTY')
  })
})
