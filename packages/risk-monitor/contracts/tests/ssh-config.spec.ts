import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  businessConfigSchema,
  commandTemplateConfigSchema,
  isSafeSshParameterValue,
  sshConfigSchema,
  validateBusinessConfig,
  validateCommandTemplateConfig,
  validateSshConfig,
  type BusinessConfig,
  type CommandTemplateConfig,
} from '../src/index.ts'

function loadSample(): BusinessConfig {
  return businessConfigSchema.parse(load(readFileSync(new URL('../config/samples/business-config.yaml', import.meta.url), 'utf8')))
}

const validFingerprint = 'SHA256:' + 'A'.repeat(43)

function withTemplates(config: BusinessConfig, templates: CommandTemplateConfig[]): BusinessConfig {
  return { ...config, commandTemplates: templates }
}

describe('SSH command template configuration', () => {
  it('parses and validates the sample command templates and pinned SSH endpoint', () => {
    const config = loadSample()
    expect(validateBusinessConfig(config)).toEqual([])
    expect(config.commandTemplates.map(template => template.commandTemplateId)).toContain('tpl-java-metrics')
    expect(config.ssh?.endpoints[0]?.hostKeyFingerprints).toEqual([validFingerprint])
  })

  it('rejects unsafe command text, non-read-only executables, and traversal', () => {
    const unsafeCommands: string[][] = [
      ['cat', '/etc/passwd; rm -rf /'],
      ['cat', '/etc/passwd', '|', 'sh'],
      ['sh', '-c', 'cat /etc/passwd'],
      ['rm', '/etc/passwd'],
      ['cat', '/var/log/../../etc/shadow'],
      ['cat', '/etc/passwd > /tmp/leak'],
      ['cat', '/etc/passwd && id'],
      ['cat', '$(id)'],
      ['cat', '`id`'],
      ['{command}', '/etc/passwd'],
      ['cat', '/etc/passwd\nid'],
      ['cat', '/etc/passwd', '2>&1'],
      ['cat', '/etc/passwd', '${HOME}'],
      ['/usr/bin/../bin/cat', '/etc/passwd'],
    ]
    for (const command of unsafeCommands) {
      const template = commandTemplateConfigSchema.parse({
        commandTemplateId: 'tpl-unsafe',
        version: '1',
        command,
        params: command.includes('/etc/{path}') ? [{ name: 'path', type: 'STRING' }] : [],
        readOnly: true,
        timeoutMs: 1000,
        maxBytes: 1024,
      })
      expect(validateCommandTemplateConfig(template), command.join(' ')).not.toEqual([])
    }
  })

  it('rejects malformed parameter declarations and unused or undeclared parameters', () => {
    const base = {
      commandTemplateId: 'tpl-params',
      version: '1',
      command: ['cat', '/var/log/{service}.log'],
      readOnly: true as const,
      timeoutMs: 1000,
      maxBytes: 1024,
    }
    const valid = commandTemplateConfigSchema.parse({ ...base, params: [{ name: 'service', type: 'STRING', pattern: '^[a-z]+$' }] })
    expect(validateCommandTemplateConfig(valid)).toEqual([])

    const cases: Array<{ params: unknown; code: string }> = [
      { params: [{ name: 'service', type: 'ENUM' }], code: 'COMMAND_TEMPLATE_ENUM_VALUES_MISSING' },
      { params: [{ name: 'service', type: 'ENUM', allowedValues: ['ok;id'] }], code: 'COMMAND_TEMPLATE_PARAM_VALUE_UNSAFE' },
      { params: [{ name: 'service', type: 'STRING', allowedValues: ['ok'] }], code: 'COMMAND_TEMPLATE_ENUM_VALUES_UNEXPECTED' },
      { params: [{ name: 'service', type: 'STRING', pattern: '[' }], code: 'COMMAND_TEMPLATE_PATTERN_INVALID' },
      { params: [{ name: 'service', type: 'INTEGER', pattern: '^[0-9]+$' }], code: 'COMMAND_TEMPLATE_PATTERN_UNEXPECTED' },
      { params: [{ name: 'other', type: 'STRING' }], code: 'COMMAND_TEMPLATE_PARAM_UNDECLARED' },
      { params: [{ name: 'service', type: 'STRING' }, { name: 'unused', type: 'STRING' }], code: 'COMMAND_TEMPLATE_PARAM_UNUSED' },
      { params: [{ name: 'service', type: 'STRING' }, { name: 'service', type: 'STRING' }], code: 'DUPLICATE_COMMAND_TEMPLATE_PARAM' },
    ]
    for (const { params, code } of cases) {
      const template = commandTemplateConfigSchema.parse({ ...base, params })
      expect(validateCommandTemplateConfig(template).map(issue => issue.code), JSON.stringify(params)).toContain(code)
    }
    expect(commandTemplateConfigSchema.safeParse({ ...base, readOnly: false }).success).toBe(false)
  })

  it('accepts only safe shell parameter values', () => {
    for (const value of ['java', 'app-1', '10.0.0.1']) {
      expect(isSafeSshParameterValue(value), value).toBe(true)
    }
    for (const value of ['', '-rf', 'a;b', 'a b', 'a|b', '$(id)', 'a/b', '../etc', 'a\nb', 'a"b', "a'b", 'a`b`', 'a{b}', 'path/to/file']) {
      expect(isSafeSshParameterValue(value), value).toBe(false)
    }
  })

  it('validates host key fingerprints and SSH endpoint uniqueness', () => {
    const config = loadSample()
    const ssh = config.ssh
    expect(ssh).toBeDefined()
    if (ssh === undefined) return
    expect(validateSshConfig(ssh)).toEqual([])
    expect(sshConfigSchema.safeParse({ endpoints: [{ endpointRef: 'e', host: '127.0.0.1' }] }).success).toBe(false)
    expect(sshConfigSchema.safeParse({ endpoints: [{ endpointRef: 'e', host: '127.0.0.1', hostKeyFingerprints: ['MD5:abc'] }] }).success).toBe(false)
    expect(sshConfigSchema.safeParse({ endpoints: [{ endpointRef: 'e', host: 'user@host', hostKeyFingerprints: [validFingerprint] }] }).success).toBe(false)
    expect(validateSshConfig({
      ...ssh,
      endpoints: [ssh.endpoints[0]!, { ...ssh.endpoints[0]!, host: '..' }],
    }).map(issue => issue.code)).toEqual(expect.arrayContaining(['DUPLICATE_SSH_ENDPOINT', 'SSH_ENDPOINT_HOST_INVALID']))
  })

  it('requires registered templates and endpoints and pins template versions', () => {
    const config = loadSample()
    expect(validateBusinessConfig(withTemplates(config, []))).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: 'UNKNOWN_COMMAND_TEMPLATE' })]),
    )
    const template = config.commandTemplates.find(entry => entry.commandTemplateId === 'tpl-java-metrics')!
    const pinned = config.targets.map(target => ({
      ...target,
      mapping: target.mapping?.map(manifest => manifest.component === 'JAVA'
        ? { ...manifest, sourceReference: { type: 'SSH_TEMPLATE' as const, id: 'tpl-java-metrics', version: '1' } }
        : manifest),
    }))
    const mismatch = withTemplates({ ...config, targets: pinned }, config.commandTemplates.map(entry => entry.commandTemplateId === 'tpl-java-metrics' ? { ...entry, version: '2' } : entry))
    expect(validateBusinessConfig(mismatch)).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: 'COMMAND_TEMPLATE_VERSION_MISMATCH' })]),
    )
    const duplicate = withTemplates(config, [...config.commandTemplates, template])
    expect(validateBusinessConfig(duplicate)).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: 'DUPLICATE_COMMAND_TEMPLATE' })]),
    )
    const unknownEndpoint = { ...config, ssh: { ...config.ssh!, endpoints: [] } }
    expect(validateBusinessConfig(unknownEndpoint)).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: 'UNKNOWN_SSH_ENDPOINT' })]),
    )
  })

  it('accepts a versioned source reference object matching the template version', () => {
    const config = loadSample()
    const targets = config.targets.map(target => ({
      ...target,
      mapping: target.mapping?.map(manifest => manifest.component === 'JAVA'
        ? { ...manifest, sourceReference: { type: 'SSH_TEMPLATE' as const, id: 'tpl-java-metrics', version: '1' } }
        : manifest),
    }))
    expect(validateBusinessConfig({ ...config, targets })).toEqual([])
    const mismatch = config.targets.map(target => ({
      ...target,
      mapping: target.mapping?.map(manifest => manifest.component === 'JAVA'
        ? { ...manifest, sourceReference: { type: 'SSH_TEMPLATE' as const, id: 'tpl-java-metrics', version: '2' } }
        : manifest),
    }))
    expect(validateBusinessConfig({ ...config, targets: mismatch })).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: 'COMMAND_TEMPLATE_VERSION_MISMATCH' })]),
    )
  })
})
