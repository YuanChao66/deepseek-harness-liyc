/** Real Loader composition test for the risk-monitor Host plugin. */
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import Loader from '@deepseek-ai/cordis-plugin-loader'
import Include from '@deepseek-ai/cordis-plugin-include'
import * as SessionDataPersisted from '@deepseek-ai/dsh-session-data-persisted'
import * as SessionProjection from '@deepseek-ai/dsh-session-projection'
import * as SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as ToolRuntime from '@deepseek-ai/dsh-tools'
import * as NativeToolRegistry from '@deepseek-ai/dsh-tool-registry-native'
import { executeToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { ToolCallId } from '@deepseek-ai/dsh-llm'
import { TOOL_NAMES, toolEnvelopeSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { MemoryCredentials } from '../../../credentials/credentials/tests/memory.ts'
import * as RiskMonitorPlugin from '../src/index.ts'

const SAMPLE_BUSINESS_CONFIG = fileURLToPath(new URL('../../contracts/config/samples/business-config.yaml', import.meta.url))
const SAMPLE_PATCH = fileURLToPath(new URL('../config/samples/cordis.patch.yml', import.meta.url))
const TEST_ADMIN_KEYRING = JSON.stringify({
  keys: {
    'admin-key-1': '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11BRKX73gwDz4fwNBXotOEnHa2GguIPs0Kf2DzMQiio=\n-----END PUBLIC KEY-----\n',
  },
})

const roots: string[] = []
const contexts: Context[] = []

afterEach(async () => {
  while (contexts.length > 0) await contexts.pop()?.fiber.dispose()
  while (roots.length > 0) await rm(roots.pop() ?? '', { recursive: true, force: true })
})

function yamlConfig(dataDir: string): string {
  const sqlitePath = join(dataDir, 'risk-monitor.sqlite')
  const commandDir = join(dataDir, 'admin', 'commands')
  const acl = join(dataDir, 'admin', 'acl')
  return [
    "- name: '@deepseek-ai/dsh-session-data-persisted'",
    "- name: '@deepseek-ai/dsh-session-projection'",
    "- name: '@deepseek-ai/dsh-system-prompt'",
    '  config: {}',
    "- name: '@deepseek-ai/dsh-tools'",
    "- name: '@deepseek-ai/dsh-tool-registry-native'",
    '- id: risk-monitor',
    "  name: '@deepseek-ai/dsh-risk-monitor-plugin'",
    '  config:',
    '    enabled: true',
    `    dataDir: ${JSON.stringify(dataDir)}`,
    `    sqlitePath: ${JSON.stringify(sqlitePath)}`,
    `    businessConfigPath: ${JSON.stringify(SAMPLE_BUSINESS_CONFIG)}`,
    '    scheduler:',
    '      enabled: true',
    '    admin:',
    '      authMode: OS_ACL',
    `      commandDir: ${JSON.stringify(commandDir)}`,
    `      acl: ${JSON.stringify(acl)}`,
    '      allowedCommands:',
    '        - CONFIG_RELOAD',
    '      signingKeyRef: null',
    '      clockSkewSeconds: 300',
    '      nonceTtlSeconds: 600',
    '    notification:',
    '      agentTarget:',
    '        sessionId: session-1',
    '    logLevel: INFO',
    '    logging:',
    '      maxFileBytes: 1048576',
    '      maxFiles: 5',
    '',
  ].join('\n')
}

async function boot(dataDir: string, configText?: string): Promise<{ context: Context; configPath: string }> {
  const configPath = join(dataDir, '..', `cordis-${contexts.length}.yml`)
  await writeFile(configPath, configText ?? yamlConfig(dataDir))
  const context = new Context()
  contexts.push(context)
  context.baseUrl = pathToFileURL(dataDir).href + '/'
  await context.plugin(MemoryCredentials, {
    RISK_MONITOR_MYSQL_RO: 'test-only-mysql-value',
    RISK_MONITOR_WEBHOOK: 'test-only-webhook-value',
    RISK_MONITOR_ADMIN_SIGNING_KEY: TEST_ADMIN_KEYRING,
  })
  await context.plugin(Loader)
  context.loader.builtins.include = Include
  const modules = new Map<string, unknown>([
    ['@deepseek-ai/dsh-session-data-persisted', SessionDataPersisted],
    ['@deepseek-ai/dsh-session-projection', SessionProjection],
    ['@deepseek-ai/dsh-system-prompt', SystemPrompt],
    ['@deepseek-ai/dsh-tools', ToolRuntime],
    ['@deepseek-ai/dsh-tool-registry-native', NativeToolRegistry],
    ['@deepseek-ai/dsh-risk-monitor-plugin', RiskMonitorPlugin],
  ])
  context.loader.internal = {
    version: 'v2',
    async import(specifier: string) {
      if (!modules.has(specifier)) throw new Error(`unexpected Loader import: ${specifier}`)
      return modules.get(specifier)
    },
  } as never
  await context.loader.create({ name: 'cordis:include', config: { path: pathToFileURL(configPath).href } })
  await context.loader.await()
  return { context, configPath }
}

function riskMonitorEntry(context: Context) {
  return [...context.loader.entries()].find(entry => entry.options.id === 'risk-monitor')
}

function registeredNames(context: Context): string[] {
  return context.tools.getAll().map(tool => tool.name).filter(name => (TOOL_NAMES as readonly string[]).includes(name)).sort()
}

async function callHealth(context: Context): Promise<unknown> {
  const result = await executeToolFixture(context, {
    signal: new AbortController().signal,
    callId: brandString<ToolCallId>('call-1'),
    name: 'get_monitor_health',
    arguments: {},
  })
  const block = result.content[0]
  return JSON.parse(block?.type === 'text' ? block.text : 'null')
}

async function yamlConfigFromSample(dataDir: string): Promise<string> {
  const sample = await readFile(SAMPLE_PATCH, 'utf8')
  const marker = '- insert:\n'
  const markerIndex = sample.indexOf(marker)
  if (markerIndex < 0) throw new Error('sample patch has no insert operation')
  const entryLines = sample.slice(markerIndex + marker.length).split('\n').map((line) => {
    if (line.startsWith('    ')) return line.slice(4)
    return line
  })
  const entry = entryLines.join('\n')
    .replace(/dataDir: .*/u, `dataDir: ${JSON.stringify(dataDir)}`)
    .replace(/sqlitePath: .*/u, `sqlitePath: ${JSON.stringify(join(dataDir, 'risk-monitor.sqlite'))}`)
    .replace(/businessConfigPath: .*/u, `businessConfigPath: ${JSON.stringify(SAMPLE_BUSINESS_CONFIG)}`)
    .replace(/commandDir: .*/u, `commandDir: ${JSON.stringify(join(dataDir, 'admin', 'commands'))}`)
  return [
    "- name: '@deepseek-ai/dsh-session-data-persisted'",
    "- name: '@deepseek-ai/dsh-session-projection'",
    "- name: '@deepseek-ai/dsh-system-prompt'",
    '  config: {}',
    "- name: '@deepseek-ai/dsh-tools'",
    "- name: '@deepseek-ai/dsh-tool-registry-native'",
    entry,
    '',
  ].join('\n')
}

describe('risk-monitor Host plugin composition', () => {
  it('boots from the packaged cordis.patch.yml sample', async () => {
    const root = await mkdtemp(join(tmpdir(), 'risk-monitor-composition-'))
    roots.push(root)
    const dataDir = join(root, 'data')
    const configText = await yamlConfigFromSample(dataDir)
    const { context } = await boot(dataDir, configText)
    expect(registeredNames(context)).toEqual([...TOOL_NAMES].sort())
    expect(existsSync(join(dataDir, '.risk-monitor.lock'))).toBe(true)
    expect(existsSync(join(dataDir, 'risk-monitor.sqlite'))).toBe(true)
    const entry = riskMonitorEntry(context)
    expect(entry?.options.config).toMatchObject({
      enabled: true,
      admin: { authMode: 'SIGNATURE', signingKeyRef: 'RISK_MONITOR_ADMIN_SIGNING_KEY' },
      scheduler: { enabled: true },
    })
  })

  it('loads through the real Loader, registers the eleven tools, and unregisters them on reload', async () => {
    const root = await mkdtemp(join(tmpdir(), 'risk-monitor-composition-'))
    roots.push(root)
    const dataDir = join(root, 'data')
    const { context } = await boot(dataDir)
    expect(registeredNames(context)).toEqual([...TOOL_NAMES].sort())
    expect(existsSync(join(dataDir, '.risk-monitor.lock'))).toBe(true)
    expect(existsSync(join(dataDir, 'risk-monitor.sqlite'))).toBe(true)

    const envelope = toolEnvelopeSchema.parse(await callHealth(context))
    expect(envelope.ok).toBe(false)
    expect(envelope.error?.code).toBe('INTERNAL_ERROR')
    expect(envelope.error?.message).toContain('not implemented in the P1 lifecycle baseline')

    const entry = riskMonitorEntry(context)
    expect(entry?.fiber).toBeDefined()
    await entry!.update({ disabled: true })
    expect(registeredNames(context)).toEqual([])
    expect(existsSync(join(dataDir, '.risk-monitor.lock'))).toBe(false)

    await entry!.update({ disabled: false })
    await context.loader.await()
    expect(registeredNames(context)).toEqual([...TOOL_NAMES].sort())
    expect(existsSync(join(dataDir, '.risk-monitor.lock'))).toBe(true)
    expect(toolEnvelopeSchema.parse(await callHealth(context)).error?.code).toBe('INTERNAL_ERROR')
  })

  it('rejects a second plugin instance on the same data directory', async () => {
    const root = await mkdtemp(join(tmpdir(), 'risk-monitor-composition-'))
    roots.push(root)
    const dataDir = join(root, 'data')
    const first = await boot(dataDir)
    expect(registeredNames(first.context)).toEqual([...TOOL_NAMES].sort())
    const lockBefore = await readFile(join(dataDir, '.risk-monitor.lock'), 'utf8')

    const second = await boot(dataDir)
    expect(registeredNames(second.context)).toEqual([])
    expect(registeredNames(first.context)).toEqual([...TOOL_NAMES].sort())
    expect(await readFile(join(dataDir, '.risk-monitor.lock'), 'utf8')).toBe(lockBefore)
  })
})
