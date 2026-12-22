import { describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { ToolCallId } from '@deepseek-ai/dsh-llm'
import type { ToolDefinition, ToolExecutionToken, ToolRunContext } from '@deepseek-ai/dsh-tools'
import { ToolService } from '@deepseek-ai/dsh-risk-monitor-application'
import { TOOL_NAMES, toolEnvelopeSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  FixedClock,
  RecordingAuditPort,
  RecordingLogger,
  RecordingToolUseCases,
  SequentialIdGenerator,
  TestReadiness,
} from '@deepseek-ai/dsh-risk-monitor-testkit'
import { ToolRegistrar } from '../src/tool-registrar.ts'
import { createRiskMonitorToolDefinitions } from '../src/tool-definitions.ts'

function definition(name: string): ToolDefinition {
  return {
    name,
    description: `test tool ${name}`,
    parameters: { type: 'object', properties: {} },
    output: {
      schema: { type: 'object' },
      render: () => [{ type: 'text', text: name }],
    },
    execute: async () => ({ name }),
  }
}

function exec(name: string): ToolRunContext {
  const callId = brandString<ToolCallId>('call-1')
  return {
    callId,
    rootCallId: callId,
    token: brandString<ToolExecutionToken>('token-1'),
    name,
    arguments: {},
    signal: new AbortController().signal,
    deferContext: () => {},
    concludeTurn: () => {},
  }
}

describe('ToolRegistrar', () => {
  it('registers the eleven business tools through ctx.tools and unregisters them in reverse order', async () => {
    const events: string[] = []
    const registered: string[] = []
    const disposers = new Map<string, () => void>()
    const registry = {
      register: (tool: ToolDefinition): (() => void) => {
        events.push(`register:${tool.name}`)
        registered.push(tool.name)
        const dispose = () => {
          events.push(`dispose:${tool.name}`)
          disposers.delete(tool.name)
        }
        disposers.set(tool.name, dispose)
        return dispose
      },
    }
    const logger = new RecordingLogger()
    const registrar = new ToolRegistrar(registry, TOOL_NAMES.map(definition), logger)
    await registrar.registerAll()
    expect(registered).toEqual([...TOOL_NAMES])
    expect(registrar.isRegistered).toBe(true)
    expect(events).toEqual(TOOL_NAMES.map(name => `register:${name}`))
    await registrar.unregisterAll()
    expect(registrar.isRegistered).toBe(false)
    expect(events.slice(TOOL_NAMES.length)).toEqual([...TOOL_NAMES].reverse().map(name => `dispose:${name}`))
    expect(disposers.size).toBe(0)
    await registrar.unregisterAll()
    expect(events).toHaveLength(TOOL_NAMES.length * 2)
  })

  it('rejects a duplicate registerAll and rolls back a partial registration', async () => {
    const events: string[] = []
    const registry = {
      register: (tool: ToolDefinition): (() => void) => {
        events.push(`register:${tool.name}`)
        if (tool.name === TOOL_NAMES[4]) throw new HarnessError('registry failed', 'TEST_REGISTRY_FAILED')
        return () => { events.push(`dispose:${tool.name}`) }
      },
    }
    const registrar = new ToolRegistrar(registry, TOOL_NAMES.map(definition), new RecordingLogger())
    await expect(registrar.registerAll()).rejects.toMatchObject({ code: 'TEST_REGISTRY_FAILED' })
    expect(registrar.isRegistered).toBe(false)
    expect(events.filter(event => event.startsWith('dispose:'))).toEqual([...TOOL_NAMES.slice(0, 4)].reverse().map(name => `dispose:${name}`))
    const okRegistry = { register: () => () => {} }
    const second = new ToolRegistrar(okRegistry, TOOL_NAMES.map(definition), new RecordingLogger())
    await second.registerAll()
    await expect(second.registerAll()).rejects.toMatchObject({ code: 'RISK_MONITOR_LIFECYCLE_FAILED' })
  })

  it('keeps unregistering when a disposer throws and logs the failure', async () => {
    const disposed: string[] = []
    const registry = {
      register: (tool: ToolDefinition): (() => void) => () => {
        disposed.push(tool.name)
        if (tool.name === TOOL_NAMES[3]) throw new Error('dispose failed')
      },
    }
    const logger = new RecordingLogger()
    const registrar = new ToolRegistrar(registry, TOOL_NAMES.map(definition), logger)
    await registrar.registerAll()
    await expect(registrar.unregisterAll()).resolves.toBeUndefined()
    expect(disposed).toEqual([...TOOL_NAMES].reverse())
    expect(registrar.isRegistered).toBe(false)
    expect(logger.entries.some(entry => entry.level === 'warn' && entry.message.includes('unregister'))).toBe(true)
  })
})

describe('createRiskMonitorToolDefinitions', () => {
  it('builds the eleven contract tools in TOOL_NAMES order with callable handlers', async () => {
    const readiness = new TestReadiness()
    const audit = new RecordingAuditPort()
    const useCases = new RecordingToolUseCases()
    const logger = new RecordingLogger()
    const service = new ToolService({
      readiness,
      useCases,
      audit,
      clock: new FixedClock(),
      idGenerator: new SequentialIdGenerator(),
      logger,
    })
    const definitions = createRiskMonitorToolDefinitions(service)
    expect(definitions.map(item => item.name)).toEqual([...TOOL_NAMES])
    for (const item of definitions) {
      expect(item.description.length).toBeGreaterThan(0)
      expect(item.parameters.type).toBe('object')
      expect(item.output.schema).toBeDefined()
    }
    const health = definitions.find(item => item.name === 'get_monitor_health')
    if (health === undefined) throw new Error('missing get_monitor_health definition')
    const notReady = await health.execute({}, exec('get_monitor_health'))
    const parsed = toolEnvelopeSchema.parse(notReady)
    expect(parsed.ok).toBe(false)
    expect(parsed.error).toMatchObject({ code: 'PLUGIN_NOT_READY', retryable: true })
    expect(audit.records).toHaveLength(1)
    expect(audit.records[0]).toMatchObject({ actorType: 'AGENT', action: 'get_monitor_health', resultStatus: 'REJECTED' })
    expect(useCases.contexts).toHaveLength(0)
  })
})
