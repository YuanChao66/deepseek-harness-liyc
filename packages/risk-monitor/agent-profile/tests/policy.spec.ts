/** Behaviour tests for the stateless risk-monitor session policy. */

import { Context } from '@deepseek-ai/cordis'
import AgentRegistry from '@deepseek-ai/dsh-agent'
import type { Agent } from '@deepseek-ai/dsh-agent'
import { createScope } from '@deepseek-ai/dsh-scope'
import type { Scope } from '@deepseek-ai/dsh-scope'
import PersistedSessionDataService from '@deepseek-ai/dsh-session-data-persisted'
import SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as NativeToolRegistry from '@deepseek-ai/dsh-tool-registry-native'
import ToolRuntime from '@deepseek-ai/dsh-tools'
import type { ToolDefinition } from '@deepseek-ai/dsh-tools'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { TOOL_NAMES } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { describe, expect, it, vi } from 'vitest'
import * as policy from '../src/index.ts'
import { ASK_USER_QUESTION_TOOL, RISK_MONITOR_ALLOWED_TOOLS, RiskMonitorSessionPolicyError } from '../src/policy.ts'

function tool(name: string): ToolDefinition {
  return {
    name,
    description: `test tool ${name}`,
    parameters: { type: 'object', properties: {} },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: typeof value === 'string' ? value : '' }],
    },
    execute: (): Promise<string> => Promise.resolve('ok'),
  }
}

async function mount(): Promise<Context> {
  const ctx = new Context()
  await ctx.plugin(PersistedSessionDataService)
  await ctx.plugin(SessionProjectionRegistry)
  await ctx.plugin(SystemPrompt, {})
  await ctx.plugin(ToolRuntime)
  await ctx.plugin(NativeToolRegistry)
  await ctx.plugin(AgentRegistry)
  for (const name of [...TOOL_NAMES, ASK_USER_QUESTION_TOOL, 'unrelated_tool']) {
    ctx.tools.register(tool(name))
  }
  return ctx
}

async function createAgent(ctx: Context, id: string, parent?: object): Promise<Agent> {
  const holder: { id: SessionId; ctx?: Context } = { id: id as SessionId }
  const agent = holder as Agent
  let scope!: Scope
  await ctx.plugin(Object.assign((inner: Context) => {
    scope = createScope(inner, agent, parent === undefined ? {} : { parent })
    holder.ctx = scope.ctx
  }, { inject: ['tools', 'systemPrompt'] }))
  return agent
}

function visible(ctx: Context, agent: Agent): string[] {
  return ctx.tools.getAll(agent).map(entry => entry.name).sort()
}

describe('risk-monitor-session-policy', () => {
  it('restricts a created agent to the eleven business tools plus ask_user_question without registering tools', async () => {
    const ctx = await mount()
    const fiber = ctx.plugin(policy, {})
    await fiber.await()
    const register = vi.spyOn(ctx.tools, 'register')
    const agent = await createAgent(ctx, 'agent-1')
    await ctx.serial('agent/created', { agent, source: 'startup' })
    expect(visible(ctx, agent)).toEqual([...RISK_MONITOR_ALLOWED_TOOLS].sort())
    expect(visible(ctx, agent)).toHaveLength(12)
    expect(visible(ctx, agent)).not.toContain('unrelated_tool')
    expect(register).not.toHaveBeenCalled()
    expect(ctx.tools.getAll().map(entry => entry.name)).toHaveLength(13)
    await fiber.dispose()
  })

  it('restores the inherited tool view when the agent is disposed', async () => {
    const ctx = await mount()
    const fiber = ctx.plugin(policy, {})
    await fiber.await()
    const agent = await createAgent(ctx, 'agent-2')
    await ctx.serial('agent/created', { agent, source: 'startup' })
    expect(visible(ctx, agent)).not.toContain('unrelated_tool')
    ctx.emit('agent/disposed', { agent })
    expect(visible(ctx, agent)).toContain('unrelated_tool')
    expect(visible(ctx, agent)).toHaveLength(13)
    await fiber.dispose()
  })

  it('releases active restrictions when the policy unloads', async () => {
    const ctx = await mount()
    const fiber = ctx.plugin(policy, {})
    await fiber.await()
    const agent = await createAgent(ctx, 'agent-3')
    await ctx.serial('agent/created', { agent, source: 'startup' })
    expect(visible(ctx, agent)).toHaveLength(12)
    await fiber.dispose()
    expect(visible(ctx, agent)).toHaveLength(13)
    expect(visible(ctx, agent)).toContain('unrelated_tool')
  })

  it('fails closed when the agent has no scoped tools service', async () => {
    const ctx = await mount()
    const fiber = ctx.plugin(policy, {})
    await fiber.await()
    const agent = { id: 'agent-no-tools' as SessionId } as Agent
    await expect(ctx.serial('agent/created', { agent, source: 'startup' }))
      .rejects.toBeInstanceOf(RiskMonitorSessionPolicyError)
    await expect(ctx.serial('agent/created', { agent, source: 'startup' }))
      .rejects.toMatchObject({ code: 'RISK_MONITOR_SESSION_POLICY_FAILED' })
    await fiber.dispose()
  })

  it('only restricts agents whose scope chain contains the policy scope', async () => {
    const ctx = await mount()
    const preset = { kind: 'preset' }
    const presetScope = createScope(ctx, preset)
    const fiber = presetScope.ctx.plugin(policy, {})
    await fiber.await()
    const inside = await createAgent(ctx, 'agent-inside', preset)
    const outside = await createAgent(ctx, 'agent-outside')
    await ctx.serial('agent/created', { agent: inside, source: 'startup' })
    await ctx.serial('agent/created', { agent: outside, source: 'startup' })
    expect(visible(ctx, inside)).toHaveLength(12)
    expect(visible(ctx, outside)).toHaveLength(13)
    expect(visible(ctx, outside)).toContain('unrelated_tool')
    await fiber.dispose()
    expect(visible(ctx, inside)).toHaveLength(13)
  })
})
