/** Stateless per-agent tool restriction policy for risk-monitor sessions. */

import type { Context } from '@deepseek-ai/cordis'
import type { Agent } from '@deepseek-ai/dsh-agent'
import { HarnessError } from '@deepseek-ai/dsh-error'
import { scopeChainOf, scopeOf } from '@deepseek-ai/dsh-scope'
import { TOOL_NAMES } from '@deepseek-ai/dsh-risk-monitor-contracts'

/** Tool name admitted to a risk-monitor session besides the eleven business tools. */
export const ASK_USER_QUESTION_TOOL = 'ask_user_question'

/** The complete allow-list applied to every risk-monitor agent. */
export const RISK_MONITOR_ALLOWED_TOOLS: readonly string[] = [...TOOL_NAMES, ASK_USER_QUESTION_TOOL]

/**
 * Raised when the policy cannot restrict an agent's inherited tools.
 * The policy fails closed: agent creation or plugin activation fails instead of
 * leaving a session with unrestricted tools.
 */
export class RiskMonitorSessionPolicyError extends HarnessError {
  /** @param message - actionable description of the failed restriction. */
  constructor(message: string) {
    super(message, 'RISK_MONITOR_SESSION_POLICY_FAILED')
  }
}

/**
 * Install the stateless risk-monitor session policy on a plugin context.
 * @param ctx - the policy plugin context, optionally scoped to a preset.
 * @returns nothing; all listeners and masks are owned by `ctx` effects.
 */
export function installSessionPolicy(ctx: Context): void {
  const masks = new Map<Agent, () => void>()
  const scope = scopeOf(ctx)
  const owns = (agent: Agent): boolean => scope === undefined || scopeChainOf(agent).includes(scope)

  const restrict = (agent: Agent): void => {
    if (!owns(agent) || masks.has(agent)) return
    let dispose: () => void
    try {
      const tools = agent.ctx.get('tools')
      if (tools === undefined) {
        throw new RiskMonitorSessionPolicyError(`risk-monitor-session-policy cannot restrict agent "${agent.id}": agent tools service is unavailable`)
      }
      dispose = tools.restrict({ allow: [...RISK_MONITOR_ALLOWED_TOOLS] })
    } catch (error) {
      if (error instanceof RiskMonitorSessionPolicyError) throw error
      const detail = error instanceof Error ? error.message : String(error)
      throw new RiskMonitorSessionPolicyError(`risk-monitor-session-policy cannot restrict agent "${agent.id}": ${detail}`)
    }
    masks.set(agent, dispose)
  }

  const release = (agent: Agent): void => {
    const dispose = masks.get(agent)
    if (dispose === undefined) return
    masks.delete(agent)
    dispose()
  }

  ctx.effect(() => () => {
    for (const dispose of masks.values()) dispose()
    masks.clear()
  }, 'risk-monitor: session policy masks')

  ctx.on('agent/created', ({ agent }) => {
    restrict(agent)
    return undefined
  }, { global: true })
  ctx.on('agent/disposed', ({ agent }) => {
    release(agent)
  }, { global: true })

  for (const agent of ctx.agents.list()) restrict(agent)
}
