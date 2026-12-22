/** Stateless risk-monitor session policy: restricts every owned agent to the eleven business tools plus ask_user_question. */

import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type {} from '@deepseek-ai/dsh-agent'
import type {} from '@deepseek-ai/dsh-tools'
import { installSessionPolicy } from './policy.ts'

export { RiskMonitorSessionPolicyError } from './policy.ts'

/** Cordis plugin name. */
export const name = 'risk-monitor-session-policy'

/** Services required by the session policy. */
export const inject = ['agents', 'tools']

/** The session policy takes no configuration. */
export type Config = Record<never, never>

/** Loader schema for the stateless session policy. */
export const Config: z<Config> = z.object({})

/**
 * Apply the stateless risk-monitor session policy to owned agents.
 * @param ctx - plugin context.
 * @param _config - empty policy configuration.
 */
export function apply(ctx: Context, _config: Config): void {
  installSessionPolicy(ctx)
}
