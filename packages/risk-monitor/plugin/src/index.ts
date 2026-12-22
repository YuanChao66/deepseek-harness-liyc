/** Risk-monitor Host plugin entry: global Host lifecycle and business tool registration. */
import type { Context } from '@deepseek-ai/cordis'
import { Config } from './config.ts'
import { createRiskMonitorRuntime, logShutdownFailure } from './runtime.ts'

/** Cordis plugin name for the profile-level risk-monitor Host plugin. */
export const name = 'risk-monitor-host'

/** Services required before the Host plugin can start. */
export const inject = ['tools']

/** Host plugin configuration schema. */
export { Config }

/**
 * Start the Host plugin lifecycle and register its cleanup effect.
 * @param ctx - plugin context.
 * @param config - validated Host plugin configuration.
 * @returns completion when the plugin is ready or disabled.
 */
export async function apply(ctx: Context, config: Config): Promise<void> {
  const runtime = createRiskMonitorRuntime(ctx)
  await runtime.start(config)
  if (runtime.state === 'stopped') return
  try {
    ctx.effect(() => async () => {
      try {
        await runtime.stop()
      } catch (error) {
        logShutdownFailure(ctx, error)
      }
    }, 'risk-monitor: lifecycle')
  } catch (error) {
    await runtime.stop()
    throw error
  }
}
