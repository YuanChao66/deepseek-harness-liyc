import type { DshRuntimeConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { dshRuntimeConfigSchema } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { RiskMonitorConfigError } from '@deepseek-ai/dsh-risk-monitor-application'
import type { RuntimeConfigPort } from '@deepseek-ai/dsh-risk-monitor-application'

/**
 * Validates the raw Cordis configuration with the frozen strict DSH runtime
 * schema. Unknown keys, including business rules and thresholds, are rejected.
 */
export class RuntimeConfigAdapter implements RuntimeConfigPort {
  /**
   * Validate and resolve the raw Host plugin configuration.
   * @param raw - configuration supplied by Cordis.
   * @returns validated DSH runtime configuration.
   */
  resolve(raw: unknown): Promise<DshRuntimeConfig> {
    const parsed = dshRuntimeConfigSchema.safeParse(raw)
    if (!parsed.success) {
      const issues = parsed.error.issues.map((issue) => {
        const path = issue.path.length === 0 ? '$' : issue.path.join('.')
        return `${path}: ${issue.message}`
      })
      return Promise.reject(new RiskMonitorConfigError(issues))
    }
    return Promise.resolve(parsed.data)
  }
}
