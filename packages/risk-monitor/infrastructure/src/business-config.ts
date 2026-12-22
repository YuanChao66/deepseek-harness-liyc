import { readFile } from 'node:fs/promises'
import { load } from 'js-yaml'
import { errorMessage } from '@deepseek-ai/dsh-error'
import { RiskMonitorBusinessConfigError } from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfigPort } from '@deepseek-ai/dsh-risk-monitor-application'
import type { BusinessConfig, ConfigValidationIssue } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { businessConfigSchema, validateBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'

/**
 * Loads the business YAML file and validates it against the frozen contract
 * schema and reference checks. P3 replaces this adapter with snapshot,
 * hot-reload, and rollback support.
 */
export class YamlBusinessConfigAdapter implements BusinessConfigPort {
  private readonly businessConfigPath: string

  /**
   * Create a YAML business configuration adapter.
   * @param businessConfigPath - path of the business YAML file.
   */
  constructor(businessConfigPath: string) {
    this.businessConfigPath = businessConfigPath
  }

  /**
   * Read, parse, and validate the business YAML.
   * @returns the validated business configuration.
   */
  async loadAndValidate(): Promise<BusinessConfig> {
    let text: string
    try {
      text = await readFile(this.businessConfigPath, 'utf8')
    } catch (error) {
      throw new RiskMonitorBusinessConfigError([
        { code: 'BUSINESS_CONFIG_READ_ERROR', path: this.businessConfigPath, message: errorMessage(error) },
      ], { cause: error })
    }
    let raw: unknown
    try {
      raw = load(text)
    } catch (error) {
      throw new RiskMonitorBusinessConfigError([
        { code: 'YAML_PARSE_ERROR', path: this.businessConfigPath, message: errorMessage(error) },
      ], { cause: error })
    }
    const parsed = businessConfigSchema.safeParse(raw)
    if (!parsed.success) {
      const issues: ConfigValidationIssue[] = parsed.error.issues.map(issue => ({
        code: 'SCHEMA_INVALID',
        path: issue.path.length === 0 ? '$' : issue.path.join('.'),
        message: issue.message,
      }))
      throw new RiskMonitorBusinessConfigError(issues)
    }
    const issues = validateBusinessConfig(parsed.data)
    if (issues.length > 0) {
      throw new RiskMonitorBusinessConfigError(issues)
    }
    return parsed.data
  }
}
