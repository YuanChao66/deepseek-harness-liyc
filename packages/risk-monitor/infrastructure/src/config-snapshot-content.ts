import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import { RiskMonitorBusinessConfigError } from '@deepseek-ai/dsh-risk-monitor-application'
import type { ConfigSnapshotContentPort } from '@deepseek-ai/dsh-risk-monitor-application'
import { businessConfigSchema, canonicalizeJson, validateBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { BusinessConfig, ConfigValidationIssue } from '@deepseek-ai/dsh-risk-monitor-contracts'

/** Check whether a filesystem error has the given POSIX error code. */
function hasErrorCode(error: unknown, code: string): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === code
}

/**
 * Stores immutable validated business configurations as JSON files under
 * `<dataDir>/config-snapshots/<sha256(snapshotId)>.json`. Each snapshot id is
 * written once; reading revalidates the stored content against the frozen schema.
 */
export class FileConfigSnapshotContentAdapter implements ConfigSnapshotContentPort {
  private readonly directory: string

  /**
   * Create a file-backed snapshot content adapter.
   * @param dataDir - risk-monitor data directory.
   */
  constructor(dataDir: string) {
    this.directory = join(dataDir, 'config-snapshots')
  }

  /** @param configSnapshotId - snapshot identifier. @returns the snapshot file path. */
  private filePath(configSnapshotId: string): string {
    const name = createHash('sha256').update(configSnapshotId).digest('hex')
    return join(this.directory, `${name}.json`)
  }

  /**
   * Persist one snapshot configuration file once.
   * @param configSnapshotId - snapshot identifier.
   * @param config - validated business configuration.
   * @returns completion after durable file creation.
   */
  async write(configSnapshotId: string, config: BusinessConfig): Promise<void> {
    const target = this.filePath(configSnapshotId)
    const serialized = JSON.stringify(config, null, 2)
    await mkdir(this.directory, { recursive: true })
    try {
      await writeFile(target, serialized, { encoding: 'utf8', flag: 'wx' })
      return
    } catch (error) {
      if (!hasErrorCode(error, 'EEXIST')) {
        throw new HarnessError(
          `Failed to write config snapshot content: ${errorMessage(error)}`,
          'RISK_MONITOR_CONFIG_SNAPSHOT_WRITE_ERROR',
          { cause: error },
        )
      }
    }
    const existing = await readFile(target, 'utf8')
    const parsedExisting: unknown = JSON.parse(existing)
    const parsedNew: unknown = JSON.parse(serialized)
    if (canonicalizeJson(parsedExisting) !== canonicalizeJson(parsedNew)) {
      throw new HarnessError(
        'Config snapshot content already exists with different content',
        'RISK_MONITOR_CONFIG_SNAPSHOT_CONFLICT',
      )
    }
  }

  /**
   * Read and revalidate one stored snapshot configuration.
   * @param configSnapshotId - snapshot identifier.
   * @returns validated business configuration.
   */
  async read(configSnapshotId: string): Promise<BusinessConfig> {
    let raw: string
    try {
      raw = await readFile(this.filePath(configSnapshotId), 'utf8')
    } catch (error) {
      if (hasErrorCode(error, 'ENOENT')) {
        throw new HarnessError('Config snapshot content not found', 'NOT_FOUND')
      }
      throw new HarnessError(
        `Failed to read config snapshot content: ${errorMessage(error)}`,
        'RISK_MONITOR_CONFIG_SNAPSHOT_READ_ERROR',
        { cause: error },
      )
    }
    let parsedJson: unknown
    try {
      parsedJson = JSON.parse(raw)
    } catch (error) {
      throw new RiskMonitorBusinessConfigError([
        { code: 'SCHEMA_INVALID', path: '$', message: errorMessage(error) },
      ], { cause: error })
    }
    const parsed = businessConfigSchema.safeParse(parsedJson)
    if (!parsed.success) {
      const issues: ConfigValidationIssue[] = parsed.error.issues.map(issue => ({
        code: 'SCHEMA_INVALID',
        path: issue.path.length === 0 ? '$' : issue.path.join('.'),
        message: issue.message,
      }))
      throw new RiskMonitorBusinessConfigError(issues)
    }
    const issues = validateBusinessConfig(parsed.data)
    if (issues.length > 0) throw new RiskMonitorBusinessConfigError(issues)
    return parsed.data
  }
}
