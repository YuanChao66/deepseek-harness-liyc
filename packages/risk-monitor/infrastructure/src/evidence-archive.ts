/** File-backed archive adapter for Evidence versions removed by retention. */
import { createHash } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONTRACT_SCHEMA_VERSION, type Evidence } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { EvidenceArchivePort, RetentionArchiveResult } from '@deepseek-ai/dsh-risk-monitor-application'

/** Options for the Evidence archive adapter. */
export interface EvidenceArchiveAdapterOptions {
  /** Data directory receiving the archive directory. */
  readonly dataDir: () => string
}

/** Writes expired Evidence versions as JSONL under `<dataDir>/archive/`. */
export class EvidenceArchiveAdapter implements EvidenceArchivePort {
  private readonly options: EvidenceArchiveAdapterOptions

  /**
   * Create an Evidence archive adapter.
   * @param options - archive location provider.
   */
  constructor(options: EvidenceArchiveAdapterOptions) {
    this.options = options
  }

  /**
   * Persist expired Evidence versions as a JSONL archive file.
   * @param records - expired Evidence versions.
   * @param generatedAt - UTC ISO timestamp used in the file name and header.
   * @returns archive path, hash, and count.
   */
  archiveEvidence(records: readonly Evidence[], generatedAt: string): Promise<RetentionArchiveResult> {
    try {
      const directory = join(this.options.dataDir(), 'archive')
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      const stamp = generatedAt.replace(/[:.]/gu, '-')
      const path = join(directory, `evidence-archive-${stamp}.jsonl`)
      const lines = records.map(record => JSON.stringify({
        schemaVersion: CONTRACT_SCHEMA_VERSION,
        archivedAt: generatedAt,
        evidence: record,
      }))
      const content = `${lines.join('\n')}\n`
      writeFileSync(path, content, { encoding: 'utf8', mode: 0o600 })
      const hash = createHash('sha256').update(content).digest('hex')
      return Promise.resolve({ path, hash, count: records.length })
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)))
    }
  }
}
