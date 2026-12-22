/** Export a risk-monitor SQLite database as JSON or JSONL. */
import { writeFileSync } from 'node:fs'
import { errorMessage } from '@deepseek-ai/dsh-error'
import { exportRiskMonitorDatabase } from '../src/export.ts'
import type { ExportFormat } from '@deepseek-ai/dsh-risk-monitor-application'

/**
 * Parse command-line arguments.
 * @param argv - raw process arguments after the script name.
 * @returns parsed options.
 */
function parseArguments(argv: readonly string[]): { db: string; output?: string; format: ExportFormat; generatedAt?: string } {
  let db: string | undefined
  let output: string | undefined
  let format: ExportFormat = 'json'
  let generatedAt: string | undefined
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index]
    if (argument === '--db') {
      db = argv[index + 1]
      index += 1
    } else if (argument === '--output') {
      output = argv[index + 1]
      index += 1
    } else if (argument === '--format') {
      const value = argv[index + 1]
      if (value !== 'json' && value !== 'jsonl') throw new Error('--format must be json or jsonl')
      format = value
      index += 1
    } else if (argument === '--generated-at') {
      generatedAt = argv[index + 1]
      index += 1
    } else if (argument === '--help' || argument === '-h') {
      process.stdout.write('Usage: export.ts --db <sqlite-path> [--output <file>] [--format json|jsonl] [--generated-at <iso>]\n')
      process.exit(0)
    } else {
      throw new Error(`Unknown argument: ${argument ?? ''}`)
    }
  }
  if (db === undefined || db.length === 0) throw new Error('--db is required')
  return { db, ...(output === undefined ? {} : { output }), format, ...(generatedAt === undefined ? {} : { generatedAt }) }
}

try {
  const options = parseArguments(process.argv.slice(2))
  const document = exportRiskMonitorDatabase(options.db, {
    format: options.format,
    ...(options.generatedAt === undefined ? {} : { generatedAt: options.generatedAt }),
  })
  if (options.output === undefined) {
    process.stdout.write(document.content)
  } else {
    writeFileSync(options.output, document.content, 'utf8')
    process.stdout.write(`${JSON.stringify({ output: options.output, format: document.format, schemaVersion: document.schemaVersion, hash: document.hash, generatedAt: document.generatedAt })}\n`)
  }
} catch (error) {
  process.stderr.write(`risk-monitor export failed: ${errorMessage(error)}\n`)
  process.exitCode = 1
}
