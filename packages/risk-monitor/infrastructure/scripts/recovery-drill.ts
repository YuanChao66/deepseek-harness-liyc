/** Restore a risk-monitor SQLite backup into a scratch target and verify it. */
import { errorMessage } from '@deepseek-ai/dsh-error'
import { runRecoveryDrill } from '../src/recovery-drill.ts'

/**
 * Parse command-line arguments.
 * @param argv - raw process arguments after the script name.
 * @returns parsed options.
 */
function parseArguments(argv: readonly string[]): { backup: string; target: string } {
  let backup: string | undefined
  let target: string | undefined
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index]
    if (argument === '--backup') {
      backup = argv[index + 1]
      index += 1
    } else if (argument === '--target') {
      target = argv[index + 1]
      index += 1
    } else if (argument === '--help' || argument === '-h') {
      process.stdout.write('Usage: recovery-drill.ts --backup <sqlite-backup> --target <sqlite-target>\n')
      process.exit(0)
    } else {
      throw new Error(`Unknown argument: ${argument ?? ''}`)
    }
  }
  if (backup === undefined || backup.length === 0) throw new Error('--backup is required')
  if (target === undefined || target.length === 0) throw new Error('--target is required')
  return { backup, target }
}

try {
  const options = parseArguments(process.argv.slice(2))
  const result = await runRecoveryDrill({ backupPath: options.backup, targetPath: options.target })
  process.stdout.write(`${JSON.stringify(result)}\n`)
  if (!result.ok) process.exitCode = 1
} catch (error) {
  process.stderr.write(`risk-monitor recovery drill failed: ${errorMessage(error)}\n`)
  process.exitCode = 1
}
