/** Host administrator command adapter: local command directory, transport authentication, result files, and crash recovery. */
import { createHash, randomUUID } from 'node:crypto'
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { userInfo } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'
import { promisify } from 'node:util'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import {
  adminCommandFileSchema,
  adminCommandResultSchema,
  type AdminCommand,
  type AdminCommandFile,
  type AdminCommandResult,
  type DshRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import {
  buildAuditRecord,
  resolveAdminCommandAuditRef,
  type AdminCommandService,
  type AdminWatcherPort,
  type AuditPort,
  type ClockPort,
  type ConfigStorePort,
  type IdGeneratorPort,
  type LoggerPort,
} from '@deepseek-ai/dsh-risk-monitor-application'

/** Fixed polling cadence for the administrator command directory, in milliseconds. */
export const ADMIN_POLL_INTERVAL_MS = 250

/** Verification port for administrator command signatures. */
export interface AdminSignatureVerifierPort {
  /**
   * Verify one command signature against the keyring referenced by the runtime configuration.
   * @param command - parsed command file.
   * @param signingKeyRef - credential reference of the signing keyring.
   * @returns true when the signature verifies.
   */
  verifyAdminCommand(command: AdminCommandFile, signingKeyRef: string): Promise<boolean>
}

/** Input to a directory ACL check. */
export interface AdminAclCheckRequest {
  /** Directory whose ACL is validated. */
  readonly directory: string
  /** Configured ACL path or principal label. */
  readonly acl: string
  /** Configured administrator authentication mode. */
  readonly authMode: DshRuntimeConfig['admin']['authMode']
}

/** Outcome of a directory ACL check. */
export type AdminAclCheckResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string }

/** Platform ACL validation port; tests inject a failing implementation to prove fail-closed behavior. */
export interface AdminAclPort {
  /**
   * Validate that a command directory is restricted to the allowed administrator principals.
   * @param request - directory and configured ACL settings.
   * @returns validation outcome.
   */
  check(request: AdminAclCheckRequest): Promise<AdminAclCheckResult>
}

/** OS identity port used to authenticate OS_ACL commands. */
export interface AdminIdentityPort {
  /**
   * Current operating-system account name.
   * @returns account name of the process owner.
   */
  currentOperator(): string
  /**
   * Resolve the operating-system account that owns a command file.
   * @param filePath - absolute path of the command file.
   * @returns account name of the file owner, or null when ownership cannot be resolved.
   */
  commandFileOwner?(filePath: string): Promise<string | null>
}

/** Default OS identity adapter backed by the current process account and filesystem ownership. */
export class OsUserIdentityAdapter implements AdminIdentityPort {
  /** @returns current OS account name. */
  currentOperator(): string {
    return userInfo().username
  }

  /**
   * Resolve the command-file owner from the filesystem.
   * @param filePath - absolute path of the command file.
   * @returns owner account name, or null when the owner cannot be resolved.
   */
  async commandFileOwner(filePath: string): Promise<string | null> {
    try {
      if (process.platform === 'win32') {
        const escaped = filePath.replace(/'/g, "''")
        const { stdout } = await execFileAsync('powershell.exe', [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `(Get-Acl -LiteralPath '${escaped}').Owner`,
        ], { windowsHide: true })
        const owner = stdout.trim()
        return owner.length > 0 ? owner : null
      }
      const uid = statSync(filePath).uid
      const { stdout } = await execFileAsync('id', ['-un', String(uid)])
      const owner = stdout.trim()
      return owner.length > 0 ? owner : null
    } catch {
      // Fail closed: an unreadable owner is treated as an unauthenticated command.
      return null
    }
  }
}

function isPathLike(value: string): boolean {
  return isAbsolute(value) || value.includes('/') || value.includes('\\') || value.startsWith('.') || /^[A-Za-z]:/.test(value)
}

const execFileAsync = promisify(execFile)

const BROAD_WRITE_PRINCIPALS = [
  /^everyone$/i,
  /^builtin\\users$/i,
  /^users$/i,
  /^guests$/i,
  /^builtin\\guests$/i,
  /^nt authority\\authenticated users$/i,
  /^authenticated users$/i,
  /^nt authority\\anonymous logon$/i,
  /^anonymous logon$/i,
  /^nt authority\\guest$/i,
  /^guest$/i,
  /^\*?s-1-1-0$/i,
  /^\*?s-1-5-11$/i,
  /^\*?s-1-5-32-545$/i,
  /^\*?s-1-5-32-546$/i,
  /^\*?s-1-5-7$/i,
  /^所有人$/,
  /^经过身份验证的用户$/,
  /^用户$/,
  /^jeder$/i,
  /^tout le monde$/i,
  /^todos$/i,
  /^ognuno$/i,
  /^iedereen$/i,
  /^wszyscy$/i,
  /^все$/i,
  /^všichni$/i,
  /^kaikki$/i,
  /^alle$/i,
]

const WRITE_RIGHTS = new Set(['F', 'M', 'W', 'D', 'DE', 'WD', 'WO', 'GW', 'GA', 'AD', 'WEA', 'DC', 'WA', 'MA'])

function matchesPrincipalSuffix(prefix: string, principal: string): boolean {
  const normalized = principal.trim()
  if (normalized.length === 0) return false
  const escaped = normalized.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return new RegExp(`(?:^|\\s)${escaped}$`, 'i').test(prefix)
}

function matchesBroadPrincipal(prefix: string): boolean {
  return BROAD_WRITE_PRINCIPALS.some((pattern) => {
    const source = pattern.source.replace(/^\^/, '').replace(/\$$/, '')
    return new RegExp(`(?:^|\\s)(?:${source})$`, pattern.flags).test(prefix)
  })
}

/**
 * Test whether an icacls listing grants write access to a broad Windows principal.
 * @param output - icacls stdout or stderr text.
 * @param allowedPrincipals - specific accounts allowed to write, such as the service account, SYSTEM, and Administrators.
 * @returns true when a broad or unapproved principal has write-capable permissions.
 */
export function hasBroadWriteGrant(output: string, allowedPrincipals: readonly string[] = []): boolean {
  const allowed = allowedPrincipals.map(principal => principal.trim()).filter(principal => principal.length > 0)
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (line.length === 0) continue
    const separator = line.lastIndexOf(':(')
    if (separator < 0) continue
    const prefix = line.slice(0, separator).trim()
    const permissions = line.slice(separator + 1)
    const tokens = [...permissions.matchAll(/\(([^)]+)\)/g)].flatMap(match => (match[1] ?? '').split(',').map(token => token.trim().toUpperCase()))
    if (tokens.includes('DENY')) continue
    if (!tokens.some(token => WRITE_RIGHTS.has(token))) continue
    if (matchesBroadPrincipal(prefix)) return true
    if (allowed.some(principal => matchesPrincipalSuffix(prefix, principal))) continue
    if (allowed.length > 0) return true
    if (!/\\/.test(prefix)) return true
  }
  return false
}

/**
 * Test whether a POSIX directory mode restricts access to its owner.
 * @param mode - directory permission bits, such as 0o700.
 * @returns true when group and other permission bits are clear.
 */
export function isPosixDirectoryOwnerOnly(mode: number): boolean {
  return (mode & 0o077) === 0
}

const SAFE_COMMAND_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

/**
 * Test whether a command id can be used as a result-file name without escaping the outbox.
 * @param commandId - administrator command identifier.
 * @returns true when the id is a single safe path segment.
 */
export function isSafeCommandId(commandId: string): boolean {
  return commandId !== '.' && commandId !== '..' && SAFE_COMMAND_ID.test(commandId)
}

function samePrincipal(left: string, right: string): boolean {
  const normalizedLeft = left.trim().toLowerCase()
  const normalizedRight = right.trim().toLowerCase()
  if (normalizedLeft.includes('\\') && normalizedRight.includes('\\')) return normalizedLeft === normalizedRight
  const normalize = (value: string): string => value.replace(/^.*\\/, '')
  return normalize(normalizedLeft) === normalize(normalizedRight)
}

/** Default platform ACL adapter: owner-only permissions on POSIX, broad-write rejection on Windows. */
export class PlatformAdminAclAdapter implements AdminAclPort {
  /**
   * Validate one directory and create the configured ACL directory when it is path-like.
   * @param request - directory and configured ACL settings.
   * @returns validation outcome.
   */
  async check(request: AdminAclCheckRequest): Promise<AdminAclCheckResult> {
    const directories = [request.directory]
    if (isPathLike(request.acl)) {
      const aclDirectory = resolve(request.acl)
      try {
        mkdirSync(aclDirectory, { recursive: true, mode: 0o700 })
      } catch (error) {
        return { ok: false, reason: `Cannot create ACL directory ${aclDirectory}: ${errorMessage(error)}` }
      }
      if (aclDirectory !== resolve(request.directory)) directories.push(aclDirectory)
    }
    for (const directory of directories) {
      const result = await this.checkDirectory(directory)
      if (!result.ok) return result
    }
    return { ok: true }
  }

  private async checkDirectory(directory: string): Promise<AdminAclCheckResult> {
    try {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      if (!statSync(directory).isDirectory()) return { ok: false, reason: `Administrator path is not a directory: ${directory}` }
    } catch (error) {
      return { ok: false, reason: `Cannot prepare administrator directory ${directory}: ${errorMessage(error)}` }
    }
    if (process.platform !== 'win32') {
      try {
        const mode = statSync(directory).mode & 0o777
        if (!isPosixDirectoryOwnerOnly(mode)) {
          return { ok: false, reason: `Administrator directory ${directory} grants group or other permissions: ${mode.toString(8)}` }
        }
      } catch (error) {
        return { ok: false, reason: `Cannot inspect administrator directory ${directory}: ${errorMessage(error)}` }
      }
      return { ok: true }
    }
    const allowed = [
      userInfo().username,
      process.env.USERDOMAIN !== undefined && process.env.USERNAME !== undefined ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}` : null,
      'NT AUTHORITY\\SYSTEM',
      'BUILTIN\\Administrators',
    ].filter((principal): principal is string => principal !== null && principal.length > 0)
    try {
      const { stdout, stderr } = await execFileAsync('icacls', [directory], { windowsHide: true })
      if (hasBroadWriteGrant(stdout, allowed) || hasBroadWriteGrant(stderr, allowed)) {
        return { ok: false, reason: `Administrator directory ${directory} grants write access to a broad principal or an unapproved principal` }
      }
      return { ok: true }
    } catch (error) {
      return { ok: false, reason: `Cannot inspect administrator directory ACL for ${directory}: ${errorMessage(error)}` }
    }
  }
}

/** Dependencies of the administrator command adapter. */
export interface AdminCommandAdapterDeps {
  /** Application-layer administrator command service. */
  readonly adminCommands: AdminCommandService
  /** Configuration store for recovery and result reconciliation. */
  readonly store: ConfigStorePort
  /** Signature verifier for SIGNATURE auth mode. */
  readonly verifier: AdminSignatureVerifierPort
  /** Audit sink for recovery and transport rejection records. */
  readonly audit: AuditPort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
  /** Structured logger. */
  readonly logger: LoggerPort
  /** Current DSH runtime configuration. */
  readonly runtimeConfig: () => DshRuntimeConfig | null
  /** Optional ACL validation port; defaults to platform ACL checks. */
  readonly acl?: AdminAclPort
  /** Optional OS identity port; defaults to the current OS account. */
  readonly identity?: AdminIdentityPort
  /** Optional polling cadence override for tests; defaults to ADMIN_POLL_INTERVAL_MS. */
  readonly pollIntervalMs?: number
}

function sha256Text(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function unknownError(message: string): { code: string; message: string; reasons: [] } {
  return { code: 'UNKNOWN', message, reasons: [] }
}

/**
 * Host administrator command adapter. It watches the configured local command
 * directory, authenticates each command by signature or OS account, delegates
 * execution to the application-layer administrator command service, writes
 * result files under `<commandDir>/outbox/<commandId>.json`, moves consumed
 * command files to `<commandDir>/processed/`, and reconciles interrupted
 * commands on startup without re-executing them.
 */
export class AdminCommandAdapter implements AdminWatcherPort {
  private readonly deps: AdminCommandAdapterDeps
  private readonly acl: AdminAclPort
  private readonly identity: AdminIdentityPort
  private readonly pollIntervalMs: number
  private started = false
  private disposed = false
  private timer: ReturnType<typeof setTimeout> | null = null
  private inFlight: Promise<void> | null = null

  /**
   * Create an administrator command adapter.
   * @param deps - adapter dependencies.
   */
  constructor(deps: AdminCommandAdapterDeps) {
    this.deps = deps
    this.acl = deps.acl ?? new PlatformAdminAclAdapter()
    this.identity = deps.identity ?? new OsUserIdentityAdapter()
    this.pollIntervalMs = deps.pollIntervalMs ?? ADMIN_POLL_INTERVAL_MS
  }

  /** Whether the watcher lifecycle is running. */
  get isStarted(): boolean {
    return this.started
  }

  /**
   * Validate the command directory ACL, reconcile interrupted commands, and start polling.
   * @returns completion when the watcher is active.
   */
  async start(): Promise<void> {
    if (this.disposed) throw new HarnessError('Risk-monitor admin watcher is disposed', 'RISK_MONITOR_LIFECYCLE_FAILED')
    if (this.started) throw new HarnessError('Risk-monitor admin watcher is already started', 'RISK_MONITOR_LIFECYCLE_FAILED')
    const runtime = this.deps.runtimeConfig()
    if (runtime === null) {
      throw new HarnessError('Risk-monitor administrator configuration is unavailable; failing closed', 'RISK_MONITOR_LIFECYCLE_FAILED')
    }
    const commandDir = runtime.admin.commandDir
    this.prepareDirectories(commandDir)
    const aclResult = await this.acl.check({ directory: commandDir, acl: runtime.admin.acl, authMode: runtime.admin.authMode })
    if (!aclResult.ok) {
      throw new HarnessError(`Risk-monitor administrator directory ACL check failed: ${aclResult.reason}`, 'RISK_MONITOR_ADMIN_ACL_DENIED')
    }
    await this.reconcile()
    this.started = true
    this.schedule()
  }

  /**
   * Stop polling and wait for any in-flight poll to finish. Idempotent.
   * @returns completion after the watcher stops.
   */
  async stop(): Promise<void> {
    this.started = false
    if (this.timer !== null) {
      clearTimeout(this.timer)
      this.timer = null
    }
    if (this.inFlight !== null) await this.inFlight
  }

  /**
   * Dispose the watcher permanently. Idempotent.
   * @returns completion after the watcher stops.
   */
  async dispose(): Promise<void> {
    this.disposed = true
    await this.stop()
  }

  /**
   * Process the current contents of the command directory once.
   * @returns completion after every top-level JSON command file has been handled or rejected.
   */
  async pollOnce(): Promise<void> {
    if (!this.started) return
    if (this.inFlight !== null) {
      await this.inFlight
      return
    }
    const run = this.runPoll().finally(() => {
      if (this.inFlight === run) this.inFlight = null
    })
    this.inFlight = run
    await run
  }

  private schedule(): void {
    if (!this.started || this.pollIntervalMs <= 0) return
    this.timer = setTimeout(() => {
      this.timer = null
      if (!this.started) return
      void this.pollOnce().catch((error: unknown) => {
        this.deps.logger.error('risk-monitor administrator poll failed', { error: errorMessage(error) })
      }).finally(() => {
        if (this.started) this.schedule()
      })
    }, this.pollIntervalMs)
    this.timer.unref()
  }

  private prepareDirectories(commandDir: string): void {
    try {
      for (const directory of [commandDir, join(commandDir, 'outbox'), join(commandDir, 'processed'), join(commandDir, 'rejected')]) {
        mkdirSync(directory, { recursive: true, mode: 0o700 })
        if (!statSync(directory).isDirectory()) {
          throw new HarnessError(`Administrator path is not a directory: ${directory}`, 'RISK_MONITOR_LIFECYCLE_FAILED')
        }
      }
    } catch (error) {
      if (error instanceof HarnessError) throw error
      throw new HarnessError(`Cannot prepare administrator command directory: ${errorMessage(error)}`, 'RISK_MONITOR_LIFECYCLE_FAILED', { cause: error })
    }
  }

  private async reconcile(): Promise<void> {
    const runtime = this.deps.runtimeConfig()
    if (runtime === null) return
    const commandDir = runtime.admin.commandDir
    const commands = await this.deps.store.listAdminCommands()
    for (const command of commands) {
      if (command.status === 'RECEIVED' || command.status === 'PROCESSING') {
        await this.recoverInterrupted(command, commandDir)
        continue
      }
      const auditRef = await resolveAdminCommandAuditRef(this.deps.store, command)
      const result = adminCommandResultSchema.parse({
        commandId: command.commandId,
        status: command.status,
        result: command.result ?? null,
        error: command.error ?? null,
        completedAt: command.completedAt ?? null,
        auditRef,
      })
      this.writeResultFile(commandDir, result)
    }
  }

  private async recoverInterrupted(command: AdminCommand, commandDir: string): Promise<void> {
    const completedAt = this.deps.clock.now()
    const auditId = this.deps.idGenerator.nextId('audit')
    const active = await this.deps.store.getActiveConfigSnapshot()
    const error = unknownError('Administrator command was interrupted before completion; outcome is UNKNOWN')
    const failure = { code: 'UNKNOWN', message: error.message, reasons: error.reasons }
    const record = buildAuditRecord({
      auditId,
      actorType: 'SYSTEM',
      actorId: 'risk-monitor-admin-watcher',
      action: 'admin.command.recovered',
      objectRefs: [{ type: 'admin_command', id: command.commandId }],
      paramsHash: command.payloadHash,
      resultStatus: 'UNKNOWN',
      at: completedAt,
      traceId: command.commandId,
      requestId: command.commandId,
      configSnapshotId: active?.configSnapshotId ?? null,
      beforeState: { status: command.status },
      afterState: { status: 'UNKNOWN', result: 'UNKNOWN' },
    })
    await this.deps.store.recoverAdminCommand({
      commandId: command.commandId,
      status: 'UNKNOWN',
      result: null,
      error: failure,
      completedAt,
    }, record)
    try {
      await this.deps.audit.write(record)
    } catch (auditError) {
      this.deps.logger.error('risk-monitor administrator recovery audit failed', {
        commandId: command.commandId,
        error: errorMessage(auditError),
      })
    }
    const result = adminCommandResultSchema.parse({
      commandId: command.commandId,
      status: 'UNKNOWN',
      result: null,
      error: failure,
      completedAt,
      auditRef: auditId,
    })
    this.writeResultFile(commandDir, result)
    this.deps.logger.warn('risk-monitor administrator command recovered as UNKNOWN', { commandId: command.commandId })
  }

  private async runPoll(): Promise<void> {
    const runtime = this.deps.runtimeConfig()
    if (runtime === null) return
    const commandDir = runtime.admin.commandDir
    if (!existsSync(commandDir)) return
    let entries: string[]
    try {
      entries = readdirSync(commandDir, { withFileTypes: true })
        .filter(entry => entry.isFile() && entry.name.endsWith('.json'))
        .map(entry => entry.name)
        .sort()
    } catch (error) {
      this.deps.logger.error('risk-monitor administrator command directory read failed', { error: errorMessage(error) })
      return
    }
    for (const name of entries) {
      if (!this.started) return
      await this.processFile(runtime, commandDir, name)
    }
  }

  private async processFile(runtime: DshRuntimeConfig, commandDir: string, name: string): Promise<void> {
    const filePath = join(commandDir, name)
    let raw: unknown
    let parseError: unknown = null
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        raw = JSON.parse(readFileSync(filePath, 'utf8'))
        parseError = null
        break
      } catch (error) {
        parseError = error
        if (!existsSync(filePath)) return
        if (attempt < 2) await new Promise(resolve => setTimeout(resolve, 20))
      }
    }
    if (parseError !== null) {
      this.deps.logger.warn('risk-monitor administrator command file is not valid JSON', { file: name, error: errorMessage(parseError) })
      await this.auditRejectedFile(name, filePath)
      this.moveFile(commandDir, 'rejected', filePath, name)
      return
    }
    const parsed = adminCommandFileSchema.safeParse(raw)
    if (!parsed.success) {
      try {
        await this.deps.adminCommands.handle(raw)
      } catch (error) {
        this.deps.logger.warn('risk-monitor administrator command envelope is invalid', { file: name, error: errorMessage(error) })
      }
      this.moveFile(commandDir, 'rejected', filePath, name)
      return
    }
    const command = parsed.data
    if (!isSafeCommandId(command.commandId)) {
      this.deps.logger.warn('risk-monitor administrator command id is not a safe file name', { file: name, commandId: command.commandId })
      await this.auditRejectedFile(name, filePath)
      this.moveFile(commandDir, 'rejected', filePath, name)
      return
    }
    try {
      const result = await this.authenticateAndHandle(runtime, command, filePath)
      if (result.status === 'REJECTED' && result.error?.code === 'IDEMPOTENCY_CONFLICT') {
        this.writeConflictResultFile(commandDir, result)
        this.moveFile(commandDir, 'rejected', filePath, name)
      } else if (result.status === 'REJECTED') {
        this.writeResultFile(commandDir, result)
        this.moveFile(commandDir, 'rejected', filePath, name)
      } else {
        this.writeResultFile(commandDir, result)
        this.moveFile(commandDir, 'processed', filePath, name)
      }
    } catch (error) {
      this.deps.logger.error('risk-monitor administrator command processing failed', {
        commandId: command.commandId,
        error: errorMessage(error),
      })
    }
  }

  private async authenticateAndHandle(runtime: DshRuntimeConfig, command: AdminCommandFile, filePath: string): Promise<AdminCommandResult> {
    if (command.authMode !== runtime.admin.authMode) {
      return this.deps.adminCommands.handle(command)
    }
    if (command.authMode === 'SIGNATURE') {
      const signingKeyRef = runtime.admin.signingKeyRef
      if (signingKeyRef === null || signingKeyRef.trim().length === 0) {
        return this.deps.adminCommands.rejectTransport(command, 'AUTHORIZATION_ERROR', 'Administrator signing key reference is not configured')
      }
      let verified = false
      try {
        verified = await this.deps.verifier.verifyAdminCommand(command, signingKeyRef)
      } catch (error) {
        this.deps.logger.warn('risk-monitor administrator signature verification failed', {
          commandId: command.commandId,
          error: errorMessage(error),
        })
        verified = false
      }
      if (!verified) {
        return this.deps.adminCommands.rejectTransport(command, 'AUTHORIZATION_ERROR', 'Administrator command signature verification failed')
      }
      return this.deps.adminCommands.handle(command)
    }
    const operator = this.identity.currentOperator()
    const owner = await this.identity.commandFileOwner?.(filePath) ?? null
    if (owner === null || owner.trim().length === 0) {
      return this.deps.adminCommands.rejectTransport(command, 'AUTHORIZATION_ERROR', 'Administrator command file owner could not be verified')
    }
    if (!samePrincipal(command.operator, owner)) {
      return this.deps.adminCommands.rejectTransport(command, 'AUTHORIZATION_ERROR', 'Administrator command operator does not match the command file owner')
    }
    if (samePrincipal(command.operator, operator)) {
      return this.deps.adminCommands.rejectTransport(command, 'AUTHORIZATION_ERROR', 'Administrator command operator must be an independent OS account')
    }
    return this.deps.adminCommands.handle(command)
  }

  private async auditRejectedFile(name: string, filePath: string): Promise<void> {
    let content = ''
    try {
      content = readFileSync(filePath, 'utf8')
    } catch {
      content = name
    }
    const at = this.deps.clock.now()
    const auditId = this.deps.idGenerator.nextId('audit')
    const active = await this.deps.store.getActiveConfigSnapshot()
    const record = buildAuditRecord({
      auditId,
      actorType: 'ADMIN',
      actorId: 'unknown',
      action: 'admin.command.rejected',
      objectRefs: [{ type: 'admin_command', id: name }],
      paramsHash: sha256Text(content),
      resultStatus: 'REJECTED',
      at,
      traceId: auditId,
      requestId: auditId,
      configSnapshotId: active?.configSnapshotId ?? null,
      afterState: { result: 'REJECTED', code: 'RISK_MONITOR_ADMIN_COMMAND_INVALID' },
    })
    await this.deps.store.recordConfigAudit(record)
    try {
      await this.deps.audit.write(record)
    } catch (error) {
      this.deps.logger.error('risk-monitor administrator invalid file audit failed', { file: name, error: errorMessage(error) })
    }
  }

  private moveFile(commandDir: string, bucket: 'processed' | 'rejected', filePath: string, name: string): void {
    try {
      const destination = join(commandDir, bucket, `${randomUUID()}-${name}`)
      renameSync(filePath, destination)
    } catch (error) {
      this.deps.logger.warn('risk-monitor administrator command file move failed', { file: name, error: errorMessage(error) })
    }
  }

  private writeResultFile(commandDir: string, result: AdminCommandResult): void {
    if (!isSafeCommandId(result.commandId)) {
      throw new HarnessError(`Administrator command id is not a safe result file name: ${result.commandId}`, 'RISK_MONITOR_ADMIN_COMMAND_INVALID')
    }
    const outbox = join(commandDir, 'outbox')
    mkdirSync(outbox, { recursive: true, mode: 0o700 })
    this.writeResultAtomically(join(outbox, `${result.commandId}.json`), result)
  }

  private writeConflictResultFile(commandDir: string, result: AdminCommandResult): void {
    if (!isSafeCommandId(result.commandId)) {
      throw new HarnessError(`Administrator command id is not a safe result file name: ${result.commandId}`, 'RISK_MONITOR_ADMIN_COMMAND_INVALID')
    }
    const rejected = join(commandDir, 'rejected')
    mkdirSync(rejected, { recursive: true, mode: 0o700 })
    const auditSuffix = result.auditRef.replace(/[^A-Za-z0-9._-]/g, '_')
    this.writeResultAtomically(join(rejected, `${result.commandId}-conflict-${auditSuffix}.json`), result)
  }

  private writeResultAtomically(target: string, result: AdminCommandResult): void {
    const parsed = adminCommandResultSchema.parse(result)
    const text = `${JSON.stringify(parsed, null, 2)}\n`
    if (existsSync(target)) {
      try {
        if (readFileSync(target, 'utf8') === text) return
      } catch {
        // Rewrite unreadable result files below.
      }
    }
    const temporary = `${target}.${randomUUID()}.tmp`
    writeFileSync(temporary, text, 'utf8')
    try {
      try {
        renameSync(temporary, target)
      } catch (error) {
        if (!existsSync(target)) throw error
        unlinkSync(target)
        renameSync(temporary, target)
      }
    } catch (error) {
      try {
        if (existsSync(temporary)) unlinkSync(temporary)
      } catch {
        // Best-effort cleanup of the temporary result file.
      }
      throw error
    }
  }
}

/**
 * P1 administrator watcher placeholder. It watches nothing and registers no
 * Agent tools; tests may still inject it through the admin watcher override.
 */
export class NoopAdminWatcherAdapter implements AdminWatcherPort {
  private started = false

  /** Whether the watcher lifecycle is running. */
  get isStarted(): boolean {
    return this.started
  }

  /** Start the watcher lifecycle. */
  start(): Promise<void> {
    if (this.started) return Promise.reject(new HarnessError('Risk-monitor admin watcher is already started', 'RISK_MONITOR_LIFECYCLE_FAILED'))
    this.started = true
    return Promise.resolve()
  }

  /** Stop the watcher lifecycle. */
  stop(): Promise<void> {
    this.started = false
    return Promise.resolve()
  }
}
