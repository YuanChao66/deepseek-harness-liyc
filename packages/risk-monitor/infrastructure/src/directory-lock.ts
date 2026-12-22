import { open, mkdir, readFile, stat, unlink, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import { RiskMonitorLockConflictError } from '@deepseek-ai/dsh-risk-monitor-application'
import type { DirectoryLockPort } from '@deepseek-ai/dsh-risk-monitor-application'
import type { LockOwnerInfo } from '@deepseek-ai/dsh-risk-monitor-application'

/** Default lease duration for the data-directory lock. */
export const DEFAULT_LOCK_LEASE_TTL_MS = 30_000
/** Default heartbeat interval for a held data-directory lock. */
export const DEFAULT_LOCK_HEARTBEAT_INTERVAL_MS = 10_000

/** Options for the filesystem directory lock. */
export interface DirectoryLockOptions {
  /** Lease duration in milliseconds. */
  leaseTtlMs?: number
  /** Heartbeat interval in milliseconds. */
  heartbeatIntervalMs?: number
  /** Clock returning epoch milliseconds; defaults to Date.now. */
  now?: () => number
  /** PID liveness probe; defaults to process.kill(pid, 0). */
  isPidAlive?: (pid: number) => boolean
}

function defaultPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    return code === 'EPERM'
  }
}

function parseOwner(text: string): LockOwnerInfo | null {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (error) {
    void error
    return null
  }
  if (typeof value !== 'object' || value === null) return null
  const record: Record<string, unknown> = Object.fromEntries(Object.entries(value))
  const pid = record.pid
  const instanceId = record.instanceId
  const acquiredAt = record.acquiredAt
  const heartbeatAt = record.heartbeatAt
  const leaseExpiresAt = record.leaseExpiresAt
  if (
    typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0
    || typeof instanceId !== 'string' || instanceId.length === 0
    || typeof acquiredAt !== 'string' || acquiredAt.length === 0
    || typeof heartbeatAt !== 'string' || heartbeatAt.length === 0
    || typeof leaseExpiresAt !== 'string' || leaseExpiresAt.length === 0
  ) {
    return null
  }
  return { pid, instanceId, acquiredAt, heartbeatAt, leaseExpiresAt }
}

/**
 * Filesystem single-instance lock in the data directory. A lock is stale when
 * its lease has expired or its owning PID is no longer alive; a malformed lock
 * file is stale once it is older than the lease duration.
 */
export class DirectoryLockAdapter implements DirectoryLockPort {
  /** Path of the lock file. */
  readonly lockPath: string
  private readonly dataDir: string
  private readonly leaseTtlMs: number
  private readonly heartbeatIntervalMs: number
  private readonly now: () => number
  private readonly isPidAlive: (pid: number) => boolean
  private readonly instanceId: string
  private held = false
  private heartbeat: NodeJS.Timeout | null = null
  private pendingBeat: Promise<void> = Promise.resolve()
  private owner: LockOwnerInfo | null = null

  /**
   * Create a filesystem directory lock.
   * @param dataDir - data directory guarded by the lock.
   * @param instanceId - unique identifier of this plugin instance.
   * @param options - optional lease, heartbeat, clock, and PID probes.
   */
  constructor(dataDir: string, instanceId: string, options: DirectoryLockOptions = {}) {
    this.dataDir = dataDir
    this.instanceId = instanceId
    this.lockPath = join(dataDir, '.risk-monitor.lock')
    this.leaseTtlMs = options.leaseTtlMs ?? DEFAULT_LOCK_LEASE_TTL_MS
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? DEFAULT_LOCK_HEARTBEAT_INTERVAL_MS
    this.now = options.now ?? (() => Date.now())
    this.isPidAlive = options.isPidAlive ?? defaultPidAlive
  }

  /** Whether this instance currently holds the lock. */
  get isHeld(): boolean {
    return this.held
  }

  /**
   * Acquire the lock, removing a stale lock once if needed.
   * @returns completion when the lock is held by this instance.
   */
  async acquire(): Promise<void> {
    if (this.held) return
    await mkdir(this.dataDir, { recursive: true })
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const at = this.now()
      const owner: LockOwnerInfo = {
        pid: process.pid,
        instanceId: this.instanceId,
        acquiredAt: new Date(at).toISOString(),
        heartbeatAt: new Date(at).toISOString(),
        leaseExpiresAt: new Date(at + this.leaseTtlMs).toISOString(),
      }
      try {
        const handle = await open(this.lockPath, 'wx')
        try {
          await handle.writeFile(JSON.stringify(owner), 'utf8')
          await handle.sync()
        } finally {
          await handle.close()
        }
        this.owner = owner
        this.held = true
        this.startHeartbeat()
        return
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code
        if (code !== 'EEXIST') {
          throw new HarnessError(
            `Failed to create risk-monitor lock ${this.lockPath}: ${errorMessage(error)}`,
            'RISK_MONITOR_LOCK_FAILED',
            { cause: error },
          )
        }
        const existing = await this.readExistingLock()
        if (!this.isStale(existing.owner, existing.mtimeMs, at)) {
          throw new RiskMonitorLockConflictError(this.lockPath, existing.owner)
        }
        try {
          await unlink(this.lockPath)
        } catch (unlinkError) {
          const unlinkCode = (unlinkError as NodeJS.ErrnoException).code
          if (unlinkCode !== 'ENOENT') {
            throw new HarnessError(
              `Failed to remove stale risk-monitor lock ${this.lockPath}: ${errorMessage(unlinkError)}`,
              'RISK_MONITOR_LOCK_FAILED',
              { cause: unlinkError },
            )
          }
        }
      }
    }
    throw new RiskMonitorLockConflictError(this.lockPath, null)
  }

  /**
   * Release the lock if this instance still owns it.
   * @returns completion when the lock is released.
   */
  async release(): Promise<void> {
    this.stopHeartbeat()
    await this.pendingBeat
    if (!this.held) return
    this.held = false
    const owner = this.owner
    this.owner = null
    try {
      const existing = await this.readExistingLock()
      if (existing.owner !== null && existing.owner.instanceId !== this.instanceId) return
      if (owner !== null && existing.owner === null) {
        // A malformed file cannot be proven to be ours; leave it for stale cleanup.
        return
      }
      await unlink(this.lockPath)
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code
      if (code !== 'ENOENT') {
        throw new HarnessError(
          `Failed to release risk-monitor lock ${this.lockPath}: ${errorMessage(error)}`,
          'RISK_MONITOR_LOCK_FAILED',
          { cause: error },
        )
      }
    }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat()
    this.heartbeat = setInterval(() => {
      this.pendingBeat = this.pendingBeat.then(() => this.beat()).catch(() => {
        /* heartbeat write failures are retried on the next interval */
      })
    }, this.heartbeatIntervalMs)
    this.heartbeat.unref()
  }

  private stopHeartbeat(): void {
    if (this.heartbeat !== null) {
      clearInterval(this.heartbeat)
      this.heartbeat = null
    }
  }

  private async beat(): Promise<void> {
    if (!this.held) return
    try {
      const existing = await this.readExistingLock()
      if (existing.owner === null || existing.owner.instanceId !== this.instanceId) {
        this.held = false
        this.stopHeartbeat()
        return
      }
      const at = this.now()
      const owner: LockOwnerInfo = {
        ...existing.owner,
        heartbeatAt: new Date(at).toISOString(),
        leaseExpiresAt: new Date(at + this.leaseTtlMs).toISOString(),
      }
      await writeFile(this.lockPath, JSON.stringify(owner), 'utf8')
      this.owner = owner
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code
      if (code === 'ENOENT') {
        this.held = false
        this.stopHeartbeat()
      }
    }
  }

  private async readExistingLock(): Promise<{ owner: LockOwnerInfo | null; mtimeMs: number }> {
    try {
      const [text, stats] = await Promise.all([readFile(this.lockPath, 'utf8'), stat(this.lockPath)])
      return { owner: parseOwner(text), mtimeMs: stats.mtimeMs }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code
      if (code === 'ENOENT') return { owner: null, mtimeMs: 0 }
      throw new HarnessError(
        `Failed to inspect risk-monitor lock ${this.lockPath}: ${errorMessage(error)}`,
        'RISK_MONITOR_LOCK_FAILED',
        { cause: error },
      )
    }
  }

  private isStale(owner: LockOwnerInfo | null, mtimeMs: number, nowMs: number): boolean {
    if (owner === null) {
      return nowMs - mtimeMs > this.leaseTtlMs
    }
    const leaseExpiry = Date.parse(owner.leaseExpiresAt)
    if (Number.isFinite(leaseExpiry) && leaseExpiry <= nowMs) return true
    return !this.isPidAlive(owner.pid)
  }
}
