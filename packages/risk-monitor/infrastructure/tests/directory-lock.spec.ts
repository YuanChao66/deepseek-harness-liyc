import { afterEach, describe, expect, it, vi } from 'vitest'
import { mkdtemp, readFile, rm, stat, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { RiskMonitorLockConflictError } from '@deepseek-ai/dsh-risk-monitor-application'
import { DirectoryLockAdapter, type DirectoryLockOptions } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

const dirs: string[] = []
const locks: DirectoryLockAdapter[] = []

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-lock-'))
  dirs.push(dir)
  return dir
}

function createLock(dataDir: string, instanceId: string, options: DirectoryLockOptions = {}): DirectoryLockAdapter {
  const lock = new DirectoryLockAdapter(dataDir, instanceId, { heartbeatIntervalMs: 100_000, ...options })
  locks.push(lock)
  return lock
}

async function writeOwner(path: string, owner: Record<string, unknown>): Promise<void> {
  await writeFile(path, JSON.stringify(owner), 'utf8')
}

afterEach(async () => {
  for (const lock of locks.splice(0)) {
    try {
      await lock.release()
    } catch (error) {
      void error
    }
  }
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

describe('DirectoryLockAdapter', () => {
  it('creates the data directory, writes owner metadata, and releases on demand', async () => {
    const root = await tempDir()
    const dataDir = join(root, 'nested', 'data')
    const now = 1_700_000_000_000
    const lock = createLock(dataDir, 'instance_1', { now: () => now, leaseTtlMs: 5_000 })
    expect(lock.isHeld).toBe(false)
    await lock.acquire()
    expect(lock.isHeld).toBe(true)
    expect(lock.lockPath).toBe(join(dataDir, '.risk-monitor.lock'))
    const owner = JSON.parse(await readFile(lock.lockPath, 'utf8')) as Record<string, unknown>
    expect(owner).toEqual({
      pid: process.pid,
      instanceId: 'instance_1',
      acquiredAt: new Date(now).toISOString(),
      heartbeatAt: new Date(now).toISOString(),
      leaseExpiresAt: new Date(now + 5_000).toISOString(),
    })
    await lock.acquire()
    expect(lock.isHeld).toBe(true)
    await lock.release()
    expect(lock.isHeld).toBe(false)
    await expect(stat(lock.lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
    await lock.release()
  })

  it('rejects a second live instance with the owner metadata and leaves the lock intact', async () => {
    const dataDir = await tempDir()
    const now = 1_700_000_000_000
    const first = createLock(dataDir, 'instance_1', { now: () => now, isPidAlive: () => true })
    await first.acquire()
    const second = createLock(dataDir, 'instance_2', { now: () => now + 1, isPidAlive: () => true })
    const conflict = await second.acquire().catch((error: unknown) => error)
    expect(conflict).toBeInstanceOf(RiskMonitorLockConflictError)
    if (!(conflict instanceof RiskMonitorLockConflictError)) throw conflict
    expect(conflict.code).toBe('RISK_MONITOR_LOCK_CONFLICT')
    expect(conflict.lockPath).toBe(join(dataDir, '.risk-monitor.lock'))
    expect(conflict.owner).toMatchObject({ pid: process.pid, instanceId: 'instance_1' })
    expect(second.isHeld).toBe(false)
    const still = JSON.parse(await readFile(first.lockPath, 'utf8')) as Record<string, unknown>
    expect(still.instanceId).toBe('instance_1')
    await second.release()
    await first.release()
    const third = createLock(dataDir, 'instance_3', { now: () => now + 2, isPidAlive: () => true })
    await third.acquire()
    expect(third.isHeld).toBe(true)
  })

  it('removes a stale lock whose owning PID is dead', async () => {
    const dataDir = await tempDir()
    const now = 1_700_000_000_000
    const lockPath = join(dataDir, '.risk-monitor.lock')
    await writeOwner(lockPath, {
      pid: 999_999,
      instanceId: 'dead_instance',
      acquiredAt: new Date(now - 1_000).toISOString(),
      heartbeatAt: new Date(now - 1_000).toISOString(),
      leaseExpiresAt: new Date(now + 60_000).toISOString(),
    })
    const lock = createLock(dataDir, 'instance_new', { now: () => now, isPidAlive: () => false })
    await lock.acquire()
    expect(lock.isHeld).toBe(true)
    const owner = JSON.parse(await readFile(lockPath, 'utf8')) as Record<string, unknown>
    expect(owner.instanceId).toBe('instance_new')
    expect(owner.pid).toBe(process.pid)
  })

  it('removes a stale lock whose lease expired even when the PID is alive', async () => {
    const dataDir = await tempDir()
    const now = 1_700_000_000_000
    const lockPath = join(dataDir, '.risk-monitor.lock')
    await writeOwner(lockPath, {
      pid: process.pid,
      instanceId: 'expired_instance',
      acquiredAt: new Date(now - 60_000).toISOString(),
      heartbeatAt: new Date(now - 60_000).toISOString(),
      leaseExpiresAt: new Date(now - 1).toISOString(),
    })
    const lock = createLock(dataDir, 'instance_new', { now: () => now, isPidAlive: () => true })
    await lock.acquire()
    expect(lock.isHeld).toBe(true)
    const owner = JSON.parse(await readFile(lockPath, 'utf8')) as Record<string, unknown>
    expect(owner.instanceId).toBe('instance_new')
  })

  it('rejects a fresh malformed lock and removes it after the lease age passes', async () => {
    const dataDir = await tempDir()
    const lockPath = join(dataDir, '.risk-monitor.lock')
    await writeFile(lockPath, 'not-json', 'utf8')
    const now = Date.now()
    const lock = createLock(dataDir, 'instance_new', { now: () => now, leaseTtlMs: 30_000 })
    const conflict = await lock.acquire().catch((error: unknown) => error)
    expect(conflict).toBeInstanceOf(RiskMonitorLockConflictError)
    if (!(conflict instanceof RiskMonitorLockConflictError)) throw conflict
    expect(conflict.owner).toBeNull()
    const old = new Date(Date.now() - 60_000)
    await utimes(lockPath, old, old)
    await lock.acquire()
    expect(lock.isHeld).toBe(true)
    const owner = JSON.parse(await readFile(lockPath, 'utf8')) as Record<string, unknown>
    expect(owner.instanceId).toBe('instance_new')
  })

  it('refreshes the lease through the heartbeat timer', async () => {
    const dataDir = await tempDir()
    const lock = createLock(dataDir, 'instance_1', { leaseTtlMs: 200, heartbeatIntervalMs: 15 })
    await lock.acquire()
    const initial = JSON.parse(await readFile(lock.lockPath, 'utf8')) as { leaseExpiresAt: string }
    const initialExpiry = Date.parse(initial.leaseExpiresAt)
    await vi.waitFor(async () => {
      const current = JSON.parse(await readFile(lock.lockPath, 'utf8')) as { leaseExpiresAt: string; heartbeatAt: string }
      expect(Date.parse(current.leaseExpiresAt)).toBeGreaterThan(initialExpiry)
      expect(Date.parse(current.heartbeatAt)).toBeGreaterThanOrEqual(initialExpiry - 200)
    }, { timeout: 1_500, interval: 10 })
    await lock.release()
    await expect(stat(lock.lockPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('does not delete a lock file that another instance took over', async () => {
    const dataDir = await tempDir()
    const now = 1_700_000_000_000
    const lock = createLock(dataDir, 'instance_1', { now: () => now, isPidAlive: () => true })
    await lock.acquire()
    await writeOwner(lock.lockPath, {
      pid: process.pid,
      instanceId: 'instance_other',
      acquiredAt: new Date(now).toISOString(),
      heartbeatAt: new Date(now).toISOString(),
      leaseExpiresAt: new Date(now + 60_000).toISOString(),
    })
    await lock.release()
    const owner = JSON.parse(await readFile(lock.lockPath, 'utf8')) as Record<string, unknown>
    expect(owner.instanceId).toBe('instance_other')
  })

  it('stops the heartbeat when the lock file disappears', async () => {
    const dataDir = await tempDir()
    const lock = createLock(dataDir, 'instance_1', { leaseTtlMs: 200, heartbeatIntervalMs: 15 })
    await lock.acquire()
    await rm(lock.lockPath)
    await vi.waitFor(() => {
      expect(lock.isHeld).toBe(false)
    }, { timeout: 1_500, interval: 10 })
    await lock.release()
    expect(lock.isHeld).toBe(false)
  })
})
