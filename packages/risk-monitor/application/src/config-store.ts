/** Persistence ports and in-memory stores for configuration snapshots, admin commands, and cycle bindings. */
import { HarnessError } from '@deepseek-ai/dsh-error'
import {
  adminCommandSchema,
  configSnapshotSchema,
  inspectionCycleSchema,
  type AdminCommand,
  type AdminNonce,
  type AuditRecord,
  type BusinessConfig,
  type ConfigSnapshot,
  type InspectionCycle,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

/** One atomic configuration activation: the next active snapshot, status of its predecessor, and audit record. */
export interface ConfigSnapshotCommit {
  /** Snapshot inserted as the new ACTIVE version. */
  readonly next: ConfigSnapshot
  /** Active version observed before this commit; null when no snapshot existed. */
  readonly expectedActiveVersion: number | null
  /** New status for the previous active snapshot; null when no snapshot existed. */
  readonly previousActiveStatus: 'SUPERSEDED' | 'ROLLED_BACK' | null
  /** Audit record written in the same transaction as the snapshot rows. */
  readonly audit: AuditRecord
}

/** Outcome of inserting or finalizing an administrator command. */
export interface AdminCommandClaimResult {
  /** Whether this call created the command row or found an existing row. */
  readonly kind: 'CLAIMED' | 'EXISTING'
  /** Persisted command row. */
  readonly command: AdminCommand
}

/** Final state update for a claimed administrator command. */
export interface AdminCommandFinalize {
  /** Command identifier. */
  readonly commandId: string
  /** Terminal command status. */
  readonly status: AdminCommand['status']
  /** Operation result, when completed. */
  readonly result: Record<string, unknown> | null
  /** Operation error, when rejected or unknown. */
  readonly error: AdminCommand['error']
  /** Completion timestamp. */
  readonly completedAt: string
}

/** Result of an idempotent inspection-cycle insert. */
export interface InspectionCycleInsertResult {
  /** Stored cycle, either the existing row or the newly inserted one. */
  readonly cycle: InspectionCycle
  /** True when this call inserted the cycle. */
  readonly created: boolean
}

/** Configuration snapshot, admin command, nonce, audit, and cycle storage required by the configuration service. */
export interface ConfigStorePort {
  /**
   * List snapshots ordered by ascending version.
   * @returns all configuration snapshots.
   */
  listConfigSnapshots(): Promise<ConfigSnapshot[]>
  /**
   * Read one snapshot.
   * @param configSnapshotId - snapshot identifier.
   * @returns the snapshot or null.
   */
  getConfigSnapshot(configSnapshotId: string): Promise<ConfigSnapshot | null>
  /**
   * Read one snapshot by version.
   * @param version - monotonically increasing snapshot version.
   * @returns the snapshot or null.
   */
  getConfigSnapshotByVersion(version: number): Promise<ConfigSnapshot | null>
  /**
   * Read the active snapshot.
   * @returns the ACTIVE snapshot or null.
   */
  getActiveConfigSnapshot(): Promise<ConfigSnapshot | null>
  /**
   * Atomically insert a new ACTIVE snapshot, retire the previous active row, and append its audit record.
   * @param commit - atomic commit description.
   * @returns completion after commit.
   */
  commitConfigSnapshot(commit: ConfigSnapshotCommit): Promise<void>
  /**
   * Append an audit record without a snapshot change.
   * @param record - audit record.
   * @returns completion after persistence.
   */
  recordConfigAudit(record: AuditRecord): Promise<void>
  /**
   * Find the latest audit identifier written for a request identifier.
   * @param requestId - request identifier, such as a command id.
   * @returns audit identifier or null.
   */
  findAuditRefByRequestId(requestId: string): Promise<string | null>
  /**
   * Find the earliest audit identifier whose request identifier starts with a prefix.
   * @param requestIdPrefix - request identifier prefix.
   * @returns audit identifier or null.
   */
  findAuditRefByRequestIdPrefix?(requestIdPrefix: string): Promise<string | null>
  /**
   * Read an administrator command.
   * @param commandId - command identifier.
   * @returns the command or null.
   */
  getAdminCommand(commandId: string): Promise<AdminCommand | null>
  /**
   * List every persisted administrator command in creation order.
   * @returns all administrator commands.
   */
  listAdminCommands(): Promise<AdminCommand[]>
  /**
  * Read a persisted administrator nonce.
   * @param operator - command operator.
   * @param nonce - command nonce.
   * @returns the nonce row or null.
   */
  getAdminNonce(operator: string, nonce: string): Promise<AdminNonce | null>
  /**
   * Insert an administrator command unless its id already exists.
   * @param command - command row to insert.
   * @returns the stored command.
   */
  saveAdminCommand(command: AdminCommand): Promise<AdminCommand>
  /**
   * Atomically persist a rejected administrator command and its rejection audit.
   * Existing command rows are never overwritten; the audit record is still appended.
   * @param command - rejected command row to insert when absent.
   * @param audit - rejection audit record written in the same transaction.
   * @returns stored command and whether this call inserted it.
   */
  recordRejectedAdminCommand(
    command: AdminCommand,
    audit: AuditRecord,
  ): Promise<{ readonly stored: AdminCommand; readonly inserted: boolean }>
  /**
   * Atomically finalize an interrupted administrator command and append its recovery audit.
   * @param update - terminal state update.
   * @param audit - recovery audit record written in the same transaction.
   * @returns finalized command.
   */
  recoverAdminCommand(update: AdminCommandFinalize, audit: AuditRecord): Promise<AdminCommand>
  /**
   * Atomically claim a command id and its nonce; existing command ids are returned unchanged.
   * @param command - PROCESSING command row.
   * @param nonce - nonce row to reserve.
   * @returns claim outcome.
   */
  claimAdminCommand(command: AdminCommand, nonce: AdminNonce): Promise<AdminCommandClaimResult>
  /**
   * Update a claimed command with its terminal state.
   * @param update - terminal state update.
   * @returns the finalized command.
   */
  finalizeAdminCommand(update: AdminCommandFinalize): Promise<AdminCommand>
  /**
   * Find an inspection cycle by idempotency key hash.
   * @param idempotencyKeyHash - canonical hash of schedule id and window.
   * @returns the cycle or null.
   */
  getInspectionCycleByIdempotencyKey(idempotencyKeyHash: string): Promise<InspectionCycle | null>
  /**
   * Insert an inspection cycle only when its idempotency key hash is not present.
   * @param cycle - cycle to insert.
   * @returns stored cycle and whether this call inserted it.
   */
  createInspectionCycleIfAbsent(cycle: InspectionCycle): Promise<InspectionCycleInsertResult>
  /**
   * Read an inspection cycle by identifier.
   * @param cycleId - cycle identifier.
   * @returns the cycle or null.
   */
  getInspectionCycle(cycleId: string): Promise<InspectionCycle | null>
  /**
   * List inspection cycles for one schedule ordered by window start and cycle id.
   * @param scheduleId - schedule identifier.
   * @returns matching cycles.
   */
  listInspectionCyclesBySchedule(scheduleId: string): Promise<InspectionCycle[]>
  /**
   * Replace an existing inspection cycle.
   * @param cycle - updated cycle.
   * @returns stored cycle.
   */
  updateInspectionCycle(cycle: InspectionCycle): Promise<InspectionCycle>
}

/**
 * Resolve the audit identifier recorded for a persisted administrator command.
 * @param store - configuration store holding audit records.
 * @param command - persisted administrator command.
 * @returns audit identifier used in result files.
 */
export async function resolveAdminCommandAuditRef(store: ConfigStorePort, command: AdminCommand): Promise<string> {
  if (command.auditRef !== command.commandId) return command.auditRef
  if (command.status === 'REJECTED') {
    const prefix = `${command.commandId}:rejected:`
    const byPrefix = await store.findAuditRefByRequestIdPrefix?.(prefix)
    if (byPrefix !== null && byPrefix !== undefined) return byPrefix
  }
  return await store.findAuditRefByRequestId(command.commandId) ?? `audit-${command.commandId}`
}

function clone<T>(value: T): T {
  return structuredClone(value)
}

/** Run a synchronous store operation as a promise, preserving failures as rejections. */
function syncPromise<T>(operation: () => T): Promise<T> {
  try {
    return Promise.resolve(operation())
  } catch (error) {
    return Promise.reject(error instanceof Error ? error : new Error(String(error)))
  }
}

/** In-memory configuration store for tests and non-persistent runtime wiring. */
export class InMemoryConfigStore implements ConfigStorePort {
  private readonly snapshots = new Map<string, ConfigSnapshot>()
  private readonly audits: AuditRecord[] = []
  private readonly commands = new Map<string, AdminCommand>()
  private readonly nonces = new Map<string, AdminNonce>()
  private readonly cyclesByHash = new Map<string, InspectionCycle>()

  /** @returns snapshots ordered by version. */
  listConfigSnapshots(): Promise<ConfigSnapshot[]> {
    return syncPromise(() => [...this.snapshots.values()].map(clone).sort((left, right) => left.version - right.version))
  }

  /** @param configSnapshotId - snapshot identifier. @returns snapshot or null. */
  getConfigSnapshot(configSnapshotId: string): Promise<ConfigSnapshot | null> {
    return syncPromise(() => {
      const found = this.snapshots.get(configSnapshotId)
      return found === undefined ? null : clone(found)
    })
  }

  /** @param version - snapshot version. @returns snapshot or null. */
  getConfigSnapshotByVersion(version: number): Promise<ConfigSnapshot | null> {
    return syncPromise(() => {
      const found = [...this.snapshots.values()].find(snapshot => snapshot.version === version)
      return found === undefined ? null : clone(found)
    })
  }

  /** @returns active snapshot or null. */
  getActiveConfigSnapshot(): Promise<ConfigSnapshot | null> {
    return syncPromise(() => {
      const found = [...this.snapshots.values()].find(snapshot => snapshot.status === 'ACTIVE')
      return found === undefined ? null : clone(found)
    })
  }

  /**
   * Commit a snapshot atomically against the observed active version.
   * @param commit - atomic commit description.
   * @returns completion after commit.
   */
  commitConfigSnapshot(commit: ConfigSnapshotCommit): Promise<void> {
    return syncPromise(() => {
      const next = configSnapshotSchema.parse(commit.next)
      const active = [...this.snapshots.values()].find(snapshot => snapshot.status === 'ACTIVE')
      if ((active?.version ?? null) !== commit.expectedActiveVersion) {
        throw new HarnessError('Configuration snapshot version conflict', 'CONFLICT')
      }
      if (this.snapshots.has(next.configSnapshotId) || [...this.snapshots.values()].some(snapshot => snapshot.version === next.version)) {
        throw new HarnessError('Configuration snapshot version already exists', 'CONFLICT')
      }
      if (active !== undefined) {
        if (commit.previousActiveStatus === null) {
          throw new HarnessError('Previous active snapshot status is required', 'CONFLICT')
        }
        this.snapshots.set(active.configSnapshotId, clone({ ...active, status: commit.previousActiveStatus }))
      } else if (commit.previousActiveStatus !== null) {
        throw new HarnessError('Previous active snapshot does not exist', 'CONFLICT')
      }
      this.snapshots.set(next.configSnapshotId, clone(next))
      this.audits.push(clone(commit.audit))
    })
  }

  /** @param record - audit record. @returns completion after persistence. */
  recordConfigAudit(record: AuditRecord): Promise<void> {
    return syncPromise(() => {
      this.audits.push(clone(record))
    })
  }

  /** @param requestId - request identifier. @returns latest matching audit id or null. */
  findAuditRefByRequestId(requestId: string): Promise<string | null> {
    return syncPromise(() => {
      for (let index = this.audits.length - 1; index >= 0; index -= 1) {
        const record = this.audits[index]
        if (record !== undefined && record.requestId === requestId) return record.auditId
      }
      return null
    })
  }

  /** @param requestIdPrefix - request identifier prefix. @returns earliest matching audit id or null. */
  findAuditRefByRequestIdPrefix(requestIdPrefix: string): Promise<string | null> {
    return syncPromise(() => {
      for (const record of this.audits) {
        if (record.requestId.startsWith(requestIdPrefix)) return record.auditId
      }
      return null
    })
  }

  /** @param commandId - command identifier. @returns command or null. */
  getAdminCommand(commandId: string): Promise<AdminCommand | null> {
    return syncPromise(() => {
      const found = this.commands.get(commandId)
      return found === undefined ? null : clone(found)
    })
  }

  /** @returns every stored administrator command in insertion order. */
  listAdminCommands(): Promise<AdminCommand[]> {
    return syncPromise(() => [...this.commands.values()].map(clone))
  }

  /** @param operator - operator id. @param nonce - nonce. @returns nonce row or null. */
  getAdminNonce(operator: string, nonce: string): Promise<AdminNonce | null> {
    return syncPromise(() => {
      const found = this.nonces.get(`${operator}\u0000${nonce}`)
      return found === undefined ? null : clone(found)
    })
  }

  /** @param command - command row. @returns stored command. */
  saveAdminCommand(command: AdminCommand): Promise<AdminCommand> {
    return syncPromise(() => {
      const existing = this.commands.get(command.commandId)
      if (existing !== undefined) return clone(existing)
      const stored = adminCommandSchema.parse(command)
      this.commands.set(stored.commandId, clone(stored))
      return clone(stored)
    })
  }

  /**
   * Persist a rejected command and its audit atomically; existing command rows are kept.
   * @param command - rejected command row.
   * @param audit - rejection audit record.
   * @returns stored command and whether this call inserted it.
   */
  recordRejectedAdminCommand(
    command: AdminCommand,
    audit: AuditRecord,
  ): Promise<{ readonly stored: AdminCommand; readonly inserted: boolean }> {
    return syncPromise(() => {
      const existing = this.commands.get(command.commandId)
      this.audits.push(clone(audit))
      if (existing !== undefined) return { stored: clone(existing), inserted: false }
      const stored = adminCommandSchema.parse(command)
      this.commands.set(stored.commandId, clone(stored))
      return { stored: clone(stored), inserted: true }
    })
  }

  /**
   * Finalize an interrupted command and append its recovery audit atomically.
   * @param update - terminal state update.
   * @param audit - recovery audit record.
   * @returns finalized command.
   */
  recoverAdminCommand(update: AdminCommandFinalize, audit: AuditRecord): Promise<AdminCommand> {
    return syncPromise(() => {
      const existing = this.commands.get(update.commandId)
      if (existing === undefined) throw new HarnessError('Administrator command not found', 'NOT_FOUND')
      const stored = adminCommandSchema.parse({
        ...existing,
        status: update.status,
        result: update.result,
        error: update.error,
        completedAt: update.completedAt,
      })
      this.commands.set(stored.commandId, clone(stored))
      this.audits.push(clone(audit))
      return clone(stored)
    })
  }

  /** @param command - PROCESSING command row. @param nonce - nonce row. @returns claim outcome. */
  claimAdminCommand(command: AdminCommand, nonce: AdminNonce): Promise<AdminCommandClaimResult> {
    return syncPromise(() => {
      const existing = this.commands.get(command.commandId)
      if (existing !== undefined) return { kind: 'EXISTING', command: clone(existing) }
      const nonceKey = `${nonce.operator}\u0000${nonce.nonce}`
      if (this.nonces.has(nonceKey)) {
        throw new HarnessError('Administrator command nonce was already used', 'REPLAY_DETECTED')
      }
      const stored = adminCommandSchema.parse(command)
      this.commands.set(stored.commandId, clone(stored))
      this.nonces.set(nonceKey, clone(nonce))
      return { kind: 'CLAIMED', command: clone(stored) }
    })
  }

  /** @param update - terminal state update. @returns finalized command. */
  finalizeAdminCommand(update: AdminCommandFinalize): Promise<AdminCommand> {
    return syncPromise(() => {
      const existing = this.commands.get(update.commandId)
      if (existing === undefined) throw new HarnessError('Administrator command not found', 'NOT_FOUND')
      const stored = adminCommandSchema.parse({
        ...existing,
        status: update.status,
        result: update.result,
        error: update.error,
        completedAt: update.completedAt,
      })
      this.commands.set(stored.commandId, clone(stored))
      return clone(stored)
    })
  }

  /** @param idempotencyKeyHash - canonical hash. @returns cycle or null. */
  getInspectionCycleByIdempotencyKey(idempotencyKeyHash: string): Promise<InspectionCycle | null> {
    return syncPromise(() => {
      const found = this.cyclesByHash.get(idempotencyKeyHash)
      return found === undefined ? null : clone(found)
    })
  }

  /** @param cycle - cycle to insert. @returns stored cycle and insert flag. */
  createInspectionCycleIfAbsent(cycle: InspectionCycle): Promise<InspectionCycleInsertResult> {
    return syncPromise(() => {
      const existing = this.cyclesByHash.get(cycle.idempotencyKeyHash)
      if (existing !== undefined) return { cycle: clone(existing), created: false }
      const stored = inspectionCycleSchema.parse(cycle)
      this.cyclesByHash.set(stored.idempotencyKeyHash, clone(stored))
      return { cycle: clone(stored), created: true }
    })
  }

  /** @param cycleId - cycle identifier. @returns cycle or null. */
  async getInspectionCycle(cycleId: string): Promise<InspectionCycle | null> {
    for (const cycle of this.cyclesByHash.values()) {
      if (cycle.cycleId === cycleId) return clone(cycle)
    }
    return null
  }

  /** @param scheduleId - schedule identifier. @returns matching cycles ordered by window start and cycle id. */
  async listInspectionCyclesBySchedule(scheduleId: string): Promise<InspectionCycle[]> {
    return [...this.cyclesByHash.values()]
      .filter(cycle => cycle.scheduleId === scheduleId)
      .map(clone)
      .sort((left, right) => left.windowStart.localeCompare(right.windowStart) || left.cycleId.localeCompare(right.cycleId))
  }

  /** @param cycle - updated cycle. @returns stored cycle. */
  async updateInspectionCycle(cycle: InspectionCycle): Promise<InspectionCycle> {
    const stored = inspectionCycleSchema.parse(cycle)
    const entry = [...this.cyclesByHash.entries()].find(([, candidate]) => candidate.cycleId === stored.cycleId)
    if (entry === undefined) throw new HarnessError('Inspection cycle not found', 'NOT_FOUND')
    const [oldHash] = entry
    if (oldHash !== stored.idempotencyKeyHash) {
      const collision = this.cyclesByHash.get(stored.idempotencyKeyHash)
      if (collision !== undefined && collision.cycleId !== stored.cycleId) {
        throw new HarnessError('Inspection cycle idempotency key conflict', 'CONFLICT')
      }
      this.cyclesByHash.delete(oldHash)
    }
    this.cyclesByHash.set(stored.idempotencyKeyHash, clone(stored))
    return clone(stored)
  }
}

/** In-memory snapshot content store keyed by snapshot id. */
export class InMemoryConfigSnapshotContentPort {
  private readonly contents = new Map<string, BusinessConfig>()

  /**
   * Store immutable snapshot content.
   * @param configSnapshotId - snapshot identifier.
   * @param config - parsed business configuration.
   * @returns completion after storage.
   */
  write(configSnapshotId: string, config: BusinessConfig): Promise<void> {
    return syncPromise(() => {
      const existing = this.contents.get(configSnapshotId)
      if (existing !== undefined) {
        if (JSON.stringify(existing) !== JSON.stringify(config)) {
          throw new HarnessError('Config snapshot content already exists with different content', 'RISK_MONITOR_CONFIG_SNAPSHOT_CONFLICT')
        }
        return
      }
      this.contents.set(configSnapshotId, clone(config))
    })
  }

  /**
   * Read snapshot content.
   * @param configSnapshotId - snapshot identifier.
   * @returns stored business configuration.
   */
  read(configSnapshotId: string): Promise<BusinessConfig> {
    return syncPromise(() => {
      const found = this.contents.get(configSnapshotId)
      if (found === undefined) throw new HarnessError('Config snapshot content not found', 'NOT_FOUND')
      return clone(found)
    })
  }
}
