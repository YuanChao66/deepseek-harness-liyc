/** Fixed configuration-snapshot binding for scheduled inspection cycles. */
import {
  computeIdempotencyKeyHash,
  inspectionCycleSchema,
  type InspectionCycle,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ConfigService } from './config-service.ts'
import type { ConfigStorePort, InspectionCycleInsertResult } from './config-store.ts'
import type { ClockPort, IdGeneratorPort } from './ports.ts'

/** Dependencies of the inspection-cycle binding service. */
export interface InspectionCycleBindingServiceDeps {
  /** Configuration service providing the active snapshot binding. */
  readonly configService: ConfigService
  /** Cycle store. */
  readonly store: ConfigStorePort
  /** Clock source. */
  readonly clock: ClockPort
  /** Identifier source. */
  readonly idGenerator: IdGeneratorPort
}

/** Input identifying one scheduled inspection window. */
export interface InspectionCycleWindowInput {
  /** Schedule identifier. */
  readonly scheduleId: string
  /** Inclusive window start. */
  readonly windowStart: string
  /** Exclusive window end. */
  readonly windowEnd: string
  /** Cycle trigger type; defaults to SCHEDULE. */
  readonly triggerType?: InspectionCycle['triggerType']
  /** Cycle creator; defaults to SCHEDULER. */
  readonly createdBy?: InspectionCycle['createdBy']
  /** Whether this cycle catches up a missed window. */
  readonly catchUp?: boolean
}

/**
 * Creates inspection cycles idempotently and fixes their configuration snapshot at creation.
 * The full scheduler is owned by C9; this service covers the binding and idempotency contract.
 */
export class InspectionCycleBindingService {
  private readonly configService: ConfigService
  private readonly store: ConfigStorePort
  private readonly clock: ClockPort
  private readonly idGenerator: IdGeneratorPort

  /**
   * Create a cycle binding service.
   * @param deps - binding service dependencies.
   */
  constructor(deps: InspectionCycleBindingServiceDeps) {
    this.configService = deps.configService
    this.store = deps.store
    this.clock = deps.clock
    this.idGenerator = deps.idGenerator
  }

  /**
   * Create a cycle for a schedule window, or return the existing cycle for the same idempotency key.
   * @param input - schedule window identity.
   * @returns stored cycle and whether this call created it.
   */
  async bindWindow(input: InspectionCycleWindowInput): Promise<InspectionCycleInsertResult> {
    const idempotencyKeyHash = computeIdempotencyKeyHash('inspection_cycle', {
      scheduleId: input.scheduleId,
      windowStart: input.windowStart,
      windowEnd: input.windowEnd,
    })
    const existing = await this.store.getInspectionCycleByIdempotencyKey(idempotencyKeyHash)
    if (existing !== null) return { cycle: existing, created: false }
    const binding = await this.configService.bindNewWork()
    const at = this.clock.now()
    const cycle = inspectionCycleSchema.parse({
      schemaVersion: '1.0',
      createdAt: at,
      updatedAt: at,
      piiLevel: 'NONE',
      auditRef: this.idGenerator.nextId('cycle'),
      cycleId: this.idGenerator.nextId('cycle'),
      scheduleId: input.scheduleId,
      windowStart: input.windowStart,
      windowEnd: input.windowEnd,
      triggerType: input.triggerType ?? 'SCHEDULE',
      status: 'PENDING',
      snapshotId: binding.snapshot.configSnapshotId,
      scheduleSnapshotHash: binding.snapshot.scheduleSnapshotHash,
      expectedComponents: [],
      taskIds: [],
      createdBy: input.createdBy ?? 'SCHEDULER',
      idempotencyKeyHash,
      catchUp: input.catchUp ?? false,
    })
    return this.store.createInspectionCycleIfAbsent(cycle)
  }
}
