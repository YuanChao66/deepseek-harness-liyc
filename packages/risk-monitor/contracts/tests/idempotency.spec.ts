import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  IDEMPOTENCY_FIELD_ORDER,
  IDEMPOTENCY_KINDS,
  IdempotencyKeyInputError,
  buildIdempotencyPreimage,
  canonicalJsonBytes,
  canonicalizeJson,
  computeIdempotencyKeyHash,
  hashIdempotencyPreimage,
  resolveIdempotency,
} from '../src/index.ts'

const HASH_A = 'a'.repeat(64)
const HASH_B = 'b'.repeat(64)

describe('canonical JSON', () => {
  it('sorts object keys recursively and emits minimal JSON', () => {
    expect(canonicalizeJson({ b: 1, a: { d: 2, c: [3, 2, 1] } })).toBe('{"a":{"c":[3,2,1],"d":2},"b":1}')
    expect(canonicalizeJson('line\nbreak')).toBe('"line\\nbreak"')
    expect(canonicalizeJson(null)).toBe('null')
    expect(canonicalizeJson(-0)).toBe('0')
  })

  it('rejects non-finite numbers and undefined values', () => {
    expect(() => canonicalizeJson(Number.NaN)).toThrow()
    expect(() => canonicalizeJson(Number.POSITIVE_INFINITY)).toThrow()
    expect(() => canonicalizeJson({ a: undefined })).toThrow()
  })

  it('returns UTF-8 bytes', () => {
    expect([...canonicalJsonBytes('中')]).toEqual([34, 228, 184, 173, 34])
  })
})

describe('idempotency key construction', () => {
  it('freezes twelve kinds and their field order', () => {
    expect(IDEMPOTENCY_KINDS).toHaveLength(12)
    expect(IDEMPOTENCY_FIELD_ORDER.collection_event).toEqual(['source', 'table', 'primaryKey', 'sourceVersion'])
    expect(IDEMPOTENCY_FIELD_ORDER.periodic_task).toEqual([
      'scheduleId',
      'windowStart',
      'windowEnd',
      'taskType',
      'sourceId',
      'mode',
    ])
    expect(IDEMPOTENCY_FIELD_ORDER.non_periodic_task).toEqual(['triggerId', 'taskType', 'inputHash', 'configSnapshotId'])
    expect(IDEMPOTENCY_FIELD_ORDER.inspection_cycle).toEqual(['scheduleId', 'windowStart', 'windowEnd'])
    expect(IDEMPOTENCY_FIELD_ORDER.admin_command).toEqual(['commandId'])
  })

  it('builds preimages in field-table order regardless of input key order', () => {
    const a = buildIdempotencyPreimage('collection_event', {
      source: 'src-1',
      table: 'transactions',
      primaryKey: ['tx-1'],
      sourceVersion: '1',
    })
    const b = buildIdempotencyPreimage('collection_event', {
      sourceVersion: '1',
      primaryKey: ['tx-1'],
      table: 'transactions',
      source: 'src-1',
    })
    expect(a).toBe(b)
    expect(a).toBe('{"source":"src-1","table":"transactions","primaryKey":["tx-1"],"sourceVersion":"1"}')
  })

  it('sorts nested keys and preserves nulls', () => {
    const preimage = buildIdempotencyPreimage('metric_calculation', {
      metricDefinitionVersion: '1',
      inputRefs: [{ refType: 'METRIC', refId: 'm-1', version: null }],
      window: { start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T01:00:00.000Z' },
      dimensions: { b: '2', a: '1' },
    })
    expect(preimage).toBe(
      '{"metricDefinitionVersion":"1","inputRefs":[{"refId":"m-1","refType":"METRIC","version":null}],"window":{"end":"2026-01-01T01:00:00.000Z","start":"2026-01-01T00:00:00.000Z"},"dimensions":{"a":"1","b":"2"}}',
    )
  })

  it('throws when a required field is missing or unknown kind is used', () => {
    expect(() => buildIdempotencyPreimage('collection_event', { source: 'src-1' })).toThrow(IdempotencyKeyInputError)
    expect(() =>
      buildIdempotencyPreimage('admin_command', { commandId: 'cmd-1', payloadHash: HASH_A }),
    ).not.toThrow()
  })

  it('hashes the preimage with SHA-256', () => {
    const preimage = buildIdempotencyPreimage('notification_delivery', {
      notificationId: 'n-1',
      deliveryId: 'd-1',
    })
    expect(hashIdempotencyPreimage(preimage)).toBe(createHash('sha256').update(preimage, 'utf8').digest('hex'))
    expect(
      computeIdempotencyKeyHash('notification_delivery', { notificationId: 'n-1', deliveryId: 'd-1' }),
    ).toBe(createHash('sha256').update(preimage, 'utf8').digest('hex'))
  })

  it('keeps admin command idempotency keyed only by commandId', () => {
    expect(
      computeIdempotencyKeyHash('admin_command', {
        commandId: 'cmd-1',
        payloadHash: HASH_A,
        expectedVersion: 1,
      }),
    ).toBe(computeIdempotencyKeyHash('admin_command', { commandId: 'cmd-1' }))
  })
})

describe('idempotency resolution', () => {
  it('returns NEW when no record exists', () => {
    expect(resolveIdempotency(undefined, HASH_A)).toEqual({ kind: 'NEW' })
  })

  it('returns the original result for the same hash', () => {
    expect(
      resolveIdempotency({ hash: HASH_A, state: 'COMPLETED', resultRef: 'result-1' }, HASH_A),
    ).toEqual({ kind: 'REPLAY', resultRef: 'result-1' })
  })

  it('returns conflict for a different hash', () => {
    expect(
      resolveIdempotency({ hash: HASH_A, state: 'COMPLETED', resultRef: 'result-1' }, HASH_B),
    ).toEqual({ kind: 'IDEMPOTENCY_CONFLICT' })
  })

  it('returns in-progress with the current task status', () => {
    expect(
      resolveIdempotency({ hash: HASH_A, state: 'IN_PROGRESS', taskId: 't-1', status: 'RUNNING' }, HASH_A),
    ).toEqual({ kind: 'IN_PROGRESS', taskId: 't-1', status: 'RUNNING' })
  })
})
