import { describe, expect, it } from 'vitest'
import {
  activeAttackEventLinks,
  deriveLinkedAttackEventState,
  isActiveAttackEventLink,
  linkedRiskEventIds,
  selectAttackAssociationCandidate,
  type AttackEvent,
  type AttackEventLink,
} from '../src/index.ts'

const T0 = '2026-01-01T00:00:00.000Z'
const T1 = '2026-01-01T00:05:00.000Z'
const T2 = '2026-01-01T00:10:00.000Z'

function link(overrides: Partial<AttackEventLink> = {}): AttackEventLink {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    linkId: 'link-1',
    attackEventId: 'attack-1',
    riskEventId: 're-1',
    basis: 'shared-source-ip',
    confidence: 0.8,
    validFrom: T0,
    validTo: null,
    source: 'AUTO',
    invalidated: false,
    ...overrides,
  }
}

function attackEvent(overrides: Partial<AttackEvent> = {}): AttackEvent {
  return {
    schemaVersion: '1.0',
    createdAt: T0,
    updatedAt: T0,
    piiLevel: 'NONE',
    auditRef: 'audit-1',
    attackEventId: 'attack-1',
    attackType: 'BRUTE_FORCE',
    riskEventIds: ['re-1'],
    firstSeenAt: T0,
    lastSeenAt: T0,
    severity: 'HIGH',
    evidenceRefs: [],
    status: 'ACTIVE',
    closedAt: null,
    ...overrides,
  }
}

describe('AttackEventLink activity', () => {
  it('treats only non-invalidated links as active', () => {
    const active = link({ linkId: 'l1' })
    const invalid = link({ linkId: 'l2', riskEventId: 're-2', invalidated: true })
    expect(isActiveAttackEventLink(active)).toBe(true)
    expect(isActiveAttackEventLink(invalid)).toBe(false)
    expect(activeAttackEventLinks([active, invalid]).map(item => item.linkId)).toEqual(['l1'])
  })

  it('collects unique active risk event ids in link order', () => {
    const links = [
      link({ linkId: 'l1', riskEventId: 're-1' }),
      link({ linkId: 'l2', riskEventId: 're-2', source: 'MANUAL' }),
      link({ linkId: 'l3', riskEventId: 're-1' }),
      link({ linkId: 'l4', riskEventId: 're-3', invalidated: true }),
    ]
    expect(linkedRiskEventIds(links)).toEqual(['re-1', 're-2'])
  })
})

describe('deriveLinkedAttackEventState', () => {
  it('returns null severity and UNKNOWN status for empty or invalidated links', () => {
    expect(deriveLinkedAttackEventState([], [], [])).toEqual({ riskEventIds: [], severity: null, status: 'UNKNOWN', closedAt: null })
    const invalidated = [link({ invalidated: true })]
    expect(deriveLinkedAttackEventState(invalidated, [{ riskEventId: 're-1', currentSeverity: 'HIGH' }], [])).toEqual({
      riskEventIds: [],
      severity: null,
      status: 'UNKNOWN',
      closedAt: null,
    })
  })

  it('takes the maximum severity across linked risk events', () => {
    const links = [link({ linkId: 'l1', riskEventId: 're-1' }), link({ linkId: 'l2', riskEventId: 're-2' })]
    const state = deriveLinkedAttackEventState(
      links,
      [
        { riskEventId: 're-1', currentSeverity: 'LOW' },
        { riskEventId: 're-2', currentSeverity: 'CRITICAL' },
      ],
      [
        { riskEventId: 're-1', status: 'TRIGGERED' },
        { riskEventId: 're-2', status: 'ONGOING' },
      ],
    )
    expect(state.severity).toBe('CRITICAL')
    expect(state.status).toBe('ACTIVE')
    expect(state.closedAt).toBeNull()
  })

  it('derives ACTIVE while any linked cycle is PENDING, NORMAL, TRIGGERED, or ONGOING', () => {
    for (const status of ['PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING'] as const) {
      const state = deriveLinkedAttackEventState(
        [link()],
        [{ riskEventId: 're-1', currentSeverity: 'MEDIUM' }],
        [{ riskEventId: 're-1', status }],
      )
      expect(state.status).toBe('ACTIVE')
      expect(state.closedAt).toBeNull()
    }
  })

  it('derives RESOLVED and closedAt only when every linked cycle is RECOVERED', () => {
    const links = [link({ linkId: 'l1', riskEventId: 're-1' }), link({ linkId: 'l2', riskEventId: 're-2' })]
    const resolved = deriveLinkedAttackEventState(
      links,
      [{ riskEventId: 're-1', currentSeverity: null }, { riskEventId: 're-2', currentSeverity: null }],
      [
        { riskEventId: 're-1', status: 'RECOVERED', closedAt: T1 },
        { riskEventId: 're-2', status: 'RECOVERED', closedAt: T2 },
      ],
    )
    expect(resolved.status).toBe('RESOLVED')
    expect(resolved.severity).toBeNull()
    expect(resolved.closedAt).toBe(T2)
    const partiallyRecovered = deriveLinkedAttackEventState(
      links,
      [{ riskEventId: 're-1', currentSeverity: null }, { riskEventId: 're-2', currentSeverity: 'HIGH' }],
      [
        { riskEventId: 're-1', status: 'RECOVERED', closedAt: T1 },
        { riskEventId: 're-2', status: 'TRIGGERED' },
      ],
    )
    expect(partiallyRecovered.status).toBe('ACTIVE')
    expect(partiallyRecovered.closedAt).toBeNull()
  })

  it('derives UNKNOWN when linked risk event or cycle data is insufficient', () => {
    const missingEvent = deriveLinkedAttackEventState([link()], [], [{ riskEventId: 're-1', status: 'RECOVERED' }])
    expect(missingEvent.status).toBe('UNKNOWN')
    const missingCycle = deriveLinkedAttackEventState([link()], [{ riskEventId: 're-1', currentSeverity: 'HIGH' }], [])
    expect(missingCycle.status).toBe('UNKNOWN')
    expect(missingCycle.severity).toBe('HIGH')
    const unknownCycle = deriveLinkedAttackEventState(
      [link()],
      [{ riskEventId: 're-1', currentSeverity: 'HIGH' }],
      [{ riskEventId: 're-1', status: 'UNKNOWN' }],
    )
    expect(unknownCycle.status).toBe('UNKNOWN')
  })

  it('ignores invalidated links when deriving state', () => {
    const links = [
      link({ linkId: 'l1', riskEventId: 're-1' }),
      link({ linkId: 'l2', riskEventId: 're-2', invalidated: true }),
    ]
    const state = deriveLinkedAttackEventState(
      links,
      [{ riskEventId: 're-1', currentSeverity: 'LOW' }, { riskEventId: 're-2', currentSeverity: 'CRITICAL' }],
      [{ riskEventId: 're-1', status: 'TRIGGERED' }, { riskEventId: 're-2', status: 'TRIGGERED' }],
    )
    expect(state.riskEventIds).toEqual(['re-1'])
    expect(state.severity).toBe('LOW')
  })
})

describe('selectAttackAssociationCandidate', () => {
  it('selects the most recently seen open attack event of the same type within the window', () => {
    const older = attackEvent({ attackEventId: 'ae-1', lastSeenAt: T0 })
    const newer = attackEvent({ attackEventId: 'ae-2', lastSeenAt: T1 })
    const otherType = attackEvent({ attackEventId: 'ae-3', attackType: 'CREDENTIAL_STUFFING', lastSeenAt: T2 })
    const resolved = attackEvent({ attackEventId: 'ae-4', lastSeenAt: T2, status: 'RESOLVED' })
    const selected = selectAttackAssociationCandidate([older, newer, otherType, resolved], 'BRUTE_FORCE', T2, 5 * 60_000)
    expect(selected?.attackEventId).toBe('ae-2')
  })

  it('returns null when the last seen time is outside the window or type differs', () => {
    const event = attackEvent({ lastSeenAt: T0 })
    expect(selectAttackAssociationCandidate([event], 'BRUTE_FORCE', T2, 5 * 60_000)).toBeNull()
    expect(selectAttackAssociationCandidate([event], 'CREDENTIAL_STUFFING', T0, 5 * 60_000)).toBeNull()
    expect(selectAttackAssociationCandidate([], 'BRUTE_FORCE', T0, 5 * 60_000)).toBeNull()
  })

  it('reuses an UNKNOWN attack event within the window', () => {
    const event = attackEvent({ status: 'UNKNOWN', lastSeenAt: T0 })
    expect(selectAttackAssociationCandidate([event], 'BRUTE_FORCE', T1, 5 * 60_000)?.attackEventId).toBe('attack-1')
  })

  it('reuses an attack event already linked to the risk event even when resolved or outside the window', () => {
    const resolved = attackEvent({ attackEventId: 'ae-linked', status: 'RESOLVED', lastSeenAt: T0 })
    const fresh = attackEvent({ attackEventId: 'ae-fresh', status: 'ACTIVE', lastSeenAt: T2 })
    const selected = selectAttackAssociationCandidate(
      [resolved, fresh],
      'BRUTE_FORCE',
      T2,
      5 * 60_000,
      ['ae-linked'],
    )
    expect(selected?.attackEventId).toBe('ae-linked')
  })

  it('does not reuse a linked attack event of another attack type', () => {
    const linked = attackEvent({ attackEventId: 'ae-linked', attackType: 'CREDENTIAL_STUFFING', lastSeenAt: T0 })
    expect(selectAttackAssociationCandidate([linked], 'BRUTE_FORCE', T0, 5 * 60_000, ['ae-linked'])).toBeNull()
  })
})
