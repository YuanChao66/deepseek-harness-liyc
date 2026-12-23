import { describe, expect, it } from 'vitest'
import {
  PROPOSAL_TYPES_BY_CATEGORY,
  isProposalTerminal,
  isProposalTypeInCategory,
  proposalCatalogAllows,
  proposalCatalogEntryFor,
  proposalCategoryOf,
  proposalNextOperations,
  sameProposalIntent,
} from '../src/index.ts'

describe('Proposal domain helpers', () => {
  it('maps every closed proposal type to exactly one category', () => {
    expect(proposalCategoryOf('ACCOUNT_LOCK')).toBe('ACCOUNT')
    expect(proposalCategoryOf('IP_BLOCK')).toBe('NETWORK')
    expect(proposalCategoryOf('RATE_LIMIT')).toBe('API')
    expect(proposalCategoryOf('SECURITY_INVESTIGATION')).toBe('INVESTIGATION')
    expect(proposalCategoryOf('NOTIFY')).toBe('GENERAL')
    for (const [category, types] of Object.entries(PROPOSAL_TYPES_BY_CATEGORY)) {
      for (const type of types) expect(proposalCategoryOf(type)).toBe(category)
    }
    expect(isProposalTypeInCategory('ACCOUNT', 'IP_BLOCK')).toBe(false)
    expect(isProposalTypeInCategory('ACCOUNT', 'ACCOUNT_REVIEW')).toBe(true)
  })

  it('derives allowed next operations from status without approval operations', () => {
    expect(proposalNextOperations('GENERATED')).toEqual(['SUBMIT', 'WITHDRAW', 'APPEND_VERSION'])
    expect(proposalNextOperations('SUBMITTED')).toEqual(['WITHDRAW', 'APPEND_VERSION'])
    expect(proposalNextOperations('WITHDRAWN')).toEqual([])
    expect(proposalNextOperations('EXPIRED')).toEqual([])
    expect(proposalNextOperations('SUPERSEDED')).toEqual([])
    expect(isProposalTerminal('GENERATED')).toBe(false)
    expect(isProposalTerminal('SUBMITTED')).toBe(false)
    expect(isProposalTerminal('WITHDRAWN')).toBe(true)
    expect(isProposalTerminal('EXPIRED')).toBe(true)
    expect(isProposalTerminal('SUPERSEDED')).toBe(true)
  })

  it('compares proposal intent by risk event, cycle, category, and proposal type', () => {
    const base = { riskEventId: 're-1', riskCycleId: 'rc-1', category: 'ACCOUNT' as const, proposalType: 'ACCOUNT_LOCK' as const }
    expect(sameProposalIntent(base, { ...base })).toBe(true)
    expect(sameProposalIntent(base, { ...base, proposalType: 'ACCOUNT_REVIEW' })).toBe(false)
    expect(sameProposalIntent(base, { ...base, riskCycleId: 'rc-2' })).toBe(false)
  })

  it('checks the catalog for allowed proposal types and targets', () => {
    const catalog = [{ category: 'ACCOUNT' as const, proposalTypes: ['ACCOUNT_REVIEW'] as const, allowedTargets: ['ACCOUNT'] }]
    const entry = proposalCatalogEntryFor(catalog, 'ACCOUNT')
    expect(entry).not.toBeNull()
    expect(proposalCatalogAllows(entry!, 'ACCOUNT_REVIEW', 'ACCOUNT')).toBe(true)
    expect(proposalCatalogAllows(entry!, 'ACCOUNT_REVIEW', 'SERVICE')).toBe(false)
    expect(proposalCatalogAllows(entry!, 'ACCOUNT_LOCK', 'ACCOUNT')).toBe(false)
    expect(proposalCatalogEntryFor(catalog, 'NETWORK')).toBeNull()
  })
})
