import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { load } from 'js-yaml'
import {
  attackAssociationConfigSchema,
  businessConfigSchema,
  invalidateAttackEventLinkInputSchema,
  linkAttackEventInputSchema,
} from '../src/index.ts'

describe('attack association config', () => {
  it('accepts the sample attackAssociation block', () => {
    const raw = load(readFileSync(new URL('../config/samples/business-config.yaml', import.meta.url), 'utf8')) as {
      attackAssociation?: unknown
    }
    expect(raw.attackAssociation).toEqual({
      attackType: 'BRUTE_FORCE',
      basis: 'shared-source-ip',
      confidence: 0.8,
      window: '5m',
    })
    const config = businessConfigSchema.parse(raw)
    expect(config.attackAssociation?.window).toBe('5m')
  })

  it('allows attackAssociation to be omitted', () => {
    const raw = load(readFileSync(new URL('../config/samples/business-config.yaml', import.meta.url), 'utf8')) as Record<string, unknown>
    delete raw.attackAssociation
    expect(businessConfigSchema.parse(raw).attackAssociation).toBeUndefined()
  })

  it('rejects invalid confidence, window, and extra fields', () => {
    const valid = { attackType: 'BRUTE_FORCE', basis: 'shared-source-ip', confidence: 0.8, window: '5m' }
    expect(attackAssociationConfigSchema.safeParse(valid).success).toBe(true)
    expect(attackAssociationConfigSchema.safeParse({ ...valid, confidence: 1.5 }).success).toBe(false)
    expect(attackAssociationConfigSchema.safeParse({ ...valid, confidence: -0.1 }).success).toBe(false)
    expect(attackAssociationConfigSchema.safeParse({ ...valid, window: '5 minutes' }).success).toBe(false)
    expect(attackAssociationConfigSchema.safeParse({ ...valid, basis: '' }).success).toBe(false)
    expect(attackAssociationConfigSchema.safeParse({ ...valid, extra: true }).success).toBe(false)
  })
})

describe('attack association command inputs', () => {
  const linkInput = {
    attackEventId: 'ae-1',
    riskEventId: 're-1',
    basis: 'same-device',
    confidence: 0.9,
    operator: 'admin-1',
    reason: 'confirmed by analyst',
  }

  it('accepts a valid manual link request', () => {
    expect(linkAttackEventInputSchema.parse(linkInput)).toEqual(linkInput)
  })

  it('rejects extra fields, empty basis, and out-of-range confidence', () => {
    expect(linkAttackEventInputSchema.safeParse({ ...linkInput, extra: 1 }).success).toBe(false)
    expect(linkAttackEventInputSchema.safeParse({ ...linkInput, basis: '' }).success).toBe(false)
    expect(linkAttackEventInputSchema.safeParse({ ...linkInput, confidence: 1.1 }).success).toBe(false)
    expect(linkAttackEventInputSchema.safeParse({ ...linkInput, reason: '' }).success).toBe(false)
    expect(linkAttackEventInputSchema.safeParse({ ...linkInput, source: 'MANUAL' }).success).toBe(false)
  })

  it('accepts a valid invalidation request and rejects extra fields', () => {
    const invalidate = { linkId: 'ael-1', operator: 'admin-1', reason: 'false positive' }
    expect(invalidateAttackEventLinkInputSchema.parse(invalidate)).toEqual(invalidate)
    expect(invalidateAttackEventLinkInputSchema.safeParse({ ...invalidate, extra: true }).success).toBe(false)
    expect(invalidateAttackEventLinkInputSchema.safeParse({ ...invalidate, reason: '' }).success).toBe(false)
  })
})
