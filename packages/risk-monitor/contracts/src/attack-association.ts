/**
 * Attack-event association command inputs: manual link creation and link
 * invalidation. Both carry the operator and a non-empty reason for audit.
 */
import { idSchema } from '@deepseek-ai/dsh-risk-monitor-domain'
import { z } from 'zod'

/** Input for manually linking a risk event to an attack event. */
export const linkAttackEventInputSchema = z.strictObject({
  attackEventId: idSchema,
  riskEventId: idSchema,
  basis: z.string().min(1),
  confidence: z.number().min(0).max(1),
  operator: idSchema,
  reason: z.string().min(1),
})
/** Manual attack-event link request. */
export type LinkAttackEventInput = z.infer<typeof linkAttackEventInputSchema>

/** Input for invalidating an existing attack-event link. */
export const invalidateAttackEventLinkInputSchema = z.strictObject({
  linkId: idSchema,
  operator: idSchema,
  reason: z.string().min(1),
})
/** Attack-event link invalidation request. */
export type InvalidateAttackEventLinkInput = z.infer<typeof invalidateAttackEventLinkInputSchema>
