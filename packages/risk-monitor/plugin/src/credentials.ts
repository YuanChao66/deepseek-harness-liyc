/** Adapter from the optional DSH credentials service to the risk-monitor credential port. */
import type { Context } from '@deepseek-ai/cordis'
import { credentialRef } from '@deepseek-ai/dsh-credentials'
import type {
  CredentialDescription,
  CredentialProviderResolver,
} from '@deepseek-ai/dsh-risk-monitor-application'

/**
 * Build a resolver that reads `ctx.get('credentials')` on each operation, so the
 * optional service is observed without declaring it as a required injection.
 * @param ctx - plugin context providing the optional credentials service.
 * @returns a resolver returning null when no credentials service is installed.
 */
export function createCredentialProviderResolver(ctx: Context): CredentialProviderResolver {
  return () => {
    const provider = ctx.get('credentials')
    if (provider === undefined) return null
    return {
      async resolve(ref: string) {
        const resolved = await provider.resolve(credentialRef(ref))
        return resolved === undefined ? undefined : { value: resolved.value, source: resolved.source }
      },
      async describe(ref: string) {
        const info = await provider.describe(credentialRef(ref))
        const description: CredentialDescription = {
          configured: info.configured,
          writable: info.writable,
          ...(info.source === undefined ? {} : { source: info.source }),
          ...(info.masked === undefined ? {} : { masked: info.masked }),
        }
        return description
      },
    }
  }
}
