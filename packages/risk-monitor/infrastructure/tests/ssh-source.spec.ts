import { describe, expect, it } from 'vitest'
import { SshSourceClientError, type SshConnectionSpec } from '@deepseek-ai/dsh-risk-monitor-application'
import { Ssh2SourceClientFactory, parseSshCredentialValue, shellQuoteArgvToken, sshHostKeyFingerprint } from '../src/index.ts'

function expectCode(run: () => unknown, code: string): void {
  try {
    run()
  } catch (error) {
    expect(error).toBeInstanceOf(SshSourceClientError)
    expect((error as SshSourceClientError).code).toBe(code)
    return
  }
  throw new Error(`expected ${code}`)
}

describe('parseSshCredentialValue', () => {
  it('parses a JSON credential with password and user name', () => {
    expect(parseSshCredentialValue(JSON.stringify({ username: 'ops', password: 'p@ss:word' }))).toEqual({
      username: 'ops',
      password: 'p@ss:word',
      privateKey: undefined,
      passphrase: undefined,
    })
  })

  it('parses a JSON credential with private key and optional passphrase, falling back to the endpoint user name', () => {
    const material = parseSshCredentialValue(JSON.stringify({ privateKey: '-----BEGIN KEY-----', passphrase: 'phrase' }), 'monitor')
    expect(material.username).toBe('monitor')
    expect(material.password).toBeUndefined()
    expect(material.privateKey).toBe('-----BEGIN KEY-----')
    expect(material.passphrase).toBe('phrase')
  })

  it('parses username:password and bare password forms', () => {
    expect(parseSshCredentialValue('ops:secret')).toEqual({ username: 'ops', password: 'secret', privateKey: undefined, passphrase: undefined })
    expect(parseSshCredentialValue('ops:pa:ss')).toEqual({ username: 'ops', password: 'pa:ss', privateKey: undefined, passphrase: undefined })
    expect(parseSshCredentialValue('secret', 'monitor')).toEqual({ username: 'monitor', password: 'secret', privateKey: undefined, passphrase: undefined })
  })

  it('rejects malformed, empty, and incomplete credentials without echoing the value', () => {
    expectCode(() => parseSshCredentialValue(''), 'AUTHENTICATION_FAILED')
    expectCode(() => parseSshCredentialValue('{bad-json-secret'), 'AUTHENTICATION_FAILED')
    expectCode(() => parseSshCredentialValue('[]'), 'AUTHENTICATION_FAILED')
    expectCode(() => parseSshCredentialValue(JSON.stringify({ username: 'ops' })), 'AUTHENTICATION_FAILED')
    expectCode(() => parseSshCredentialValue(JSON.stringify({ password: 'secret-without-user' })), 'AUTHENTICATION_FAILED')
    expectCode(() => parseSshCredentialValue('secret-without-user'), 'AUTHENTICATION_FAILED')
    try {
      parseSshCredentialValue(JSON.stringify({ username: 'ops', password: 'top-secret-marker', extra: true }))
    } catch (error) {
      expect((error as Error).message).not.toContain('top-secret-marker')
    }
  })
})

describe('sshHostKeyFingerprint', () => {
  it('computes the unpadded OpenSSH SHA256 fingerprint of the raw key blob', () => {
    expect(sshHostKeyFingerprint(Buffer.from('host-key'))).toBe('SHA256:CfEOS9w3pHE4KlqjcQFwWyWMmyRvvPoehydyMhTxpzg')
    expect(sshHostKeyFingerprint(Buffer.from('host-key'))).not.toContain('=')
    expect(sshHostKeyFingerprint(Buffer.from('other-key'))).not.toBe(sshHostKeyFingerprint(Buffer.from('host-key')))
  })
})

describe('shellQuoteArgvToken', () => {
  it('single-quotes values so shell metacharacters remain data', () => {
    expect(shellQuoteArgvToken('java')).toBe("'java'")
    expect(shellQuoteArgvToken("a'b;id")).toBe("'a'\\''b;id'")
    expect(shellQuoteArgvToken('$(id)`id`|cat')).toBe("'$(id)`id`|cat'")
  })
})

function connectionSpec(overrides: Partial<SshConnectionSpec> = {}): SshConnectionSpec {
  return {
    endpointRef: 'endpoint-ref/ssh-app-1',
    host: '127.0.0.1',
    port: 22,
    username: 'risk-monitor',
    hostKeyFingerprints: ['SHA256:CfEOS9w3pHE4KlqjcQFwWyWMmyRvvPoehydyMhTxpzg'],
    credentialRef: 'RISK_MONITOR_SSH_RO',
    credentialValue: 'risk-monitor:secret',
    connectTimeoutMs: 1000,
    maxConcurrentConnections: 1,
    maxAttempts: 1,
    retryBackoffMs: 0,
    ...overrides,
  }
}

describe('Ssh2SourceClientFactory', () => {
  it('waits for a free concurrency slot and releases it on close', async () => {
    const factory = new Ssh2SourceClientFactory()
    const first = await factory.create(connectionSpec())
    let secondResolved = false
    const secondPromise = factory.create(connectionSpec()).then((client) => {
      secondResolved = true
      return client
    })
    await new Promise<void>((resolve) => { setTimeout(resolve, 20) })
    expect(secondResolved).toBe(false)
    await first.close()
    const second = await secondPromise
    expect(secondResolved).toBe(true)
    await second.close()
  })

  it('rejects invalid concurrency and missing pinned host keys without leaking a slot', async () => {
    const factory = new Ssh2SourceClientFactory()
    await expect(factory.create(connectionSpec({ maxConcurrentConnections: 0 }))).rejects.toMatchObject({ name: 'SshSourceClientError', code: 'CONCURRENCY_LIMIT' })
    await expect(factory.create(connectionSpec({ hostKeyFingerprints: [] }))).rejects.toMatchObject({ name: 'SshSourceClientError', code: 'HOST_KEY_MISMATCH' })
    await expect(factory.create(connectionSpec({ credentialValue: '{bad-json' }))).rejects.toMatchObject({ name: 'SshSourceClientError', code: 'AUTHENTICATION_FAILED' })
    const client = await factory.create(connectionSpec())
    await client.close()
  })

  it('rejects execution after close and treats close as idempotent', async () => {
    const factory = new Ssh2SourceClientFactory()
    const client = await factory.create(connectionSpec())
    await client.close()
    await client.close()
    await expect(client.execute({ commandTemplateId: 'tpl-java-metrics', templateVersion: '1', argv: ['cat', '/opt/risk-monitor/metrics/java.json'], timeoutMs: 100, maxBytes: 16 }))
      .rejects.toMatchObject({ name: 'SshSourceClientError', code: 'CONNECT_FAILED' })
  })
})
