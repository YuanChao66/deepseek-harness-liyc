import { afterEach, describe, expect, it } from 'vitest'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { businessConfigSchema, type BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { PiiVaultAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { makeTestBusinessConfig } from '@deepseek-ai/dsh-risk-monitor-testkit'

const dirs: string[] = []

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-pii-'))
  dirs.push(dir)
  return dir
}

function configWithClasses(): BusinessConfig {
  const base = makeTestBusinessConfig()
  return businessConfigSchema.parse({
    ...base,
    pii: {
      classes: [
        ...base.pii.classes,
        { piiClass: 'CONTACT', fields: ['email', 'phone'], redaction: 'MASK', retentionDays: 90 },
        { piiClass: 'SOURCE_IP', fields: ['sourceIp'], redaction: 'HASH', retentionDays: null },
      ],
    },
  })
}

afterEach(async () => {
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true })
})

describe('PiiVaultAdapter', () => {
  it('tokenizes with an opaque token, resolves it, and removes the encrypted vault entry on deletion', async () => {
    const dataDir = await tempDir()
    const clock = { now: () => '2026-01-01T00:00:00.000Z' }
    const adapter = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock })
    const token = adapter.tokenize('customer-12345', 'CUSTOMER_ID')
    expect(token).toMatch(/^pii_[0-9a-f]{32}$/u)
    expect(token).not.toContain('customer-12345')
    expect(adapter.resolveToken(token)).toBe('customer-12345')
    const file = join(dataDir, 'pii-vault', `${token}.json`)
    expect(existsSync(file)).toBe(true)
    const raw = await readFile(file, 'utf8')
    expect(raw).not.toContain('customer-12345')
    expect(raw).toContain('"ciphertext"')
    expect(adapter.deleteToken(token)).toBe(true)
    expect(existsSync(file)).toBe(false)
    expect(adapter.resolveToken(token)).toBeNull()
    expect(adapter.deleteToken(token)).toBe(false)
  })

  it('resolves tokens created by a previous adapter instance using the persisted key', async () => {
    const dataDir = await tempDir()
    const clock = { now: () => '2026-01-01T00:00:00.000Z' }
    const first = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock })
    const token = first.tokenize('customer-99999', 'CUSTOMER_ID')
    const second = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock })
    expect(second.resolveToken(token)).toBe('customer-99999')
    expect(second.tokenize('customer-99999', 'CUSTOMER_ID')).toBe(token)
  })

  it('produces deterministic salted hashes, masks display values, and never returns plaintext', async () => {
    const dataDir = await tempDir()
    const adapter = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock: { now: () => '2026-01-01T00:00:00.000Z' } })
    const first = adapter.hash('10.0.0.1', 'SOURCE_IP')
    expect(first).toMatch(/^h_[0-9a-f]{32}$/u)
    expect(adapter.hash('10.0.0.1', 'SOURCE_IP')).toBe(first)
    expect(adapter.hash('10.0.0.2', 'SOURCE_IP')).not.toBe(first)
    expect(adapter.hash('10.0.0.1', 'OTHER')).not.toBe(first)
    expect(adapter.mask('alice@example.com')).toBe('al***om')
    expect(adapter.mask('abcd')).toBe('***')
  })

  it('redacts configured PII fields and credential patterns in structured values and free text', async () => {
    const dataDir = await tempDir()
    const adapter = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock: { now: () => '2026-01-01T00:00:00.000Z' } })
    const redacted = adapter.redactValue({
      customerId: 'customer-12345',
      email: 'alice@example.com',
      phone: '13800138000',
      sourceIp: '10.0.0.1',
      password: 'super-secret',
      nested: { apiKey: 'sk-abcdefghijk', note: 'contact alice@example.com or 13800138000' },
    }) as Record<string, unknown>
    expect(redacted.customerId).toMatch(/^pii_[0-9a-f]{32}$/u)
    expect(redacted.email).toBe('al***om')
    expect(redacted.phone).toBe('13***00')
    expect(redacted.sourceIp).toMatch(/^h_[0-9a-f]{32}$/u)
    expect(redacted.password).toBe('[REDACTED]')
    const nested = redacted.nested as Record<string, unknown>
    expect(nested.apiKey).toBe('[REDACTED]')
    expect(nested.note).toBe('contact [REDACTED] or [REDACTED]')
    expect(adapter.redactText('Authorization: Bearer abcdefgh12345678')).not.toContain('abcdefgh12345678')
    expect(adapter.redactText('password=hunter2')).not.toContain('hunter2')
    expect(adapter.redactText('key sk-abcdefghijk')).toBe('key [REDACTED]')
    expect(() => { adapter.assertSafe(redacted, 'test') }).not.toThrow()
  })

  it('redacts access tokens, refresh tokens, secret keys, and client secrets in fields and free text', async () => {
    const dataDir = await tempDir()
    const adapter = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock: { now: () => '2026-01-01T00:00:00.000Z' } })
    const probe = {
      access_token: 'SECRET_ACCESS_TOKEN',
      refresh_token: 'SECRET_REFRESH_TOKEN',
      token: 'SECRET_TOKEN',
      secret_key: 'SECRET_KEY',
      client_secret: 'SECRET_CLIENT',
      'access-token': 'SECRET_HYPHEN_ACCESS',
      'client-secret': 'SECRET_HYPHEN_CLIENT',
      note: 'token=SECRET_TOKEN client_secret=SECRET_CLIENT secret_key=SECRET_KEY cookie=SECRET_COOKIE',
    }
    const redacted = adapter.redactValue(probe) as Record<string, unknown>
    for (const key of ['access_token', 'refresh_token', 'token', 'secret_key', 'client_secret', 'access-token', 'client-secret']) {
      expect(redacted[key]).toBe('[REDACTED]')
    }
    const note = String(redacted.note)
    for (const secret of ['SECRET_TOKEN', 'SECRET_CLIENT', 'SECRET_KEY', 'SECRET_COOKIE']) {
      expect(note).not.toContain(secret)
    }
    expect(() => { adapter.assertSafe(probe, 'log') }).toThrow(/Plaintext credential field/u)
    expect(() => { adapter.assertSafe({ note: 'token=SECRET_TOKEN' }, 'log') }).toThrow(/Plaintext PII or credential pattern/u)
    expect(() => { adapter.assertSafe({ sourceIp: 12345 }, 'log') }).toThrow(/Plaintext PII field/u)
    expect(() => { adapter.assertSafe({ email: 'ab***cd' }, 'log') }).not.toThrow()
    expect(() => { adapter.assertSafe({ email: '***not-a-mask' }, 'log') }).toThrow(/Plaintext PII field/u)
    expect(() => { adapter.assertSafe({ email: '****' }, 'log') }).toThrow(/Plaintext PII field/u)
    expect(() => { adapter.assertSafe({ email: 'a***' }, 'log') }).toThrow(/Plaintext PII field/u)
  })

  it('rejects plaintext credentials and configured PII when asserting safety', async () => {
    const dataDir = await tempDir()
    const adapter = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock: { now: () => '2026-01-01T00:00:00.000Z' } })
    expect(() => { adapter.assertSafe({ password: 'secret' }, 'log') }).toThrow(/Plaintext credential field/u)
    expect(() => { adapter.assertSafe({ customerId: 'customer-1' }, 'evidence') }).toThrow(/Plaintext PII field/u)
    expect(() => { adapter.assertSafe({ note: 'mail alice@example.com' }, 'report') }).toThrow(/Plaintext PII or credential pattern/u)
    expect(() => { adapter.assertSafe('Bearer abcdefgh12345678', 'tool output') }).toThrow(/Plaintext PII or credential pattern/u)
  })

  it('expires tokens by retention days and purges expired vault entries', async () => {
    const dataDir = await tempDir()
    let now = '2026-01-01T00:00:00.000Z'
    const adapter = new PiiVaultAdapter({ dataDir: () => dataDir, config: () => configWithClasses(), clock: { now: () => now } })
    const expiring = adapter.tokenize('customer-12345', 'CUSTOMER_ID')
    const permanent = adapter.tokenize('10.0.0.1', 'SOURCE_IP')
    now = '2026-07-01T00:00:00.000Z'
    expect(adapter.resolveToken(expiring)).toBeNull()
    expect(existsSync(join(dataDir, 'pii-vault', `${expiring}.json`))).toBe(true)
    expect(adapter.listExpiredTokens(now)).toEqual([expiring])
    expect(adapter.deleteToken(expiring)).toBe(true)
    expect(existsSync(join(dataDir, 'pii-vault', `${expiring}.json`))).toBe(false)
    expect(adapter.resolveToken(permanent)).toBe('10.0.0.1')
    const refreshed = adapter.tokenize('customer-12345', 'CUSTOMER_ID')
    expect(refreshed).toBe(expiring)
    expect(adapter.resolveToken(refreshed)).toBe('customer-12345')
    const second = adapter.tokenize('customer-55555', 'CUSTOMER_ID')
    now = '2027-01-01T00:00:00.000Z'
    expect(adapter.listExpiredTokens(now)).toEqual([refreshed, second].sort())
    expect(adapter.deleteToken(refreshed)).toBe(true)
    expect(adapter.deleteToken(second)).toBe(true)
    expect(adapter.resolveToken(second)).toBeNull()
    expect(adapter.listExpiredTokens(now)).toEqual([])
  })
})
