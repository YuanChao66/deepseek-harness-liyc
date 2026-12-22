/** File-backed PII vault and redactor with salted hashing, masking, and tokenization. */
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { HarnessError, errorMessage } from '@deepseek-ai/dsh-error'
import type { BusinessConfig } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { ClockPort, PiiFieldPolicy, PiiRedactionMode, PiiVaultPort } from '@deepseek-ai/dsh-risk-monitor-application'

const SECRET_KEY_NAMES = [
  'password', 'passwd', 'secret', 'clientsecret', 'client_secret', 'secretkey', 'secret_key',
  'apikey', 'api_key', 'api-key', 'xapikey', 'x_api_key', 'x-api-key', 'accesskey', 'access_key',
  'privatekey', 'private_key', 'signingkey', 'signing_key', 'authorization', 'bearer',
  'cookie', 'set_cookie', 'set-cookie', 'session', 'sessionid', 'session_id', 'session-id', 'sessiontoken', 'session_token',
  'client-secret', 'secret-key',
  'token', 'accesstoken', 'access_token', 'access-token', 'refreshtoken', 'refresh_token', 'refresh-token', 'idtoken', 'id_token', 'id-token',
  'credential', 'credentials',
]
const SECRET_KEY_PATTERN = new RegExp(`^(?:${SECRET_KEY_NAMES.join('|')})$`, 'i')
const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
const BEARER_PATTERN = /\b(?:Bearer|Basic)\s+[a-z0-9._~+/=-]{8,}\b/gi
const API_KEY_PATTERN = /\bsk-[A-Za-z0-9_-]{8,}\b/g
const SECRET_ASSIGNMENT_PATTERN = new RegExp(
  '\\b(password|passwd|secret|api[_-]?key|x-api-key|access[_-]?token|refresh[_-]?token|id[_-]?token|token'
  + '|client[_-]?secret|secret[_-]?key|private[_-]?key|signing[_-]?key|authorization|cookie|session[_-]?token)'
  + '\\s*[:=]\\s*[^\\s,;]+',
  'gi',
)
const PHONE_PATTERN = /\b1[3-9]\d{9}\b/g
const REDACTED_VALUE = '[REDACTED]'
const REDACTED_TEXT = '[REDACTED]'

/** Options for the file-backed PII vault adapter. */
export interface PiiVaultAdapterOptions {
  /** Data directory containing the vault key and token files. */
  readonly dataDir: () => string
  /** Current active business configuration providing PII field policies. */
  readonly config: () => BusinessConfig | null
  /** Clock source used for token expiry. */
  readonly clock: ClockPort
}

interface VaultFile {
  readonly schemaVersion: number
  readonly token: string
  readonly piiClass: string
  readonly iv: string
  readonly authTag: string
  readonly ciphertext: string
  readonly createdAt: string
  readonly expiresAt: string | null
}

interface RedactionPolicy {
  readonly piiClass: string
  readonly redaction: PiiRedactionMode
  readonly retentionDays: number | null
}

/** Read an error message without throwing. */
function safeError(error: unknown): string {
  return errorMessage(error)
}

/** Check whether a value already looks like a vault token, salted hash, or mask. */
function isProtectedValue(value: string): boolean {
  return /^pii_[0-9a-f]{32}$/.test(value)
    || /^h_[0-9a-f]{32}$/.test(value)
    || /^(?:\*\*\*|[^\r\n]{2}\*\*\*[^\r\n]{2})$/.test(value)
    || value === REDACTED_VALUE
}

/**
 * File-backed PII vault implementing salted hashing, masking, tokenization,
 * expiry deletion, and recursive redaction of configured PII fields and credentials.
 */
export class PiiVaultAdapter implements PiiVaultPort {
  private readonly options: PiiVaultAdapterOptions
  private cachedKey: Buffer | null = null
  private cachedDataDir: string | null = null

  /**
   * Create a file-backed PII vault adapter.
   * @param options - vault dependencies and storage location.
   */
  constructor(options: PiiVaultAdapterOptions) {
    this.options = options
  }

  /** @param field - field name. @returns configured policy or null. */
  policyFor(field: string): PiiFieldPolicy | null {
    const config = this.options.config()
    if (config === null) return null
    for (const entry of config.pii.classes) {
      if (entry.fields.some(candidate => candidate.toLowerCase() === field.toLowerCase())) {
        return { piiClass: entry.piiClass, redaction: entry.redaction, retentionDays: entry.retentionDays }
      }
    }
    return null
  }

  /** @param value - structured value. @returns redacted copy. */
  redactValue(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(item => this.redactValue(item))
    if (value !== null && typeof value === 'object') {
      const output: Record<string, unknown> = {}
      for (const [key, entry] of Object.entries(value)) {
        if (SECRET_KEY_PATTERN.test(key)) {
          output[key] = REDACTED_VALUE
          continue
        }
        const policy = this.policyFor(key)
        if (policy !== null && policy.redaction !== 'NONE') {
          output[key] = this.protect(entry, policy)
          continue
        }
        output[key] = this.redactValue(entry)
      }
      return output
    }
    if (typeof value === 'string') return this.redactText(value)
    return value
  }

  /** @param text - free text. @returns text with PII and credential patterns redacted. */
  redactText(text: string): string {
    return text
      .replace(EMAIL_PATTERN, REDACTED_TEXT)
      .replace(BEARER_PATTERN, REDACTED_TEXT)
      .replace(API_KEY_PATTERN, REDACTED_TEXT)
      .replace(SECRET_ASSIGNMENT_PATTERN, `$1=${REDACTED_VALUE}`)
      .replace(PHONE_PATTERN, REDACTED_TEXT)
  }

  /** @param value - sensitive value. @returns masked display value. */
  mask(value: string): string {
    if (value.length <= 4) return '***'
    return `${value.slice(0, 2)}***${value.slice(-2)}`
  }

  /** @param value - sensitive value. @param piiClass - optional class context. @returns salted one-way hash. */
  hash(value: string, piiClass = 'DEFAULT'): string {
    const digest = createHmac('sha256', this.key()).update(`hash:${piiClass}:${value}`, 'utf8').digest('hex')
    return `h_${digest.slice(0, 32)}`
  }

  /** @param value - sensitive value. @param piiClass - PII class controlling retention. @returns opaque token. */
  tokenize(value: string, piiClass: string): string {
    const digest = createHmac('sha256', this.key()).update(`token:${piiClass}:${value}`, 'utf8').digest('hex')
    const token = `pii_${digest.slice(0, 32)}`
    const directory = this.vaultDir()
    const path = join(directory, `${token}.json`)
    const now = this.options.clock.now()
    if (existsSync(path)) {
      let existing: VaultFile
      try {
        existing = JSON.parse(readFileSync(path, 'utf8')) as VaultFile
      } catch (error) {
        throw new HarnessError(`Failed to read PII vault entry: ${safeError(error)}`, 'RISK_MONITOR_PII_VAULT_ERROR')
      }
      if (existing.expiresAt === null || existing.expiresAt > now) return token
      rmSync(path, { force: true })
    }
    const policy = this.policyForClass(piiClass)
    const retentionDays = policy?.retentionDays ?? null
    const expiresAt = retentionDays === null ? null : new Date(Date.parse(now) + retentionDays * 86_400_000).toISOString()
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', this.encryptionKey(), iv)
    const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
    const authTag = cipher.getAuthTag()
    const entry: VaultFile = {
      schemaVersion: 1,
      token,
      piiClass,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      createdAt: now,
      expiresAt,
    }
    mkdirSync(directory, { recursive: true, mode: 0o700 })
    writeFileSync(path, JSON.stringify(entry), { encoding: 'utf8', mode: 0o600 })
    return token
  }

  /** @param token - opaque token. @returns plaintext value, or null when unknown or expired. */
  resolveToken(token: string): string | null {
    if (!/^pii_[0-9a-f]{16,}$/.test(token)) return null
    const path = join(this.vaultDir(), `${token}.json`)
    if (!existsSync(path)) return null
    try {
      const entry = JSON.parse(readFileSync(path, 'utf8')) as VaultFile
      if (entry.expiresAt !== null && entry.expiresAt <= this.options.clock.now()) {
        return null
      }
      const decipher = createDecipheriv('aes-256-gcm', this.encryptionKey(), Buffer.from(entry.iv, 'base64'))
      decipher.setAuthTag(Buffer.from(entry.authTag, 'base64'))
      return Buffer.concat([decipher.update(Buffer.from(entry.ciphertext, 'base64')), decipher.final()]).toString('utf8')
    } catch (error) {
      throw new HarnessError(`Failed to read PII vault entry: ${safeError(error)}`, 'RISK_MONITOR_PII_VAULT_ERROR')
    }
  }

  /** @param token - opaque token. @returns true when an entry was removed. */
  deleteToken(token: string): boolean {
    if (!/^pii_[0-9a-f]{16,}$/.test(token)) return false
    const path = join(this.vaultDir(), `${token}.json`)
    if (!existsSync(path)) return false
    rmSync(path, { force: true })
    return true
  }

  /** @param now - UTC ISO-8601 instant. @returns tokens expired at or before the instant, sorted. */
  listExpiredTokens(now: string): string[] {
    const directory = this.vaultDir()
    if (!existsSync(directory)) return []
    const expired: string[] = []
    for (const name of readdirSync(directory)) {
      if (!name.endsWith('.json')) continue
      const path = join(directory, name)
      try {
        const entry = JSON.parse(readFileSync(path, 'utf8')) as VaultFile
        if (entry.expiresAt !== null && entry.expiresAt <= now) {
          expired.push(entry.token)
        }
      } catch (error) {
        throw new HarnessError(`Failed to read PII vault entry ${name}: ${safeError(error)}`, 'RISK_MONITOR_PII_VAULT_ERROR')
      }
    }
    return expired.sort()
  }

  /** @param value - value to inspect. @param context - destination name. */
  assertSafe(value: unknown, context: string): void {
    if (Array.isArray(value)) {
      for (const item of value) this.assertSafe(item, context)
      return
    }
    if (value !== null && typeof value === 'object') {
      for (const [key, entry] of Object.entries(value)) {
        if (SECRET_KEY_PATTERN.test(key) && entry !== REDACTED_VALUE) {
          throw new HarnessError(`Plaintext credential field '${key}' is not allowed in ${context}`, 'RISK_MONITOR_PII_PLAINTEXT')
        }
        const policy = this.policyFor(key)
        if (policy !== null && policy.redaction !== 'NONE'
          && (typeof entry === 'string' || typeof entry === 'number' || typeof entry === 'boolean')
          && !isProtectedValue(String(entry))) {
          throw new HarnessError(`Plaintext PII field '${key}' is not allowed in ${context}`, 'RISK_MONITOR_PII_PLAINTEXT')
        }
        this.assertSafe(entry, context)
      }
      return
    }
    if (typeof value === 'string' && this.redactText(value) !== value) {
      throw new HarnessError(`Plaintext PII or credential pattern is not allowed in ${context}`, 'RISK_MONITOR_PII_PLAINTEXT')
    }
  }

  private protect(value: unknown, policy: RedactionPolicy): unknown {
    if (value === null || value === undefined) return value
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') return this.redactValue(value)
    const text = String(value)
    if (isProtectedValue(text)) return text
    if (policy.redaction === 'MASK') return this.mask(text)
    if (policy.redaction === 'HASH') return this.hash(text, policy.piiClass)
    if (policy.redaction === 'TOKENIZE') return this.tokenize(text, policy.piiClass)
    return text
  }

  private policyForClass(piiClass: string): RedactionPolicy | null {
    const config = this.options.config()
    if (config === null) return null
    const entry = config.pii.classes.find(candidate => candidate.piiClass === piiClass)
    return entry === undefined ? null : { piiClass: entry.piiClass, redaction: entry.redaction, retentionDays: entry.retentionDays }
  }

  private vaultDir(): string {
    return join(this.options.dataDir(), 'pii-vault')
  }

  private key(): Buffer {
    const dataDir = this.options.dataDir()
    if (dataDir.length === 0) throw new HarnessError('PII vault data directory is not configured', 'PLUGIN_NOT_READY')
    if (this.cachedKey !== null && this.cachedDataDir === dataDir) return this.cachedKey
    const keyPath = join(dataDir, 'pii-vault.key')
    mkdirSync(dataDir, { recursive: true, mode: 0o700 })
    let key: Buffer
    if (existsSync(keyPath)) {
      key = Buffer.from(readFileSync(keyPath, 'utf8').trim(), 'hex')
    } else {
      key = randomBytes(32)
      writeFileSync(keyPath, key.toString('hex'), { encoding: 'utf8', mode: 0o600 })
    }
    this.cachedKey = key
    this.cachedDataDir = dataDir
    return key
  }

  private encryptionKey(): Buffer {
    return createHmac('sha256', this.key()).update('encryption').digest()
  }
}
