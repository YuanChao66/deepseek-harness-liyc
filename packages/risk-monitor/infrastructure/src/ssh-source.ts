/**
 * SSH read-only source adapter built on ssh2. Commands come from validated
 * configuration templates and are passed to the remote shell as single-quoted
 * argv tokens. Host keys must match pinned SHA-256 fingerprints; credentials,
 * raw output, and host addresses never appear in errors or audit.
 */
import { createHash } from 'node:crypto'
import { Client } from 'ssh2'
import type { ConnectConfig } from 'ssh2'
import {
  SshSourceClientError,
  type SshBoundCommand,
  type SshConnectionSpec,
  type SshExecutionResult,
  type SshSourceClient,
  type SshSourceClientFactory,
} from '@deepseek-ai/dsh-risk-monitor-application'

/** Credential material resolved from a credential reference for one SSH run. */
interface SshCredentialMaterial {
  readonly username: string
  readonly password?: string | undefined
  readonly privateKey?: string | undefined
  readonly passphrase?: string | undefined
}

/** Host key verification state shared between the verifier and error mapping. */
interface HostKeyState {
  readonly expected: ReadonlySet<string>
  matched: string | null
  rejected: boolean
}

/** Output collected from one command stream. */
interface CommandOutput {
  readonly stdout: string
  readonly stderr: string
  readonly truncated: boolean
}

/**
 * Parse a resolved credential value into SSH authentication material.
 * Accepted formats are a JSON object with `username`, `password`, `privateKey`,
 * and optional `passphrase`, `username:password`, or a bare password paired
 * with the endpoint user name. Error messages never include the value.
 * @param credentialValue - resolved credential text.
 * @param endpointUsername - optional user name configured on the endpoint.
 * @returns authentication material for the SSH client.
 */
export function parseSshCredentialValue(credentialValue: string, endpointUsername?: string): SshCredentialMaterial {
  if (credentialValue.length === 0) {
    throw new SshSourceClientError('AUTHENTICATION_FAILED', 'SSH credential value is empty')
  }
  if (credentialValue.trimStart().startsWith('{')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(credentialValue)
    } catch (error) {
      if (error instanceof SyntaxError) {
        throw new SshSourceClientError('AUTHENTICATION_FAILED', 'SSH credential value is not valid JSON')
      }
      throw error
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new SshSourceClientError('AUTHENTICATION_FAILED', 'SSH credential value must be a JSON object')
    }
    const record = parsed as Record<string, unknown>
    const username = typeof record.username === 'string' && record.username.length > 0 ? record.username : endpointUsername
    if (username === undefined || username.length === 0) {
      throw new SshSourceClientError('AUTHENTICATION_FAILED', 'SSH credential is missing a user name')
    }
    const password = typeof record.password === 'string' && record.password.length > 0 ? record.password : undefined
    const privateKey = typeof record.privateKey === 'string' && record.privateKey.length > 0 ? record.privateKey : undefined
    const passphrase = typeof record.passphrase === 'string' && record.passphrase.length > 0 ? record.passphrase : undefined
    if (password === undefined && privateKey === undefined) {
      throw new SshSourceClientError('AUTHENTICATION_FAILED', 'SSH credential requires a password or private key')
    }
    return { username, password, privateKey, passphrase }
  }
  const separator = credentialValue.indexOf(':')
  if (separator > 0 && /^[A-Za-z0-9_.-]+$/u.test(credentialValue.slice(0, separator)) && separator < credentialValue.length - 1) {
    return { username: credentialValue.slice(0, separator), password: credentialValue.slice(separator + 1) }
  }
  if (endpointUsername === undefined || endpointUsername.length === 0) {
    throw new SshSourceClientError('AUTHENTICATION_FAILED', 'SSH credential is missing a user name')
  }
  return { username: endpointUsername, password: credentialValue }
}

/**
 * Compute the OpenSSH-style SHA-256 fingerprint of a raw host key blob.
 * @param key - raw host public key bytes passed by ssh2.
 * @returns fingerprint without base64 padding.
 */
export function sshHostKeyFingerprint(key: Buffer): string {
  return `SHA256:${createHash('sha256').update(key).digest('base64').replace(/=+$/u, '')}`
}

/**
 * Quote one argv token for a POSIX shell so parameter values stay data.
 * @param value - one bound argv token.
 * @returns single-quoted shell token.
 */
export function shellQuoteArgvToken(value: string): string {
  return `'${value.replace(/'/gu, "'\\''")}'`
}

/** Build the remote command line from the bound argv list. */
function buildCommandLine(argv: readonly string[]): string {
  return argv.map(shellQuoteArgvToken).join(' ')
}

/** Read a string property from an error-like value without casting to unknown. */
function errorStringProperty(error: Error, key: 'level' | 'code'): string | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(error, key)
  return typeof descriptor?.value === 'string' ? descriptor.value : undefined
}

/** Map a connection-level ssh2 error to a secret-free client failure. */
function classifyConnectionError(error: Error, hostKeyState: HostKeyState): SshSourceClientError {
  if (hostKeyState.rejected) {
    return new SshSourceClientError('HOST_KEY_MISMATCH', 'SSH host key does not match pinned fingerprints')
  }
  const level = errorStringProperty(error, 'level')
  const code = errorStringProperty(error, 'code')
  if (level === 'client-authentication') {
    return new SshSourceClientError('AUTHENTICATION_FAILED', 'SSH authentication failed')
  }
  if (level === 'client-timeout' || code === 'ETIMEDOUT') {
    return new SshSourceClientError('TIMEOUT', 'SSH connection timed out', { retryable: true })
  }
  if (level === 'protocol') {
    return new SshSourceClientError('CONNECT_FAILED', 'SSH protocol negotiation failed')
  }
  if (code === 'ECONNREFUSED' || code === 'ENOTFOUND' || code === 'EHOSTUNREACH' || code === 'ENETUNREACH' || code === 'ECONNRESET') {
    return new SshSourceClientError('CONNECT_FAILED', 'SSH connection failed', { retryable: true })
  }
  return new SshSourceClientError('CONNECT_FAILED', 'SSH connection failed', { retryable: true })
}

/** Establish one authenticated SSH connection with host key verification. */
async function connectSsh(
  spec: SshConnectionSpec,
  material: SshCredentialMaterial,
): Promise<{ client: Client; hostKeyState: HostKeyState }> {
  const expected = new Set(spec.hostKeyFingerprints.map(normalizeFingerprint))
  const hostKeyState: HostKeyState = { expected, matched: null, rejected: false }
  if (hostKeyState.expected.size === 0) {
    throw new SshSourceClientError('HOST_KEY_MISMATCH', 'SSH endpoint has no pinned host key fingerprints')
  }
  const client = new Client()
  const connectConfig: ConnectConfig = {
    host: spec.host,
    port: spec.port,
    username: material.username,
    readyTimeout: spec.connectTimeoutMs,
    authHandler: material.privateKey !== undefined ? ['publickey'] : ['password'],
    hostVerifier: (key: Buffer): boolean => {
      const fingerprint = sshHostKeyFingerprint(key)
      if (hostKeyState.expected.has(fingerprint)) {
        hostKeyState.matched = fingerprint
        return true
      }
      hostKeyState.rejected = true
      return false
    },
  }
  if (material.password !== undefined) connectConfig.password = material.password
  if (material.privateKey !== undefined) connectConfig.privateKey = material.privateKey
  if (material.passphrase !== undefined) connectConfig.passphrase = material.passphrase
  await new Promise<void>((resolve, reject) => {
    let settled = false
    const cleanup = (): void => {
      client.removeListener('ready', onReady)
      client.removeListener('error', onError)
      client.removeListener('close', onClose)
    }
    const fail = (error: SshSourceClientError): void => {
      if (settled) return
      settled = true
      cleanup()
      try {
        client.end()
      } catch (endError) {
        if (!(endError instanceof Error)) throw endError
      }
      reject(error)
    }
    const onReady = (): void => {
      if (settled) return
      settled = true
      cleanup()
      client.on('error', () => { /* errors after ready surface on the command stream */ })
      client.on('close', () => { /* close is observed through the command stream */ })
      resolve()
    }
    const onError = (error: Error): void => {
      fail(classifyConnectionError(error, hostKeyState))
    }
    const onClose = (): void => {
      fail(new SshSourceClientError('CONNECT_FAILED', 'SSH connection closed before ready', { retryable: true }))
    }
    client.once('ready', onReady)
    client.on('error', onError)
    client.once('close', onClose)
    try {
      client.connect(connectConfig)
    } catch (connectError) {
      if (!(connectError instanceof Error)) throw connectError
      fail(new SshSourceClientError('CONNECT_FAILED', 'SSH connection failed'))
    }
  })
  return { client, hostKeyState }
}

/** Normalize a configured fingerprint to the unpadded OpenSSH form. */
function normalizeFingerprint(fingerprint: string): string {
  return fingerprint.replace(/=+$/u, '')
}

/** Execute one bound command on an authenticated connection with timeout and byte cap. */
async function runRemoteCommand(client: Client, command: SshBoundCommand): Promise<CommandOutput> {
  if (command.argv.length === 0) {
    throw new SshSourceClientError('COMMAND_REJECTED', 'SSH command argv is empty')
  }
  for (const token of command.argv) {
    if (token.includes('\0')) {
      throw new SshSourceClientError('COMMAND_REJECTED', 'SSH command argv contains a null byte')
    }
  }
  const commandLine = buildCommandLine(command.argv)
  return new Promise<CommandOutput>((resolve, reject) => {
    let settled = false
    let exitCode: number | null = null
    let sawExit = false
    let truncated = false
    let remaining = command.maxBytes
    const stdoutChunks: Buffer[] = []
    const stderrChunks: Buffer[] = []
    let timer: ReturnType<typeof setTimeout> | undefined = undefined
    let stream: import('ssh2').ClientChannel | undefined
    const finish = (fn: () => void): void => {
      if (settled) return
      settled = true
      if (timer !== undefined) clearTimeout(timer)
      fn()
    }
    const output = (): CommandOutput => ({
      stdout: Buffer.concat(stdoutChunks).toString('utf8'),
      stderr: Buffer.concat(stderrChunks).toString('utf8'),
      truncated,
    })
    const fail = (error: SshSourceClientError): void => {
      finish(() => { reject(error) })
      try {
        stream?.destroy()
      } catch (destroyError) {
        if (!(destroyError instanceof Error)) throw destroyError
      }
      try {
        client.end()
      } catch (endError) {
        if (!(endError instanceof Error)) throw endError
      }
    }
    const append = (chunk: Buffer, target: 'stdout' | 'stderr'): boolean => {
      if (chunk.length === 0) return false
      if (remaining <= 0) {
        truncated = true
        return true
      }
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
      remaining -= slice.length
      if (target === 'stdout') stdoutChunks.push(slice)
      else stderrChunks.push(slice)
      if (slice.length < chunk.length) truncated = true
      return truncated
    }
    timer = setTimeout(() => {
      fail(new SshSourceClientError('TIMEOUT', 'SSH command timed out', { retryable: true }))
    }, command.timeoutMs)
    client.exec(commandLine, (error, channel) => {
      if (settled) {
        channel.destroy()
        return
      }
      if (error !== undefined) {
        finish(() => { reject(new SshSourceClientError('EXEC_FAILED', 'SSH command execution failed')) })
        try {
          client.end()
        } catch (endError) {
          if (!(endError instanceof Error)) throw endError
        }
        return
      }
      stream = channel
      channel.on('error', () => {
        fail(new SshSourceClientError('EXEC_FAILED', 'SSH command stream failed', { retryable: true }))
      })
      channel.on('exit', (code: number | null) => {
        sawExit = true
        exitCode = code
      })
      channel.on('data', (chunk: Buffer) => {
        if (append(chunk, 'stdout')) {
          finish(() => { resolve(output()) })
          try {
            channel.destroy()
          } catch (destroyError) {
            if (!(destroyError instanceof Error)) throw destroyError
          }
          try {
            client.end()
          } catch (endError) {
            if (!(endError instanceof Error)) throw endError
          }
        }
      })
      channel.stderr.on('data', (chunk: Buffer) => {
        if (append(chunk, 'stderr')) {
          finish(() => { resolve(output()) })
          try {
            channel.destroy()
          } catch (destroyError) {
            if (!(destroyError instanceof Error)) throw destroyError
          }
          try {
            client.end()
          } catch (endError) {
            if (!(endError instanceof Error)) throw endError
          }
        }
      })
      channel.on('close', () => {
        if (settled) return
        if (truncated) {
          finish(() => { resolve(output()) })
          return
        }
        if (!sawExit) {
          finish(() => { reject(new SshSourceClientError('EXEC_FAILED', 'SSH command ended without an exit status', { retryable: true })) })
          return
        }
        if (exitCode !== 0) {
          finish(() => { reject(new SshSourceClientError('EXEC_FAILED', `SSH command exited with status ${exitCode ?? 'unknown'}`)) })
          return
        }
        finish(() => { resolve(output()) })
      })
    })
  })
}

/** Sleep between connection attempts. */
async function delay(ms: number): Promise<void> {
  await new Promise<void>((resolve) => {
    setTimeout(resolve, ms)
  })
}

/** Bounded concurrency gate for open SSH clients. */
class ConnectionSemaphore {
  private active = 0
  private readonly waiters: { readonly limit: number; readonly resolve: () => void }[] = []

  /** Acquire a slot under the caller's concurrency limit, waiting in FIFO order. */
  acquire(limit: number): Promise<void> {
    if (this.active < limit) {
      this.active += 1
      return Promise.resolve()
    }
    return new Promise<void>((resolve) => {
      this.waiters.push({ limit, resolve })
    })
  }

  /** Release one slot and wake the first waiter whose limit allows it. */
  release(): void {
    if (this.active > 0) this.active -= 1
    const index = this.waiters.findIndex(waiter => this.active < waiter.limit)
    if (index >= 0) {
      const [waiter] = this.waiters.splice(index, 1)
      if (waiter !== undefined) {
        this.active += 1
        waiter.resolve()
      }
    }
  }
}

/** One opened SSH client; closing it releases the concurrency slot. */
class Ssh2SourceClient implements SshSourceClient {
  private closed = false
  private readonly semaphore: ConnectionSemaphore
  private readonly spec: SshConnectionSpec
  private readonly material: SshCredentialMaterial

  /**
   * Create an opened client bound to one connection specification.
   * @param spec - resolved endpoint, credential value, and limits.
   * @param material - parsed authentication material.
   * @param semaphore - shared concurrency gate.
   */
  constructor(spec: SshConnectionSpec, material: SshCredentialMaterial, semaphore: ConnectionSemaphore) {
    this.spec = spec
    this.material = material
    this.semaphore = semaphore
  }

  /**
   * Execute one bound command with connection attempts and retry backoff.
   * @param command - bound argv and resource limits.
   * @returns output, truncation, host key verification, and attempt metadata.
   */
  async execute(command: SshBoundCommand): Promise<SshExecutionResult> {
    if (this.closed) {
      throw new SshSourceClientError('CONNECT_FAILED', 'SSH client is closed')
    }
    const startedAt = Date.now()
    let attempt = 0
    let lastError: SshSourceClientError | undefined
    while (attempt < this.spec.maxAttempts) {
      attempt += 1
      try {
        const { client, hostKeyState } = await connectSsh(this.spec, this.material)
        try {
          const output = await runRemoteCommand(client, command)
          return {
            stdout: output.stdout,
            stderr: output.stderr,
            truncated: output.truncated,
            hostKeyVerified: hostKeyState.matched !== null && !hostKeyState.rejected,
            matchedHostKeyFingerprint: hostKeyState.matched,
            attempts: attempt,
            elapsedMs: Date.now() - startedAt,
          }
        } finally {
          try {
            client.end()
          } catch (endError) {
            if (!(endError instanceof Error)) throw endError
          }
        }
      } catch (error) {
        if (!(error instanceof Error)) throw error
        const clientError = error instanceof SshSourceClientError
          ? error
          : new SshSourceClientError('EXEC_FAILED', 'SSH command execution failed')
        lastError = clientError
        if (!clientError.retryable || attempt >= this.spec.maxAttempts) throw clientError
        if (this.spec.retryBackoffMs > 0) await delay(this.spec.retryBackoffMs)
      }
    }
    throw lastError ?? new SshSourceClientError('EXEC_FAILED', 'SSH command execution failed')
  }

  /** Release the concurrency slot. */
  close(): Promise<void> {
    if (!this.closed) {
      this.closed = true
      this.semaphore.release()
    }
    return Promise.resolve()
  }
}

/** Factory creating ssh2-backed source clients under a shared concurrency limit. */
export class Ssh2SourceClientFactory implements SshSourceClientFactory {
  private readonly semaphore = new ConnectionSemaphore()

  /**
   * Open a client for one collection run.
   * @param spec - resolved endpoint, credential value, and limits.
   * @returns an opened client; the caller must close it.
   */
  async create(spec: SshConnectionSpec): Promise<SshSourceClient> {
    if (!Number.isInteger(spec.maxConcurrentConnections) || spec.maxConcurrentConnections < 1) {
      throw new SshSourceClientError('CONCURRENCY_LIMIT', 'SSH concurrency limit must be a positive integer')
    }
    if (spec.hostKeyFingerprints.length === 0) {
      throw new SshSourceClientError('HOST_KEY_MISMATCH', 'SSH endpoint has no pinned host key fingerprints')
    }
    const material = parseSshCredentialValue(spec.credentialValue, spec.username)
    await this.semaphore.acquire(spec.maxConcurrentConnections)
    return new Ssh2SourceClient(spec, material, this.semaphore)
  }
}
