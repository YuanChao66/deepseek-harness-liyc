/**
 * HTTPS read-only source adapter. Only GET requests bound from validated HTTP
 * templates are executed against configured endpoints. Every attempt resolves
 * the endpoint host through an injectable resolver, validates every returned
 * address against the endpoint allowlist and address policy, and pins the
 * connection to one validated address while preserving TLS hostname
 * verification. Redirects are rejected; credentials, URLs, raw response bodies,
 * and transport error details never appear in failures or audit.
 */
import { readFileSync } from 'node:fs'
import { request as httpsRequest } from 'node:https'
import type { RequestOptions } from 'node:https'
import type { IncomingMessage } from 'node:http'
import type { LookupFunction } from 'node:net'
import { lookup as dnsLookup } from 'node:dns/promises'
import {
  HttpSourceClientError,
  type HttpBoundRequest,
  type HttpExecutionResult,
  type HttpRequestSpec,
  type HttpSourceClient,
  type HttpSourceClientFactory,
} from '@deepseek-ai/dsh-risk-monitor-application'
import {
  ipAddressInCidr,
  isAddressAllowedByPolicy,
  isHostnameBlocked,
  normalizeHttpHostname,
  parseCidrBlock,
  parseIpAddress,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

/** One address returned by the injectable endpoint resolver. */
export interface ResolvedHttpAddress {
  /** IP address text returned by DNS or a test resolver. */
  readonly address: string
  /** Address family reported by the resolver. */
  readonly family: 4 | 6
}

/** Injectable transport dependencies for deterministic HTTP collection tests. */
export interface HttpSourceClientFactoryOptions {
  /** Clock used for rate-limit windows and elapsed time; defaults to Date.now. */
  readonly now?: () => number
  /** Resolver returning every address for a hostname; defaults to dns.promises.lookup. */
  readonly lookup?: (hostname: string) => Promise<readonly ResolvedHttpAddress[]>
}

/** Address resolved and validated for one connection attempt. */
interface PinnedAddress {
  readonly address: string
  readonly family: 4 | 6
  readonly isIpLiteral: boolean
}

/** Response collected from one accepted HTTPS GET attempt. */
interface HttpGetResponse {
  readonly statusCode: number
  readonly contentType: string | null
  readonly body: string
  readonly truncated: boolean
}

/** Read a string property from an error-like value without casting to unknown. */
function errorStringProperty(error: Error, key: 'code'): string | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(error, key)
  return typeof descriptor?.value === 'string' ? descriptor.value : undefined
}

/** Resolve a hostname to every address; injectable for DNS rebinding tests. */
async function defaultLookup(hostname: string): Promise<readonly ResolvedHttpAddress[]> {
  const entries = await dnsLookup(hostname, { all: true, order: 'verbatim' })
  return entries.map(entry => ({ address: entry.address, family: entry.family === 6 ? 6 : 4 }))
}

/** Fixed lookup returning only the validated address pinned for one attempt. */
function createPinnedLookup(address: string, family: 4 | 6): LookupFunction {
  return (_hostname, options, callback) => {
    if (options.all === true) {
      callback(null, [{ address, family }])
      return
    }
    callback(null, address, family)
  }
}

/** Classify a transport error into a secret-free client failure. */
function classifyTransportError(error: Error): HttpSourceClientError {
  const code = errorStringProperty(error, 'code')
  const tlsLike = (value: string | undefined): boolean => value !== undefined && /CERT|TLS|SSL/iu.test(value)
  if (tlsLike(code) || tlsLike(error.message)) {
    return new HttpSourceClientError('TLS_VERIFICATION_FAILED', 'HTTP TLS certificate verification failed')
  }
  return new HttpSourceClientError('CONNECT_FAILED', 'HTTP connection failed', { retryable: true })
}

/** Reject control characters and path/query delimiters that could alter the request target. */
function validateRequestTarget(request: HttpBoundRequest): void {
  const method: string = request.method
  if (method !== 'GET') {
    throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP request method must be GET')
  }
  if (!Number.isInteger(request.timeoutMs) || request.timeoutMs < 1) {
    throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP timeout must be a positive integer')
  }
  if (!Number.isInteger(request.maxBytes) || request.maxBytes < 1) {
    throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP response byte limit must be a positive integer')
  }
  if (!Number.isInteger(request.maxRequestsPerMinute) || request.maxRequestsPerMinute < 1) {
    throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP rate limit must be a positive integer')
  }
  if (!request.path.startsWith('/') || /[\x00-\x20\x7f#]/u.test(request.path)) {
    throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP request path is invalid')
  }
  for (const binding of request.query) {
    if (!/^[a-z][a-z0-9_]*$/u.test(binding.name) || /[\x00-\x20\x7f#]/u.test(binding.value)) {
      throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP query binding is invalid')
    }
  }
}

/** Validate one resolved address against address policy and the endpoint allowlist. */
function validateAddress(spec: HttpRequestSpec, entry: ResolvedHttpAddress): { address: string; family: 4 | 6 } {
  const parsed = parseIpAddress(entry.address)
  if (parsed === undefined) {
    throw new HttpSourceClientError('ADDRESS_BLOCKED', 'HTTP endpoint resolved to an invalid address')
  }
  if (!isAddressAllowedByPolicy(parsed, spec.provenance)) {
    throw new HttpSourceClientError('ADDRESS_BLOCKED', 'HTTP endpoint address is not permitted by collection policy')
  }
  const allowedCidrs = spec.allowedCidrs.map(parseCidrBlock)
  if (allowedCidrs.length === 0 || allowedCidrs.some(cidr => cidr === undefined)) {
    throw new HttpSourceClientError('ADDRESS_BLOCKED', 'HTTP endpoint address allowlist is invalid')
  }
  const inAllowlist = allowedCidrs.some((cidr) => {
    if (cidr === undefined) return false
    return cidr.version === parsed.version && ipAddressInCidr(parsed, cidr)
  })
  if (!inAllowlist) {
    throw new HttpSourceClientError('ADDRESS_BLOCKED', 'HTTP endpoint address is outside the configured CIDR allowlist')
  }
  return { address: entry.address, family: parsed.version }
}

/** Resolve and validate every address for the endpoint, then pin one. */
async function resolvePinnedAddress(
  spec: HttpRequestSpec,
  lookup: (hostname: string) => Promise<readonly ResolvedHttpAddress[]>,
): Promise<PinnedAddress> {
  const host = normalizeHttpHostname(spec.host)
  if (host === undefined || isHostnameBlocked(host, spec.provenance)) {
    throw new HttpSourceClientError('ADDRESS_BLOCKED', 'HTTP endpoint host is not permitted by collection policy')
  }
  const allowedHosts = new Set<string>()
  for (const allowed of spec.allowedHosts) {
    const normalized = normalizeHttpHostname(allowed)
    if (normalized !== undefined) allowedHosts.add(normalized)
  }
  if (!allowedHosts.has(host)) {
    throw new HttpSourceClientError('ADDRESS_BLOCKED', 'HTTP endpoint host is outside the configured host allowlist')
  }
  const literal = parseIpAddress(host)
  if (literal !== undefined) {
    const validated = validateAddress(spec, { address: host, family: literal.version })
    return { ...validated, isIpLiteral: true }
  }
  let entries: readonly ResolvedHttpAddress[]
  try {
    entries = await lookup(host)
  } catch (error) {
    if (!(error instanceof Error)) throw error
    throw new HttpSourceClientError('CONNECT_FAILED', 'HTTP endpoint host could not be resolved', { retryable: true })
  }
  if (entries.length === 0) {
    throw new HttpSourceClientError('CONNECT_FAILED', 'HTTP endpoint host resolved to no addresses', { retryable: true })
  }
  // Every resolved address must pass policy and allowlist before any connection is attempted.
  const validated = entries.map(entry => validateAddress(spec, entry))
  const first = validated[0]
  if (first === undefined) {
    throw new HttpSourceClientError('CONNECT_FAILED', 'HTTP endpoint host resolved to no addresses', { retryable: true })
  }
  return { address: first.address, family: first.family, isIpLiteral: false }
}

/** Sliding-window rate limiter keyed by endpoint and template with an injectable clock. */
class HttpRateLimiter {
  private readonly hits = new Map<string, number[]>()
  private readonly now: () => number

  /** Create a limiter bound to one clock. */
  constructor(now: () => number) {
    this.now = now
  }

  /** Consume one request slot; returns false when the window is full. */
  consume(key: string, limit: number): boolean {
    const current = this.now()
    const windowStart = current - 60_000
    const recent = (this.hits.get(key) ?? []).filter(stamp => stamp > windowStart)
    if (recent.length >= limit) {
      this.hits.set(key, recent)
      return false
    }
    recent.push(current)
    this.hits.set(key, recent)
    return true
  }
}

/** Bounded concurrency gate for open HTTP clients. */
class HttpConnectionSemaphore {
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

/** Delay helper for retry backoff. */
function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms))
}

/** One opened HTTPS client; closing it releases the concurrency slot. */
class HttpsSourceClient implements HttpSourceClient {
  private closed = false
  private readonly spec: HttpRequestSpec
  private readonly ca: string | undefined
  private readonly semaphore: HttpConnectionSemaphore
  private readonly rateLimiter: HttpRateLimiter
  private readonly lookup: (hostname: string) => Promise<readonly ResolvedHttpAddress[]>
  private readonly now: () => number

  /**
   * Create an opened client bound to one resolved endpoint specification.
   * @param spec - resolved endpoint, credential value, and limits.
   * @param ca - optional PEM trust anchor loaded from the endpoint TLS config.
   * @param semaphore - shared concurrency gate.
   * @param rateLimiter - shared rate limiter keyed by endpoint and template.
   * @param lookup - address resolver; defaults to DNS lookup.
   * @param now - clock used for elapsed time.
   */
  constructor(
    spec: HttpRequestSpec,
    ca: string | undefined,
    semaphore: HttpConnectionSemaphore,
    rateLimiter: HttpRateLimiter,
    lookup: (hostname: string) => Promise<readonly ResolvedHttpAddress[]>,
    now: () => number,
  ) {
    this.spec = spec
    this.ca = ca
    this.semaphore = semaphore
    this.rateLimiter = rateLimiter
    this.lookup = lookup
    this.now = now
  }

  /**
   * Execute one bound read-only GET request with rate limiting, DNS revalidation, and retries.
   * @param request - bound path, query, and resource limits.
   * @returns response body, truncation, status, TLS verification, and attempt metadata.
   */
  async execute(request: HttpBoundRequest): Promise<HttpExecutionResult> {
    if (this.closed) {
      throw new HttpSourceClientError('CONNECT_FAILED', 'HTTP client is closed')
    }
    validateRequestTarget(request)
    if (this.spec.credentialValue.length === 0 || /[\x00-\x1f\x7f]/u.test(this.spec.credentialValue)) {
      throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP credential value is invalid')
    }
    const startedAt = this.now()
    const rateKey = `${this.spec.endpointRef}\u0000${request.httpTemplateId}`
    let attempt = 0
    let lastError: HttpSourceClientError | undefined
    while (attempt < this.spec.maxAttempts) {
      attempt += 1
      try {
        if (!this.rateLimiter.consume(rateKey, request.maxRequestsPerMinute)) {
          throw new HttpSourceClientError('RATE_LIMITED', 'HTTP endpoint request rate limit exceeded')
        }
        const pinned = await resolvePinnedAddress(this.spec, this.lookup)
        const response = await this.performGet(request, pinned)
        return {
          body: response.body,
          contentType: response.contentType,
          truncated: response.truncated,
          statusCode: response.statusCode,
          tlsVerified: true,
          attempts: attempt,
          elapsedMs: this.now() - startedAt,
        }
      } catch (error) {
        if (!(error instanceof Error)) throw error
        const clientError = error instanceof HttpSourceClientError
          ? error
          : new HttpSourceClientError('CONNECT_FAILED', 'HTTP request failed', { retryable: true })
        lastError = clientError
        if (!clientError.retryable || attempt >= this.spec.maxAttempts) throw clientError
        if (this.spec.retryBackoffMs > 0) await delay(this.spec.retryBackoffMs)
      }
    }
    throw lastError ?? new HttpSourceClientError('CONNECT_FAILED', 'HTTP request failed')
  }

  /** Perform one HTTPS GET attempt against the validated pinned address. */
  private performGet(request: HttpBoundRequest, pinned: PinnedAddress): Promise<HttpGetResponse> {
    const queryString = request.query.map(binding => `${binding.name}=${binding.value}`).join('&')
    const requestPath = `${this.spec.basePath}${request.path}${queryString.length > 0 ? `?${queryString}` : ''}`
    const options: RequestOptions = {
      protocol: 'https:',
      host: pinned.isIpLiteral ? pinned.address : (normalizeHttpHostname(this.spec.host) ?? this.spec.host),
      port: this.spec.port,
      path: requestPath,
      method: 'GET',
      headers: { Authorization: `Bearer ${this.spec.credentialValue}` },
      rejectUnauthorized: true,
      minVersion: this.spec.tls.minVersion,
      agent: false,
    }
    if (this.ca !== undefined) options.ca = this.ca
    if (this.spec.tls.serverName !== undefined) {
      options.servername = this.spec.tls.serverName
    } else if (!pinned.isIpLiteral) {
      options.servername = normalizeHttpHostname(this.spec.host) ?? this.spec.host
    }
    if (!pinned.isIpLiteral) options.lookup = createPinnedLookup(pinned.address, pinned.family)
    return new Promise<HttpGetResponse>((resolve, reject) => {
      let settled = false
      let timedOut = false
      let response: IncomingMessage | undefined
      const finish = (fn: () => void): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        fn()
      }
      const fail = (error: HttpSourceClientError): void => {
        finish(() => { reject(error) })
        response?.destroy()
        req.destroy()
      }
      const req = httpsRequest(options, (res) => {
        response = res
        const status = res.statusCode ?? 0
        if (status >= 300 && status < 400) {
          res.resume()
          fail(new HttpSourceClientError('REDIRECT_BLOCKED', 'HTTP redirects are not allowed'))
          return
        }
        if (status < 200 || status >= 300) {
          res.resume()
          fail(new HttpSourceClientError('HTTP_STATUS', `HTTP endpoint returned status ${status}`))
          return
        }
        const contentTypeHeader = res.headers['content-type']
        const contentType = typeof contentTypeHeader === 'string' ? contentTypeHeader : null
        const chunks: Buffer[] = []
        let received = 0
        let truncated = false
        res.on('data', (chunk: Buffer) => {
          if (settled) return
          const remaining = request.maxBytes - received
          if (chunk.length > remaining) {
            if (remaining > 0) {
              chunks.push(chunk.subarray(0, remaining))
              received += remaining
            }
            truncated = true
            finish(() => {
              resolve({
                statusCode: status,
                contentType,
                body: Buffer.concat(chunks).toString('utf8'),
                truncated,
              })
            })
            res.destroy()
            req.destroy()
            return
          }
          chunks.push(chunk)
          received += chunk.length
        })
        res.on('end', () => {
          finish(() => {
            resolve({
              statusCode: status,
              contentType,
              body: Buffer.concat(chunks).toString('utf8'),
              truncated,
            })
          })
        })
        res.on('error', (error: Error) => {
          if (settled) return
          fail(classifyTransportError(error))
        })
      })
      const timer = setTimeout(() => {
        timedOut = true
        req.destroy()
      }, request.timeoutMs)
      req.on('error', (error: Error) => {
        if (settled) return
        if (timedOut) {
          fail(new HttpSourceClientError('TIMEOUT', 'HTTP request timed out', { retryable: true }))
          return
        }
        fail(classifyTransportError(error))
      })
      req.on('close', () => {
        if (settled) return
        if (timedOut) {
          fail(new HttpSourceClientError('TIMEOUT', 'HTTP request timed out', { retryable: true }))
          return
        }
        fail(new HttpSourceClientError('CONNECT_FAILED', 'HTTP connection closed before a response completed', { retryable: true }))
      })
      req.end()
    })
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

/** Factory creating HTTPS source clients under shared concurrency and rate limits. */
export class HttpsSourceClientFactory implements HttpSourceClientFactory {
  private readonly semaphore = new HttpConnectionSemaphore()
  private readonly rateLimiter: HttpRateLimiter
  private readonly lookup: (hostname: string) => Promise<readonly ResolvedHttpAddress[]>
  private readonly now: () => number

  /**
   * Create a factory with optional injectable clock and resolver.
   * @param options - injectable clock and address resolver for deterministic tests.
   */
  constructor(options: HttpSourceClientFactoryOptions = {}) {
    this.now = options.now ?? Date.now
    this.lookup = options.lookup ?? defaultLookup
    this.rateLimiter = new HttpRateLimiter(this.now)
  }

  /**
   * Open a client for one collection run.
   * @param spec - resolved endpoint, credential value, and limits.
   * @returns an opened client; the caller must close it.
   */
  async create(spec: HttpRequestSpec): Promise<HttpSourceClient> {
    if (!Number.isInteger(spec.maxConcurrentRequests) || spec.maxConcurrentRequests < 1) {
      throw new HttpSourceClientError('CONCURRENCY_LIMIT', 'HTTP concurrency limit must be a positive integer')
    }
    if (!Number.isInteger(spec.maxAttempts) || spec.maxAttempts < 1) {
      throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP attempt limit must be a positive integer')
    }
    if (spec.credentialValue.length === 0 || /[\x00-\x1f\x7f]/u.test(spec.credentialValue)) {
      throw new HttpSourceClientError('REQUEST_REJECTED', 'HTTP credential value is invalid')
    }
    let ca: string | undefined
    if (spec.tls.caCertPath !== undefined) {
      try {
        ca = readFileSync(spec.tls.caCertPath, 'utf8')
      } catch (error) {
        if (!(error instanceof Error)) throw error
        throw new HttpSourceClientError('TLS_VERIFICATION_FAILED', 'HTTP TLS CA certificate could not be loaded')
      }
      if (ca.length === 0) {
        throw new HttpSourceClientError('TLS_VERIFICATION_FAILED', 'HTTP TLS CA certificate is empty')
      }
    }
    await this.semaphore.acquire(spec.maxConcurrentRequests)
    return new HttpsSourceClient(spec, ca, this.semaphore, this.rateLimiter, this.lookup, this.now)
  }
}
