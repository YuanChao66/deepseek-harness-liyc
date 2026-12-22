import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { createServer } from 'node:https'
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo } from 'node:net'
import {
  HttpSourceClientError,
  type HttpBoundRequest,
  type HttpRequestSpec,
} from '@deepseek-ai/dsh-risk-monitor-application'
import { HttpsSourceClientFactory, type ResolvedHttpAddress } from '@deepseek-ai/dsh-risk-monitor-infrastructure'
import { materializeHttpTlsFixture, type HttpTlsFixture } from './http-tls-fixture.ts'

const SECRET = 'http-secret-token-value'
const CREDENTIAL_REF = 'RISK_MONITOR_HTTP_RO'

let fixture: HttpTlsFixture
let tempDir = ''

beforeAll(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'dsh-risk-monitor-c6-'))
  fixture = await materializeHttpTlsFixture(tempDir)
})

afterAll(async () => {
  if (tempDir.length > 0) await rm(tempDir, { recursive: true, force: true })
})

interface RecordedRequest {
  readonly method: string
  readonly url: string
  readonly headers: IncomingHttpHeaders
}

interface TestHttpsServer {
  readonly port: number
  readonly requests: RecordedRequest[]
  close(): Promise<void>
}

type HttpsHandler = (req: IncomingMessage, res: ServerResponse) => void

const servers: TestHttpsServer[] = []

async function startHttpsServer(handler: HttpsHandler): Promise<TestHttpsServer> {
  const requests: RecordedRequest[] = []
  const server = createServer({ key: fixture.key, cert: fixture.cert }, (req, res) => {
    requests.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers })
    handler(req, res)
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => { resolve() })
  })
  const port = (server.address() as AddressInfo).port
  const handle: TestHttpsServer = {
    port,
    requests,
    async close() {
      server.closeAllConnections()
      await new Promise<void>((resolve) => { server.close(() => { resolve() }) })
    },
  }
  servers.push(handle)
  return handle
}

afterEach(async () => {
  for (const server of servers.splice(0)) await server.close()
})

function requestSpec(port: number, overrides: Partial<HttpRequestSpec> = {}): HttpRequestSpec {
  return {
    endpointRef: 'endpoint-ref/http-app-1',
    baseUrl: `https://127.0.0.1:${port}`,
    host: '127.0.0.1',
    port,
    basePath: '',
    allowedHosts: ['127.0.0.1'],
    allowedCidrs: ['127.0.0.1/32'],
    tls: { minVersion: 'TLSv1.2', caCertPath: fixture.caFile },
    provenance: 'TEST_FIXTURE',
    credentialRef: CREDENTIAL_REF,
    credentialValue: SECRET,
    maxAttempts: 1,
    retryBackoffMs: 0,
    maxConcurrentRequests: 2,
    ...overrides,
  }
}

function boundRequest(overrides: Partial<HttpBoundRequest> = {}): HttpBoundRequest {
  return {
    httpTemplateId: 'tpl-tomcat-metrics',
    templateVersion: '1',
    method: 'GET',
    path: '/metrics/tomcat',
    query: [],
    timeoutMs: 2000,
    maxBytes: 4096,
    maxRequestsPerMinute: 60,
    parserId: 'parser-tomcat',
    parserVersion: '1',
    ...overrides,
  }
}

async function expectClientError(run: () => Promise<unknown>, code: string): Promise<HttpSourceClientError> {
  try {
    await run()
  } catch (error) {
    expect(error).toBeInstanceOf(HttpSourceClientError)
    const clientError = error as HttpSourceClientError
    expect(clientError.code).toBe(code)
    return clientError
  }
  throw new Error(`expected ${code}`)
}

const fixedLookup = (address: string, family: 4 | 6 = 4) => async (): Promise<readonly ResolvedHttpAddress[]> => [{ address, family }]

describe('HttpsSourceClientFactory', () => {
  it('executes an allowlisted GET with TLS verification and injects only the bearer credential', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
    })
    const factory = new HttpsSourceClientFactory()
    const client = await factory.create(requestSpec(server.port, { basePath: '/tomcat' }))
    try {
      const result = await client.execute(boundRequest({ query: [{ name: 'window', value: '5m' }] }))
      expect(result).toMatchObject({
        statusCode: 200,
        contentType: 'application/json',
        body: '{"ok":true}',
        truncated: false,
        tlsVerified: true,
        attempts: 1,
      })
      expect(server.requests).toHaveLength(1)
      expect(server.requests[0]?.method).toBe('GET')
      expect(server.requests[0]?.url).toBe('/tomcat/metrics/tomcat?window=5m')
      expect(server.requests[0]?.headers.authorization).toBe(`Bearer ${SECRET}`)
      expect(server.requests[0]?.headers['x-custom']).toBeUndefined()
      expect(JSON.stringify(result)).not.toContain(SECRET)
    } finally {
      await client.close()
    }
  })

  it('pins the connection to the validated address while keeping the allowlisted hostname for TLS and Host', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200)
      res.end('ok')
    })
    const factory = new HttpsSourceClientFactory({ lookup: fixedLookup('127.0.0.1') })
    const client = await factory.create(requestSpec(server.port, {
      host: 'rebind.test',
      baseUrl: `https://rebind.test:${server.port}`,
      allowedHosts: ['rebind.test'],
      allowedCidrs: ['127.0.0.1/32'],
    }))
    try {
      const result = await client.execute(boundRequest())
      expect(result.body).toBe('ok')
      expect(server.requests[0]?.headers.host).toBe(`rebind.test:${server.port}`)
    } finally {
      await client.close()
    }
  })

  it('rejects a host outside the allowlist and an address outside the CIDR allowlist', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200)
      res.end('should-not-arrive')
    })
    const factory = new HttpsSourceClientFactory({ lookup: fixedLookup('127.0.0.1') })
    const hostClient = await factory.create(requestSpec(server.port, { allowedHosts: ['allowed.example'] }))
    try {
      await expectClientError(() => hostClient.execute(boundRequest()), 'ADDRESS_BLOCKED')
    } finally {
      await hostClient.close()
    }
    const cidrClient = await factory.create(requestSpec(server.port, { allowedCidrs: ['93.184.216.0/24'] }))
    try {
      await expectClientError(() => cidrClient.execute(boundRequest()), 'ADDRESS_BLOCKED')
    } finally {
      await cidrClient.close()
    }
    expect(server.requests).toHaveLength(0)
  })

  it('rejects production loopback and metadata addresses even when they are allowlisted', async () => {
    const factory = new HttpsSourceClientFactory({ lookup: fixedLookup('169.254.169.254') })
    const loopback = await factory.create(requestSpec(443, {
      provenance: 'PRODUCTION',
      allowedHosts: ['127.0.0.1'],
      allowedCidrs: ['127.0.0.1/32'],
    }))
    try {
      await expectClientError(() => loopback.execute(boundRequest()), 'ADDRESS_BLOCKED')
    } finally {
      await loopback.close()
    }
    const metadataHost = await factory.create(requestSpec(443, {
      host: 'metadata.google.internal',
      baseUrl: 'https://metadata.google.internal:443',
      allowedHosts: ['metadata.google.internal'],
      allowedCidrs: ['169.254.0.0/16'],
    }))
    try {
      await expectClientError(() => metadataHost.execute(boundRequest()), 'ADDRESS_BLOCKED')
    } finally {
      await metadataHost.close()
    }
    const metadataAddress = await factory.create(requestSpec(443, {
      host: 'rebind.test',
      baseUrl: 'https://rebind.test:443',
      allowedHosts: ['rebind.test'],
      allowedCidrs: ['169.254.0.0/16'],
    }))
    try {
      await expectClientError(() => metadataAddress.execute(boundRequest()), 'ADDRESS_BLOCKED')
    } finally {
      await metadataAddress.close()
    }
  })

  it('rejects any DNS answer outside policy instead of using the first acceptable address', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200)
      res.end('should-not-arrive')
    })
    const lookup = async (): Promise<readonly ResolvedHttpAddress[]> => [
      { address: '127.0.0.1', family: 4 },
      { address: '169.254.169.254', family: 4 },
    ]
    const factory = new HttpsSourceClientFactory({ lookup })
    const client = await factory.create(requestSpec(server.port, {
      host: 'rebind.test',
      baseUrl: `https://rebind.test:${server.port}`,
      allowedHosts: ['rebind.test'],
    }))
    try {
      await expectClientError(() => client.execute(boundRequest()), 'ADDRESS_BLOCKED')
    } finally {
      await client.close()
    }
    expect(server.requests).toHaveLength(0)
  })

  it('revalidates DNS on every attempt and rejects a rebinding answer after a retryable failure', async () => {
    const server = await startHttpsServer((_req, res) => {
      const timer = setTimeout(() => {
        if (!res.destroyed) { res.writeHead(200); res.end('late') }
      }, 300)
      res.on('close', () => { clearTimeout(timer) })
    })
    let lookups = 0
    const lookup = async (): Promise<readonly ResolvedHttpAddress[]> => {
      lookups += 1
      return lookups === 1 ? [{ address: '127.0.0.1', family: 4 }] : [{ address: '169.254.169.254', family: 4 }]
    }
    const factory = new HttpsSourceClientFactory({ lookup })
    const client = await factory.create(requestSpec(server.port, {
      host: 'rebind.test',
      baseUrl: `https://rebind.test:${server.port}`,
      allowedHosts: ['rebind.test'],
      maxAttempts: 2,
    }))
    try {
      await expectClientError(() => client.execute(boundRequest({ timeoutMs: 30 })), 'ADDRESS_BLOCKED')
      expect(lookups).toBe(2)
    } finally {
      await client.close()
    }
  })

  it('rejects redirects without following them, including redirects to metadata addresses', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(302, { location: 'https://169.254.169.254/latest/meta-data' })
      res.end()
    })
    const factory = new HttpsSourceClientFactory()
    const client = await factory.create(requestSpec(server.port))
    try {
      const error = await expectClientError(() => client.execute(boundRequest()), 'REDIRECT_BLOCKED')
      expect(error.message).not.toContain('169.254.169.254')
      expect(error.message).not.toContain(SECRET)
      expect(server.requests).toHaveLength(1)
    } finally {
      await client.close()
    }
  })

  it('rejects an untrusted TLS certificate and a missing CA file without leaking endpoint details', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200)
      res.end('ok')
    })
    const factory = new HttpsSourceClientFactory()
    const untrusted = await factory.create(requestSpec(server.port, {
      tls: { minVersion: 'TLSv1.2' },
    }))
    try {
      const error = await expectClientError(() => untrusted.execute(boundRequest()), 'TLS_VERIFICATION_FAILED')
      expect(error.message).not.toContain('127.0.0.1')
      expect(error.message).not.toContain(SECRET)
      expect(server.requests).toHaveLength(0)
    } finally {
      await untrusted.close()
    }
    await expectClientError(() => factory.create(requestSpec(server.port, {
      tls: { minVersion: 'TLSv1.2', caCertPath: join(tempDir, 'missing-ca.pem') },
    })), 'TLS_VERIFICATION_FAILED')
  })

  it('caps the response body at maxBytes and marks it truncated', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200)
      res.end(Buffer.alloc(200, 'a'))
    })
    const factory = new HttpsSourceClientFactory()
    const client = await factory.create(requestSpec(server.port))
    try {
      const result = await client.execute(boundRequest({ maxBytes: 16 }))
      expect(result.truncated).toBe(true)
      expect(Buffer.byteLength(result.body)).toBe(16)
      expect(result.statusCode).toBe(200)
    } finally {
      await client.close()
    }
  })

  it('times out a slow response and reports a retryable failure', async () => {
    const server = await startHttpsServer((_req, res) => {
      const timer = setTimeout(() => {
        if (!res.destroyed) { res.writeHead(200); res.end('late') }
      }, 300)
      res.on('close', () => { clearTimeout(timer) })
    })
    const factory = new HttpsSourceClientFactory()
    const client = await factory.create(requestSpec(server.port))
    try {
      const error = await expectClientError(() => client.execute(boundRequest({ timeoutMs: 30 })), 'TIMEOUT')
      expect(error.retryable).toBe(true)
      expect(error.message).not.toContain('127.0.0.1')
    } finally {
      await client.close()
    }
  })

  it('enforces a per-endpoint and per-template rate limit with an injectable clock', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200)
      res.end('ok')
    })
    let current = 1_000_000
    const factory = new HttpsSourceClientFactory({ now: () => current })
    const client = await factory.create(requestSpec(server.port))
    try {
      const limited = boundRequest({ maxRequestsPerMinute: 2 })
      expect((await client.execute(limited)).statusCode).toBe(200)
      expect((await client.execute(limited)).statusCode).toBe(200)
      await expectClientError(() => client.execute(limited), 'RATE_LIMITED')
      expect(server.requests).toHaveLength(2)
      expect((await client.execute(boundRequest({ httpTemplateId: 'tpl-other', maxRequestsPerMinute: 2 }))).statusCode).toBe(200)
      current += 60_001
      expect((await client.execute(limited)).statusCode).toBe(200)
    } finally {
      await client.close()
    }
  })

  it('rejects non-GET methods, CRLF request targets, and credentials containing control characters', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(200)
      res.end('ok')
    })
    const factory = new HttpsSourceClientFactory()
    const client = await factory.create(requestSpec(server.port))
    try {
      const writeMethod: string = 'POST'
      await expectClientError(() => client.execute(boundRequest({ method: writeMethod as HttpBoundRequest['method'] })), 'REQUEST_REJECTED')
      await expectClientError(() => client.execute(boundRequest({ path: '/metrics\r\nX-Evil: 1' })), 'REQUEST_REJECTED')
      await expectClientError(() => client.execute(boundRequest({ query: [{ name: 'window', value: '1m\r\nX-Evil: 1' }] })), 'REQUEST_REJECTED')
      expect(server.requests).toHaveLength(0)
    } finally {
      await client.close()
    }
    await expectClientError(() => factory.create(requestSpec(server.port, { credentialValue: 'secret\r\nX-Evil: 1' })), 'REQUEST_REJECTED')
  })

  it('maps non-2xx responses to HTTP_STATUS without reading or leaking the body', async () => {
    const server = await startHttpsServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'text/plain' })
      res.end('RAW-ERROR-BODY')
    })
    const factory = new HttpsSourceClientFactory()
    const client = await factory.create(requestSpec(server.port))
    try {
      const error = await expectClientError(() => client.execute(boundRequest()), 'HTTP_STATUS')
      expect(error.message).not.toContain('RAW-ERROR-BODY')
      expect(error.message).not.toContain('127.0.0.1')
    } finally {
      await client.close()
    }
  })

  it('waits for a free concurrency slot and releases it on close', async () => {
    const factory = new HttpsSourceClientFactory()
    const spec = requestSpec(8443, { maxConcurrentRequests: 1 })
    const first = await factory.create(spec)
    let secondResolved = false
    const pending = factory.create(spec).then((client) => {
      secondResolved = true
      return client
    })
    await new Promise(resolve => setTimeout(resolve, 20))
    expect(secondResolved).toBe(false)
    await first.close()
    const second = await pending
    expect(secondResolved).toBe(true)
    await second.close()
  })
})
