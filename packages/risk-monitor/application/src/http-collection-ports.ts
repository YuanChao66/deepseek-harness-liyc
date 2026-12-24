/**
 * HTTP metric collection ports: resolved endpoint specification, bound read-only
 * GET request, execution result, and versioned output parser registry.
 * Transport values stay inside the application and infrastructure layers;
 * only logical target and component identifiers cross the tool boundary.
 */
import type {
  ComponentMappingManifest,
  HttpProvenance,
  HttpTemplateConfig,
  HttpTlsConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { SystemMetricSampleInput } from './events.ts'

/** Resolved pinned HTTPS endpoint and transport limits for one collection run. */
export interface HttpRequestSpec {
  /** Logical endpoint reference; never the URL or host address. */
  readonly endpointRef: string
  /** Configured HTTPS base URL supplied only to the transport; never logged. */
  readonly baseUrl: string
  /** Resolved host name or IP address supplied only to the transport. */
  readonly host: string
  /** TCP port of the HTTPS endpoint. */
  readonly port: number
  /** Base path prefix configured on the endpoint URL. */
  readonly basePath: string
  /** Allowed host names; DNS answers outside this list are rejected. */
  readonly allowedHosts: readonly string[]
  /** Allowed CIDR blocks; resolved addresses outside this list are rejected. */
  readonly allowedCidrs: readonly string[]
  /** TLS verification configuration. */
  readonly tls: HttpTlsConfig
  /** Policy provenance: production rules or the explicit test-fixture gate. */
  readonly provenance: HttpProvenance
  /** Credential reference used for auditing; never the credential value. */
  readonly credentialRef: string
  /** Resolved credential value supplied only to the transport; never logged. */
  readonly credentialValue: string
  /** Maximum request attempts per collection run. */
  readonly maxAttempts: number
  /** Delay between attempts in milliseconds. */
  readonly retryBackoffMs: number
  /** Maximum concurrent HTTP requests across collection runs. */
  readonly maxConcurrentRequests: number
}

/** Bound query parameter of one read-only GET request. */
export interface HttpQueryBinding {
  /** Declared query parameter name. */
  readonly name: string
  /** Validated and percent-encoded query parameter value. */
  readonly value: string
}

/** HTTP template bound to validated parameter values for one execution. */
export interface HttpBoundRequest {
  /** Logical HTTP template identifier. */
  readonly httpTemplateId: string
  /** HTTP template version fixed by the configuration snapshot. */
  readonly templateVersion: string
  /** Request method; always GET in V1. */
  readonly method: 'GET'
  /** Validated path with bound parameters percent-encoded. */
  readonly path: string
  /** Validated query bindings. */
  readonly query: readonly HttpQueryBinding[]
  /** Request timeout in milliseconds. */
  readonly timeoutMs: number
  /** Maximum response bytes accepted from the endpoint. */
  readonly maxBytes: number
  /** Maximum requests per minute for this endpoint and template. */
  readonly maxRequestsPerMinute: number
  /** Parser identifier configured for the template. */
  readonly parserId: string
  /** Parser version configured for the template. */
  readonly parserVersion: string
}

/** Response and verification metadata of one HTTPS GET execution. */
export interface HttpExecutionResult {
  /** Response body text truncated to the configured byte limit. */
  readonly body: string
  /** Content type reported by the endpoint, when present. */
  readonly contentType: string | null
  /** True when the response byte limit cut the body short. */
  readonly truncated: boolean
  /** HTTP status code returned by the endpoint. */
  readonly statusCode: number
  /** True when TLS certificate verification succeeded. */
  readonly tlsVerified: boolean
  /** Number of request attempts used. */
  readonly attempts: number
  /** Elapsed execution time in milliseconds. */
  readonly elapsedMs: number
}

/** Stable, secret-free failure codes raised by HTTP source clients. */
export type HttpSourceClientErrorCode =
  | 'CONNECT_FAILED'
  | 'TIMEOUT'
  | 'OUTPUT_LIMIT'
  | 'HTTP_STATUS'
  | 'TLS_VERIFICATION_FAILED'
  | 'ADDRESS_BLOCKED'
  | 'REDIRECT_BLOCKED'
  | 'CONCURRENCY_LIMIT'
  | 'RATE_LIMITED'
  | 'REQUEST_REJECTED'

/** Structured HTTP client failure whose message never contains credentials, URLs, or raw output. */
export class HttpSourceClientError extends Error {
  /** Stable failure code used for mapping to collection outcomes. */
  readonly code: HttpSourceClientErrorCode
  /** True when the failure is transient and may be retried. */
  readonly retryable: boolean

  /**
   * Create an HTTP client failure.
   * @param code - stable failure code.
   * @param message - secret-free diagnostic message.
   * @param options - optional error options and retry hint.
   */
  constructor(code: HttpSourceClientErrorCode, message: string, options?: ErrorOptions & { readonly retryable?: boolean }) {
    super(message, options)
    this.name = 'HttpSourceClientError'
    this.code = code
    this.retryable = options?.retryable ?? false
  }
}

/** One opened HTTP source client bound to a resolved endpoint specification. */
export interface HttpSourceClient {
  /**
   * Execute one bound read-only GET request.
   * @param request - bound path, query, and resource limits.
   * @returns response body, truncation, status, TLS verification, and attempt metadata.
   */
  execute(request: HttpBoundRequest): Promise<HttpExecutionResult>
  /** Release the underlying transport and concurrency slot. */
  close(): Promise<void>
}

/** Factory opening HTTP source clients from resolved endpoint specs. */
export interface HttpSourceClientFactory {
  /**
   * Open a client for one collection run.
   * @param spec - resolved endpoint, credential value, and limits.
   * @returns an opened client; the caller must close it.
   */
  create(spec: HttpRequestSpec): Promise<HttpSourceClient>
}

/** Input passed to a versioned HTTP response parser. */
export interface HttpParseInput {
  /** Raw response body treated as untrusted data, never as instructions. */
  readonly body: string
  /** Content type reported by the endpoint, when present. */
  readonly contentType: string | null
  /** Component mapping that defines required metrics and source reference. */
  readonly mapping: ComponentMappingManifest
  /** HTTP template version that produced the response. */
  readonly template: HttpTemplateConfig
}

/** Versioned parser turning an untrusted HTTP response into metric samples. */
export interface HttpOutputParser {
  /**
   * Parse a response body into metric samples.
   * @param input - raw body, content type, mapping, and template version.
   * @returns parsed metric samples; throw when the response cannot be parsed.
   */
  parse(input: HttpParseInput): readonly SystemMetricSampleInput[]
}

/** Registry resolving parsers by exact identifier and version. */
export interface HttpParserRegistry {
  /**
   * Resolve a parser for an exact identifier and version.
   * @param parserId - configured parser identifier.
   * @param parserVersion - configured parser version.
   * @returns the parser, or undefined when the version is not registered.
   */
  get(parserId: string, parserVersion: string): HttpOutputParser | undefined
}
