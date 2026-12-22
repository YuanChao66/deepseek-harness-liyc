/**
 * SSH metric collection ports: pinned-endpoint connection specification,
 * bound command, execution result, and versioned output parser registry.
 * Transport values stay inside the application and infrastructure layers;
 * only logical target and component identifiers cross the tool boundary.
 */
import type { CommandTemplateConfig, ComponentMappingManifest } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { SystemMetricSampleInput } from './events.ts'

/** Resolved pinned SSH endpoint and transport limits for one collection run. */
export interface SshConnectionSpec {
  /** Logical endpoint reference; never the host address. */
  readonly endpointRef: string
  /** Resolved host name or IP address supplied only to the transport. */
  readonly host: string
  /** TCP port of the SSH service. */
  readonly port: number
  /** Optional login user name configured for the endpoint. */
  readonly username?: string | undefined
  /** Pinned SHA-256 host key fingerprints accepted for this endpoint. */
  readonly hostKeyFingerprints: readonly string[]
  /** Credential reference used for auditing; never the credential value. */
  readonly credentialRef: string
  /** Resolved credential value supplied only to the transport; never logged. */
  readonly credentialValue: string
  /** Connection timeout in milliseconds. */
  readonly connectTimeoutMs: number
  /** Maximum concurrent SSH connections across collection runs. */
  readonly maxConcurrentConnections: number
  /** Maximum connection or command attempts per collection run. */
  readonly maxAttempts: number
  /** Delay between attempts in milliseconds. */
  readonly retryBackoffMs: number
}

/** Command template bound to validated parameter values for one execution. */
export interface SshBoundCommand {
  /** Logical command template identifier. */
  readonly commandTemplateId: string
  /** Command template version fixed by the configuration snapshot. */
  readonly templateVersion: string
  /** Bound argv list; the executable is fixed and parameters are validated. */
  readonly argv: readonly string[]
  /** Command timeout in milliseconds. */
  readonly timeoutMs: number
  /** Maximum output bytes accepted from the command. */
  readonly maxBytes: number
}

/** Output and verification metadata of one SSH command execution. */
export interface SshExecutionResult {
  /** Standard output text truncated to the configured byte limit. */
  readonly stdout: string
  /** Standard error text truncated to the configured byte limit. */
  readonly stderr: string
  /** True when the output byte limit cut stdout or stderr short. */
  readonly truncated: boolean
  /** True when the server host key matched a pinned fingerprint. */
  readonly hostKeyVerified: boolean
  /** Pinned fingerprint that matched the server host key, when verified. */
  readonly matchedHostKeyFingerprint: string | null
  /** Number of connection or command attempts used. */
  readonly attempts: number
  /** Elapsed execution time in milliseconds. */
  readonly elapsedMs: number
}

/** Stable, secret-free failure codes raised by SSH source clients. */
export type SshSourceClientErrorCode =
  | 'CONNECT_FAILED'
  | 'TIMEOUT'
  | 'HOST_KEY_MISMATCH'
  | 'AUTHENTICATION_FAILED'
  | 'COMMAND_REJECTED'
  | 'OUTPUT_LIMIT'
  | 'EXEC_FAILED'
  | 'CONCURRENCY_LIMIT'

/** Structured SSH client failure whose message never contains credentials or raw output. */
export class SshSourceClientError extends Error {
  /** Stable failure code used for mapping to collection outcomes. */
  readonly code: SshSourceClientErrorCode
  /** True when the failure is transient and may be retried. */
  readonly retryable: boolean

  /**
   * Create an SSH client failure.
   * @param code - stable failure code.
   * @param message - secret-free diagnostic message.
   * @param options - optional error options and retry hint.
   */
  constructor(code: SshSourceClientErrorCode, message: string, options?: ErrorOptions & { readonly retryable?: boolean }) {
    super(message, options)
    this.name = 'SshSourceClientError'
    this.code = code
    this.retryable = options?.retryable ?? false
  }
}

/** One opened SSH source client bound to a resolved endpoint specification. */
export interface SshSourceClient {
  /**
   * Execute one bound read-only command.
   * @param command - bound argv and resource limits.
   * @returns output, truncation, host key verification, and attempt metadata.
   */
  execute(command: SshBoundCommand): Promise<SshExecutionResult>
  /** Release the underlying connection and concurrency slot. */
  close(): Promise<void>
}

/** Factory opening SSH source clients from resolved connection specs. */
export interface SshSourceClientFactory {
  /**
   * Open a client for one collection run.
   * @param spec - resolved endpoint, credential value, and limits.
   * @returns an opened client; the caller must close it.
   */
  create(spec: SshConnectionSpec): Promise<SshSourceClient>
}

/** Input passed to a versioned SSH output parser. */
export interface SshParseInput {
  /** Raw standard output treated as untrusted data, never as instructions. */
  readonly stdout: string
  /** Component mapping that defines required metrics and source reference. */
  readonly mapping: ComponentMappingManifest
  /** Command template version that produced the output. */
  readonly template: CommandTemplateConfig
}

/** Versioned parser turning untrusted command output into metric samples. */
export interface SshOutputParser {
  /**
   * Parse command output into metric samples.
   * @param input - raw output, mapping, and template version.
   * @returns parsed metric samples; throw when output cannot be parsed.
   */
  parse(input: SshParseInput): readonly SystemMetricSampleInput[]
}

/** Registry resolving parsers by exact identifier and version. */
export interface SshParserRegistry {
  /**
   * Resolve a parser for an exact identifier and version.
   * @param parserId - configured parser identifier.
   * @param parserVersion - configured parser version.
   * @returns the parser, or undefined when the version is not registered.
   */
  get(parserId: string, parserVersion: string): SshOutputParser | undefined
}
