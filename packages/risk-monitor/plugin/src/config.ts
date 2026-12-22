/** Host plugin configuration schema and strict runtime fields. */
import z from '@deepseek-ai/schemastery'
import {
  ADMIN_AUTH_MODES,
  ADMIN_OPERATION_TYPES,
  LOG_LEVELS,
  type DshAdminConfig,
  type DshRuntimeConfig,
} from '@deepseek-ai/dsh-risk-monitor-contracts'

/** Host plugin configuration; business rules and thresholds are rejected during runtime configuration resolution. */
export interface Config {
  /** Whether the Host plugin starts its runtime lifecycle. */
  enabled: boolean
  /** Data directory guarded by the single-instance lock. */
  dataDir: string
  /** SQLite database path owned by the Host plugin. */
  sqlitePath: string
  /** Business YAML configuration path validated during startup. */
  businessConfigPath: string
  /** Scheduler lifecycle switch. */
  scheduler: {
    /** Whether the deterministic scheduler starts after recovery. */
    enabled: boolean
  }
  /** Administrator channel settings; never registered as Agent tools. */
  admin: {
    /** Authentication mode for administrator commands. */
    authMode: DshAdminConfig['authMode']
    /** Directory watched for administrator commands. */
    commandDir: string
    /** Operating-system ACL or signature identity scope. */
    acl: string
    /** Administrator operations accepted by the channel. */
    allowedCommands: DshAdminConfig['allowedCommands']
    /** Credential reference for signature verification, or null for OS ACL mode. */
    signingKeyRef: string | null
    /** Maximum accepted signing clock skew in seconds. */
    clockSkewSeconds: number
    /** Nonce retention duration in seconds. */
    nonceTtlSeconds: number
  }
  /** Notification target settings. */
  notification: {
    /** Agent session that receives risk-monitor notifications. */
    agentTarget: {
      /** Target session identifier. */
      sessionId: string
    }
  }
  /** Host log level. */
  logLevel: DshRuntimeConfig['logLevel']
  /** Structured JSONL log rotation and quota settings. */
  logging: {
    /** Maximum bytes per log file before rotation. */
    maxFileBytes: number
    /** Maximum retained rotated files including the current file. */
    maxFiles: number
  }
}

/** Loader schema for the Host plugin configuration. */
export const Config: z<Config> = z.object({
  enabled: z.boolean().required(),
  dataDir: z.string().min(1).required(),
  sqlitePath: z.string().min(1).required(),
  businessConfigPath: z.string().min(1).required(),
  scheduler: z.object({
    enabled: z.boolean().required(),
  }).required(),
  admin: z.object({
    authMode: z.union(ADMIN_AUTH_MODES).required(),
    commandDir: z.string().min(1).required(),
    acl: z.string().min(1).required(),
    allowedCommands: z.array(z.union(ADMIN_OPERATION_TYPES)).min(1).required(),
    signingKeyRef: z.union([z.string().min(1), z.const(null)]),
    clockSkewSeconds: z.number().step(1).min(1).default(300),
    nonceTtlSeconds: z.number().step(1).min(1).default(600),
  }).required(),
  notification: z.object({
    agentTarget: z.object({
      sessionId: z.string().min(1).required(),
    }).required(),
  }).required(),
  logLevel: z.union(LOG_LEVELS).required(),
  logging: z.object({
    maxFileBytes: z.number().step(1).min(1).required(),
    maxFiles: z.number().step(1).min(1).required(),
  }).required(),
})
