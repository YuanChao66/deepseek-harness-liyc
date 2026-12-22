import { z } from 'zod'

/**
 * Tool-level error codes and whether the caller may retry the same request.
 * The fifteen codes are frozen by the risk-monitor contract baseline.
 */
export const TOOL_ERROR_CODES = {
  VALIDATION_ERROR: false,
  AUTHORIZATION_ERROR: false,
  NOT_FOUND: false,
  CONFLICT: false,
  IDEMPOTENCY_CONFLICT: false,
  REPLAY_DETECTED: false,
  TASK_NOT_FOUND: false,
  TASK_TYPE_UNSUPPORTED: false,
  CURSOR_INVALID: false,
  LIMIT_EXCEEDED: false,
  DEADLINE_EXCEEDED: true,
  PLUGIN_NOT_READY: true,
  PERSISTENCE_ERROR: true,
  RATE_LIMITED: true,
  INTERNAL_ERROR: true,
} as const

/** A tool-level error code. */
export type ToolErrorCode = keyof typeof TOOL_ERROR_CODES

/** Tool-level error codes in declaration order. */
export const TOOL_ERROR_CODE_VALUES = Object.keys(TOOL_ERROR_CODES) as ToolErrorCode[]

/** Zod schema for a tool-level error code. */
export const toolErrorCodeSchema = z.enum(
  TOOL_ERROR_CODE_VALUES as [ToolErrorCode, ...ToolErrorCode[]],
)

/**
 * Task- and cycle-level failure reasons. These ride in `taskStatus.error` and
 * `data.error` instead of the tool envelope, so `ok` stays true for a
 * successfully observed task failure.
 */
export const TASK_FAILURE_REASONS = [
  'DATA_SOURCE_NOT_ALLOWED',
  'DATA_SOURCE_UNAVAILABLE',
  'QUERY_TIMEOUT',
  'DEADLINE_EXCEEDED',
  'CHECKPOINT_CONFLICT',
  'PERSISTENCE_FAILED',
  'CONFIG_SNAPSHOT_MISSING',
  'CANCELLED_BY_OPERATOR',
  'CYCLE_WINDOW_CONFLICT',
  'PARTIAL_COVERAGE',
  'ROW_LIMIT',
  'PARSE_FAILED',
  'UNKNOWN',
] as const

/** A task- or cycle-level failure reason. */
export type TaskFailureReason = (typeof TASK_FAILURE_REASONS)[number]

/** Zod schema for a task- or cycle-level failure reason. */
export const taskFailureReasonSchema = z.enum(TASK_FAILURE_REASONS)

/** Zod schema for a list of task- or cycle-level failure reasons. */
export const taskFailureReasonsSchema = z.array(taskFailureReasonSchema)

/** Zod schema for a task- or cycle-level error object. */
export const taskErrorSchema = z.strictObject({
  code: z.string().min(1),
  message: z.string().min(1),
  reasons: taskFailureReasonsSchema,
})

/** A task- or cycle-level error object. */
export type TaskError = z.infer<typeof taskErrorSchema>

/**
 * Report whether a tool-level error code permits retrying the same request.
 * @param code - Tool-level error code to classify.
 * @returns True when the contract marks the error retryable.
 */
export function isRetryableErrorCode(code: ToolErrorCode): boolean {
  return TOOL_ERROR_CODES[code]
}
