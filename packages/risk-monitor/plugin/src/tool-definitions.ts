/** Tool definitions that connect the eleven contract tools to the Host tool service. */
import { z } from 'zod'
import { HarnessError } from '@deepseek-ai/dsh-error'
import type { ToolService } from '@deepseek-ai/dsh-risk-monitor-application'
import type { ToolName } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { TOOL_INPUT_SCHEMAS, TOOL_NAMES } from '@deepseek-ai/dsh-risk-monitor-contracts'
import type { JsonSchemaNode, JsonSchemaType, ToolDefinition } from '@deepseek-ai/dsh-tools'

const JSON_SCHEMA_TYPES = ['object', 'array', 'string', 'number', 'integer', 'boolean', 'null'] as const
type JsonSchemaScalar = string | number | boolean | null

const TOOL_DESCRIPTIONS: Record<ToolName, string> = {
  collect_business_data: 'Collect business data for a configured source over a window or backfill range.',
  collect_system_metrics: 'Collect system metrics for configured targets and components.',
  collect_application_logs: 'Collect application logs from a configured log source.',
  calculate_metrics: 'Calculate configured metric profiles or metric keys over a window.',
  evaluate_risk_rules: 'Evaluate configured risk rules against a metric result or inspection cycle.',
  query_risks: 'Query risk events, risk cycles, attack events, or evidence references.',
  manage_action_proposals: 'Create or transition action proposals under the risk-monitor proposal catalog.',
  generate_risk_reports: 'Generate a risk report for a cycle, risk event, or ad hoc request.',
  get_monitor_health: 'Read risk-monitor plugin health, data-source coverage, and scheduler status.',
  query_task_status: 'Query the status of an asynchronous risk-monitor task.',
  query_application_logs: 'Query stored application log entries for a log source.',
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isScalar(value: unknown): value is JsonSchemaScalar {
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' || value === null
}

function isSchemaType(value: unknown): value is JsonSchemaType {
  return typeof value === 'string' && JSON_SCHEMA_TYPES.some(type => type === value)
}

function schemaError(message: string): HarnessError {
  return new HarnessError(message, 'RISK_MONITOR_TOOL_SCHEMA_INVALID')
}

function toJsonSchemaNode(value: unknown): JsonSchemaNode {
  if (!isRecord(value)) throw schemaError('Generated tool schema node is not an object')
  const node: JsonSchemaNode = {}
  if (isSchemaType(value.type)) node.type = value.type
  if (typeof value.description === 'string') node.description = value.description
  if (typeof value.title === 'string') node.title = value.title
  if (isRecord(value.properties)) {
    const properties: Record<string, JsonSchemaNode> = {}
    for (const [key, child] of Object.entries(value.properties)) {
      properties[key] = toJsonSchemaNode(child)
    }
    node.properties = properties
  }
  if (Array.isArray(value.required) && value.required.every((item): item is string => typeof item === 'string')) {
    node.required = [...value.required]
  }
  if (typeof value.additionalProperties === 'boolean') {
    node.additionalProperties = value.additionalProperties
  } else if (isRecord(value.additionalProperties)) {
    node.additionalProperties = true
  }
  if (isRecord(value.items)) node.items = toJsonSchemaNode(value.items)
  if (Array.isArray(value.enum)) {
    if (!value.enum.every(isScalar)) throw schemaError('Generated tool schema enum contains a non-scalar value')
    node.enum = [...value.enum]
  }
  if (isScalar(value.const)) node.const = value.const
  if (Array.isArray(value.oneOf) && value.oneOf.length >= 2) {
    node.oneOf = value.oneOf.map(toJsonSchemaNode)
  }
  return node
}

function inputSchema(name: ToolName): JsonSchemaNode {
  const generated: unknown = z.toJSONSchema(TOOL_INPUT_SCHEMAS[name], { io: 'input' })
  return toJsonSchemaNode(generated)
}

function renderValue(value: unknown): string {
  return JSON.stringify(value, null, 2)
}

/**
 * Build the eleven contract-backed business tool definitions.
 * @param toolService - invocation service enforcing readiness, validation, and audit.
 * @returns tool definitions in TOOL_NAMES order.
 */
export function createRiskMonitorToolDefinitions(toolService: ToolService): ToolDefinition[] {
  return TOOL_NAMES.map((name) => {
    const node = inputSchema(name)
    const parameters: Record<string, unknown> = Object.fromEntries(Object.entries(node))
    const definition: ToolDefinition = {
      name,
      description: TOOL_DESCRIPTIONS[name],
      parameters,
      output: {
        schema: { type: 'object', additionalProperties: true },
        render: (_args, value) => [{ type: 'text', text: renderValue(value) }],
      },
      execute: async (args, exec) => toolService.invoke(name, args, exec.agent?.id ?? 'unknown-session'),
    }
    return definition
  })
}
