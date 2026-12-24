/**
 * Closed enumerations for the risk-monitor contracts. Every list is frozen by
 * the W0 contract baseline; extending a list requires a schema-version bump.
 */

/** Event source kinds allowed by the risk-monitor event contract. */
export const SOURCE_TYPES = ['MYSQL', 'SSH', 'HTTP', 'MYSQL_LOG_TABLE'] as const
/** Event source kind. */
export type SourceType = (typeof SOURCE_TYPES)[number]

/** Event discriminators. */
export const EVENT_TYPES = ['TRANSACTION', 'LOGIN', 'API_ACCESS', 'SYSTEM_METRIC', 'APPLICATION_LOG'] as const
/** Event discriminator. */
export type EventType = (typeof EVENT_TYPES)[number]

/** Event lifecycle statuses. */
export const EVENT_STATUSES = ['ACCEPTED', 'DUPLICATE', 'REJECTED', 'QUARANTINED', 'SUPERSEDED'] as const
/** Event lifecycle status. */
export type EventStatus = (typeof EVENT_STATUSES)[number]

/** Event lifecycle stage statuses. */
export const EVENT_LIFECYCLE_STATUSES = ['RECEIVED', 'PARSED', 'VALIDATED', 'NORMALIZED', 'DEDUPED', 'STORED', 'DROPPED', 'FAILED'] as const
/** Event lifecycle stage status. */
export type EventLifecycleStatus = (typeof EVENT_LIFECYCLE_STATUSES)[number]

/** PII handling levels persisted on risk-monitor objects. */
export const PII_LEVELS = ['NONE', 'MASKED', 'TOKENIZED'] as const
/** PII handling level. */
export type PiiLevel = (typeof PII_LEVELS)[number]

/** Data-quality statuses. */
export const DATA_QUALITY_STATUSES = ['NORMAL', 'STALE', 'PARTIAL', 'ERROR', 'INVALID'] as const
/** Data-quality status. */
export type DataQualityStatus = (typeof DATA_QUALITY_STATUSES)[number]

/** Collection statuses. */
export const COLLECTION_STATUSES = ['SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'TIMED_OUT', 'UNKNOWN'] as const
/** Collection status. */
export type CollectionStatus = (typeof COLLECTION_STATUSES)[number]

/** Task types. */
export const TASK_TYPES = ['COLLECTION', 'EVALUATION', 'REPORT', 'NOTIFICATION'] as const
/** Task type. */
export type TaskType = (typeof TASK_TYPES)[number]

/** Task statuses. */
export const TASK_STATUSES = ['QUEUED', 'RUNNING', 'SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'TIMED_OUT', 'UNKNOWN'] as const
/** Task status. */
export type TaskStatus = (typeof TASK_STATUSES)[number]

/** Collection modes. */
export const COLLECTION_MODES = ['WINDOW', 'BACKFILL'] as const
/** Collection mode. */
export type CollectionMode = (typeof COLLECTION_MODES)[number]

/** Inspection cycle statuses. */
export const INSPECTION_CYCLE_STATUSES = ['PENDING', 'RUNNING', 'SUCCEEDED', 'PARTIAL', 'FAILED', 'MISSED', 'CANCELLED', 'UNKNOWN'] as const
/** Inspection cycle status. */
export type InspectionCycleStatus = (typeof INSPECTION_CYCLE_STATUSES)[number]

/** Inspection cycle trigger types. */
export const CYCLE_TRIGGER_TYPES = ['SCHEDULE', 'BACKFILL', 'OPERATOR'] as const
/** Inspection cycle trigger type. */
export type CycleTriggerType = (typeof CYCLE_TRIGGER_TYPES)[number]

/** Inspection cycle creators. */
export const CYCLE_CREATORS = ['SCHEDULER', 'ADMIN', 'RECOVERY'] as const
/** Inspection cycle creator. */
export type CycleCreator = (typeof CYCLE_CREATORS)[number]

/** Risk types owned by the monitor. */
export const RISK_TYPES = ['BR-001', 'BR-002', 'BR-003', 'APP_LOG_ERROR'] as const
/** Risk type. */
export type RiskType = (typeof RISK_TYPES)[number]

/** Risk-cycle statuses. */
export const RISK_CYCLE_STATUSES = ['PENDING', 'NORMAL', 'TRIGGERED', 'ONGOING', 'RECOVERED', 'UNKNOWN'] as const
/** Risk-cycle status. */
export type RiskCycleStatus = (typeof RISK_CYCLE_STATUSES)[number]

/** Risk-cycle closure sources. */
export const CLOSURE_SOURCES = ['AUTO_RECOVERY', 'MANUAL_CLOSE', 'UNKNOWN_RESOLVE'] as const
/** Risk-cycle closure source. */
export type ClosureSource = (typeof CLOSURE_SOURCES)[number]

/** Risk-cycle reopen sources. */
export const REOPEN_SOURCES = ['MANUAL_REOPEN', 'AUTO_DETECTION'] as const
/** Risk-cycle reopen source. */
export type ReopenSource = (typeof REOPEN_SOURCES)[number]

/** Severity levels derived from scores. */
export const SEVERITIES = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const
/** Severity level. */
export type Severity = (typeof SEVERITIES)[number]

/** Attack-event statuses (derived from linked risk cycles). */
export const ATTACK_EVENT_STATUSES = ['ACTIVE', 'RESOLVED', 'UNKNOWN'] as const
/** Attack-event status. */
export type AttackEventStatus = (typeof ATTACK_EVENT_STATUSES)[number]

/** Attack-event link sources. */
export const ATTACK_LINK_SOURCES = ['AUTO', 'MANUAL'] as const
/** Attack-event link source. */
export type AttackLinkSource = (typeof ATTACK_LINK_SOURCES)[number]

/** Evidence kinds. */
export const EVIDENCE_TYPES = ['RULE_HIT', 'METRIC_SNAPSHOT', 'LOG_EXCERPT', 'DATA_QUALITY', 'MANUAL_RECORD'] as const
/** Evidence kind. */
export type EvidenceType = (typeof EVIDENCE_TYPES)[number]

/** Proposal statuses. */
export const PROPOSAL_STATUSES = ['GENERATED', 'SUBMITTED', 'WITHDRAWN', 'EXPIRED', 'SUPERSEDED'] as const
/** Proposal status. */
export type ProposalStatus = (typeof PROPOSAL_STATUSES)[number]

/** Proposal categories. */
export const PROPOSAL_CATEGORIES = ['ACCOUNT', 'NETWORK', 'API', 'INVESTIGATION', 'GENERAL'] as const
/** Proposal category. */
export type ProposalCategory = (typeof PROPOSAL_CATEGORIES)[number]

/** Proposal types. */
export const PROPOSAL_TYPES = [
  'LOGIN_ANOMALY_ALERT',
  'ACCOUNT_REVIEW',
  'ACCOUNT_LOCK',
  'DEVICE_RESTRICT',
  'MFA_ENHANCE',
  'IP_BLOCK',
  'RATE_LIMIT',
  'API_PAUSE',
  'AUTH_ENHANCE',
  'SUBJECT_RESTRICT',
  'SECURITY_INVESTIGATION',
  'SUPPRESS',
  'ESCALATE',
  'NOTIFY',
] as const
/** Proposal type. */
export type ProposalType = (typeof PROPOSAL_TYPES)[number]

/** Allowed proposal types per category. */
export const PROPOSAL_TYPES_BY_CATEGORY: Readonly<Record<ProposalCategory, readonly ProposalType[]>> = {
  ACCOUNT: ['LOGIN_ANOMALY_ALERT', 'ACCOUNT_REVIEW', 'ACCOUNT_LOCK', 'DEVICE_RESTRICT', 'MFA_ENHANCE'],
  NETWORK: ['IP_BLOCK'],
  API: ['RATE_LIMIT', 'API_PAUSE', 'AUTH_ENHANCE', 'SUBJECT_RESTRICT'],
  INVESTIGATION: ['SECURITY_INVESTIGATION'],
  GENERAL: ['SUPPRESS', 'ESCALATE', 'NOTIFY'],
}
/** Owning category for every closed proposal type. */
export const PROPOSAL_CATEGORY_BY_TYPE: Readonly<Record<ProposalType, ProposalCategory>> = {
  LOGIN_ANOMALY_ALERT: 'ACCOUNT',
  ACCOUNT_REVIEW: 'ACCOUNT',
  ACCOUNT_LOCK: 'ACCOUNT',
  DEVICE_RESTRICT: 'ACCOUNT',
  MFA_ENHANCE: 'ACCOUNT',
  IP_BLOCK: 'NETWORK',
  RATE_LIMIT: 'API',
  API_PAUSE: 'API',
  AUTH_ENHANCE: 'API',
  SUBJECT_RESTRICT: 'API',
  SECURITY_INVESTIGATION: 'INVESTIGATION',
  SUPPRESS: 'GENERAL',
  ESCALATE: 'GENERAL',
  NOTIFY: 'GENERAL',
}

/** Agent-callable proposal operations. */
export const PROPOSAL_OPERATION_TYPES = ['CREATE_DRAFT', 'SUBMIT', 'WITHDRAW', 'APPEND_VERSION'] as const
/** Agent-callable proposal operation. */
export type ProposalOperationType = (typeof PROPOSAL_OPERATION_TYPES)[number]

/** Manual review outcomes. */
export const PROPOSAL_REVIEW_OUTCOMES = ['ACKNOWLEDGED', 'DISMISSED', 'NEEDS_MORE_INFO'] as const
/** Manual review outcome. */
export type ProposalReviewOutcome = (typeof PROPOSAL_REVIEW_OUTCOMES)[number]

/** Report types. */
export const REPORT_TYPES = ['CYCLE_REPORT', 'RISK_REPORT', 'AD_HOC_REPORT'] as const
/** Report type. */
export type ReportType = (typeof REPORT_TYPES)[number]

/** Report formats. */
export const REPORT_FORMATS = ['JSON', 'MARKDOWN'] as const
/** Report format. */
export type ReportFormat = (typeof REPORT_FORMATS)[number]

/** Report consistency levels. */
export const CONSISTENCY_LEVELS = ['POINT_IN_TIME', 'BEST_EFFORT', 'PARTIAL'] as const
/** Report consistency level. */
export type ConsistencyLevel = (typeof CONSISTENCY_LEVELS)[number]

/** Report statuses. */
export const REPORT_STATUSES = ['GENERATED', 'PARTIAL', 'FAILED'] as const
/** Report status. */
export type ReportStatus = (typeof REPORT_STATUSES)[number]

/** Notification types. */
export const NOTIFICATION_TYPES = ['CYCLE_COMPLETED', 'RISK_ALERT', 'COVERAGE_ALERT', 'DELIVERY_FAILURE'] as const
/** Notification type. */
export type NotificationType = (typeof NOTIFICATION_TYPES)[number]

/** Delivery channels. */
export const DELIVERY_CHANNELS = ['WEBHOOK', 'AGENT_SESSION'] as const
/** Delivery channel. */
export type DeliveryChannel = (typeof DELIVERY_CHANNELS)[number]

/** Delivery statuses. */
export const DELIVERY_STATUSES = ['PENDING', 'SENDING', 'SENT', 'FAILED', 'UNKNOWN', 'DEAD_LETTER'] as const
/** Delivery status. */
export type DeliveryStatus = (typeof DELIVERY_STATUSES)[number]

/** Delivery-attempt results. */
export const DELIVERY_ATTEMPT_RESULTS = ['SENT', 'FAILED', 'UNKNOWN'] as const
/** Delivery-attempt result. */
export type DeliveryAttemptResult = (typeof DELIVERY_ATTEMPT_RESULTS)[number]

/** Outbox statuses. */
export const OUTBOX_STATUSES = ['PENDING', 'PROCESSING', 'SENT', 'FAILED', 'UNKNOWN'] as const
/** Outbox status. */
export type OutboxStatus = (typeof OUTBOX_STATUSES)[number]

/** Inbox statuses. */
export const INBOX_STATUSES = ['RECEIVED', 'PROCESSED', 'DUPLICATE', 'FAILED'] as const
/** Inbox status. */
export type InboxStatus = (typeof INBOX_STATUSES)[number]

/** Host admin command operations. */
export const ADMIN_OPERATION_TYPES = [
  'PROPOSAL_REVIEW_RECORD',
  'RISK_CYCLE_CLOSE',
  'RISK_CYCLE_REOPEN',
  'RISK_CYCLE_OBSERVE_START',
  'UNKNOWN_RESOLVE',
  'CYCLE_CATCHUP',
  'TASK_CANCEL',
  'CONFIG_RELOAD',
  'CONFIG_ROLLBACK',
] as const
/** Host admin command operation. */
export type AdminOperationType = (typeof ADMIN_OPERATION_TYPES)[number]

/** Host admin authentication modes. */
export const ADMIN_AUTH_MODES = ['SIGNATURE', 'OS_ACL'] as const
/** Host admin authentication mode. */
export type AdminAuthMode = (typeof ADMIN_AUTH_MODES)[number]

/** Admin command processing statuses. */
export const ADMIN_COMMAND_STATUSES = ['RECEIVED', 'PROCESSING', 'COMPLETED', 'REJECTED', 'UNKNOWN'] as const
/** Admin command processing status. */
export type AdminCommandStatus = (typeof ADMIN_COMMAND_STATUSES)[number]

/** Audit actor types. */
export const AUDIT_ACTOR_TYPES = ['AGENT', 'ADMIN', 'SYSTEM'] as const
/** Audit actor type. */
export type AuditActorType = (typeof AUDIT_ACTOR_TYPES)[number]

/** Audit result statuses. */
export const AUDIT_RESULT_STATUSES = ['SUCCESS', 'REJECTED', 'FAILED', 'UNKNOWN'] as const
/** Audit result status. */
export type AuditResultStatus = (typeof AUDIT_RESULT_STATUSES)[number]

/** Config-snapshot statuses. */
export const CONFIG_SNAPSHOT_STATUSES = ['ACTIVE', 'SUPERSEDED', 'ROLLED_BACK'] as const
/** Config-snapshot status. */
export type ConfigSnapshotStatus = (typeof CONFIG_SNAPSHOT_STATUSES)[number]

/** Risk query targets. */
export const QUERY_TYPES = ['RISK_EVENT', 'RISK_CYCLE', 'ATTACK_EVENT', 'EVIDENCE_REF'] as const
/** Risk query target. */
export type QueryType = (typeof QUERY_TYPES)[number]

/** Risk query sort orders. */
export const QUERY_SORTS = ['UPDATED_DESC', 'CREATED_DESC', 'SEVERITY_DESC'] as const
/** Risk query sort order. */
export type QuerySort = (typeof QUERY_SORTS)[number]

/** Query redaction levels. */
export const REDACTION_LEVELS = ['NONE', 'PARTIAL', 'TOKENIZED'] as const
/** Query redaction level. */
export type RedactionLevel = (typeof REDACTION_LEVELS)[number]

/** Monitor health states. */
export const HEALTH_STATUSES = ['HEALTHY', 'DEGRADED', 'UNHEALTHY', 'UNKNOWN'] as const
/** Monitor health state. */
export type HealthStatus = (typeof HEALTH_STATUSES)[number]

/** Coverage statuses. */
export const COVERAGE_STATUSES = ['NOT_CONFIGURED', 'NOT_ENABLED', 'COLLECTION_FAILED', 'STALE', 'RULE_MISSING', 'NORMAL'] as const
/** Coverage status. */
export type CoverageStatus = (typeof COVERAGE_STATUSES)[number]

/** Monitored infrastructure components. */
export const COMPONENTS = ['JAVA', 'TOMCAT', 'REDIS', 'MYSQL', 'NGINX', 'DOCKER', 'ZOOKEEPER', 'APACHE'] as const
/** Monitored infrastructure component. */
export type Component = (typeof COMPONENTS)[number]

/** Application log levels. */
export const LOG_LEVELS = ['TRACE', 'DEBUG', 'INFO', 'WARN', 'ERROR', 'FATAL'] as const
/** Application log level. */
export type LogLevel = (typeof LOG_LEVELS)[number]

/** Metric definition types. */
export const METRIC_TYPES = ['COUNTER', 'GAUGE', 'RATE', 'RATIO', 'DISTRIBUTION', 'DERIVED'] as const
/** Metric definition type. */
export type MetricType = (typeof METRIC_TYPES)[number]

/** Metric aggregation modes. */
export const METRIC_AGGREGATIONS = ['SUM', 'AVG', 'MAX', 'MIN', 'COUNT', 'RATE', 'RATIO', 'P50', 'P90', 'P95', 'P99'] as const
/** Metric aggregation mode. */
export type MetricAggregation = (typeof METRIC_AGGREGATIONS)[number]

/** Window-aggregate DSL aggregation modes (adds distinct count). */
export const WINDOW_AGGREGATIONS = ['SUM', 'AVG', 'MAX', 'MIN', 'COUNT', 'DISTINCT_COUNT', 'RATE', 'P50', 'P90', 'P95', 'P99'] as const
/** Window-aggregate DSL aggregation mode. */
export type WindowAggregation = (typeof WINDOW_AGGREGATIONS)[number]

/** Metric definition statuses. */
export const METRIC_DEFINITION_STATUSES = ['ACTIVE', 'DEPRECATED'] as const
/** Metric definition status. */
export type MetricDefinitionStatus = (typeof METRIC_DEFINITION_STATUSES)[number]

/** Metric value representations: JSON number or fixed-point decimal string. */
export const METRIC_VALUE_FORMATS = ['NUMBER', 'DECIMAL_STRING'] as const
/** Metric value representation. */
export type MetricValueFormat = (typeof METRIC_VALUE_FORMATS)[number]

/** Rule-set statuses. */
export const RULE_SET_STATUSES = ['DRAFT', 'ACTIVE', 'RETIRED'] as const
/** Rule-set status. */
export type RuleSetStatus = (typeof RULE_SET_STATUSES)[number]

/** Rule categories. */
export const RULE_CATEGORIES = ['BR-001', 'BR-002', 'BR-003', 'APP_LOG_ERROR'] as const
/** Rule category. */
export type RuleCategory = (typeof RULE_CATEGORIES)[number]

/** Rule evaluation statuses. */
export const EVALUATION_STATUSES = ['HIT', 'NO_HIT', 'INSUFFICIENT_DATA'] as const
/** Rule evaluation status. */
export type EvaluationStatus = (typeof EVALUATION_STATUSES)[number]

/** Transaction statuses. */
export const TRANSACTION_STATUSES = ['SUCCESS', 'FAILED', 'PENDING', 'PROCESSING', 'REVERSED', 'REFUNDED', 'CANCELLED', 'UNKNOWN'] as const
/** Transaction status. */
export type TransactionStatus = (typeof TRANSACTION_STATUSES)[number]

/** Transaction types. */
export const TRANSACTION_TYPES = ['DEBIT', 'CREDIT', 'TRANSFER', 'REFUND', 'CHARGEBACK', 'ADJUSTMENT'] as const
/** Transaction type. */
export type TransactionType = (typeof TRANSACTION_TYPES)[number]

/** Login authentication results. */
export const AUTH_RESULTS = ['SUCCESS', 'AUTH_FAILURE', 'ACCOUNT_REJECTED', 'MFA_FAILURE', 'CAPTCHA_FAILURE', 'SYSTEM_FAILURE', 'NETWORK_FAILURE', 'UNKNOWN'] as const
/** Login authentication result. */
export type AuthResult = (typeof AUTH_RESULTS)[number]

/** API request stages. */
export const REQUEST_STAGES = ['REQUEST_RECEIVED', 'AUTHENTICATED', 'BUSINESS_STARTED', 'BUSINESS_COMPLETED'] as const
/** API request stage. */
export type RequestStage = (typeof REQUEST_STAGES)[number]

/** Host admin channel operations. */
export const ADMIN_CHANNEL_OPERATIONS = ADMIN_OPERATION_TYPES

/** Comparison operators used by rule AST nodes. */
export const COMPARE_OPERATORS = ['eq', 'ne', 'gt', 'gte', 'lt', 'lte'] as const
/** Comparison operator. */
export type CompareOperator = (typeof COMPARE_OPERATORS)[number]

/** Sequence ordering modes. */
export const SEQUENCE_ORDERS = ['ORDERED', 'ANY_ORDER'] as const
/** Sequence ordering mode. */
export type SequenceOrder = (typeof SEQUENCE_ORDERS)[number]

/** Interval statistics. */
export const INTERVAL_STATISTICS = ['P50', 'P90', 'P95', 'P99', 'MAX', 'MIN', 'AVG'] as const
/** Interval statistic. */
export type IntervalStatistic = (typeof INTERVAL_STATISTICS)[number]

/** Operation-combination modes. */
export const OPERATION_COMBINATION_MODES = ['ALL', 'ANY'] as const
/** Operation-combination mode. */
export type OperationCombinationMode = (typeof OPERATION_COMBINATION_MODES)[number]

/** Operation-flow violation kinds. */
export const OPERATION_FLOW_VIOLATIONS = ['MISSING_REQUIRED', 'OUT_OF_ORDER', 'UNEXPECTED_OPERATION', 'EXCESS_COUNT'] as const
/** Operation-flow violation kind. */
export type OperationFlowViolation = (typeof OPERATION_FLOW_VIOLATIONS)[number]

/** Operation-flow grouping dimensions. */
export const OPERATION_GROUP_BY = ['SUBJECT', 'ACCOUNT', 'DEVICE'] as const
/** Operation-flow grouping dimension. */
export type OperationGroupBy = (typeof OPERATION_GROUP_BY)[number]

/** Typed constant kinds for rule AST nodes. */
export const CONSTANT_TYPES = ['STRING', 'NUMBER', 'BOOLEAN'] as const
/** Typed constant kind. */
export type ConstantType = (typeof CONSTANT_TYPES)[number]

/** Rule AST node types. */
export const RULE_AST_NODE_TYPES = [
  'all',
  'any',
  'not',
  'compare',
  'between',
  'in',
  'exists',
  'windowAggregate',
  'historicalMean',
  'movingAverage',
  'sequence',
  'interval',
  'operationCombination',
  'operationFlow',
  'threshold',
  'constant',
  'metricRef',
] as const
/** Rule AST node type. */
export type RuleAstNodeType = (typeof RULE_AST_NODE_TYPES)[number]

/** Baseline freeze policies for configured historical baselines. */
export const BASELINE_FREEZE_POLICIES = ['FREEZE_ON_ACTIVE_RISK', 'NONE'] as const
/** Baseline freeze policy. */
export type BaselineFreezePolicy = (typeof BASELINE_FREEZE_POLICIES)[number]

/** Baseline exclusion policies for windows flagged as abnormal. */
export const BASELINE_EXCLUSION_POLICIES = ['EXCLUDE_FLAGGED_ABNORMAL', 'NONE'] as const
/** Baseline exclusion policy. */
export type BaselineExclusionPolicy = (typeof BASELINE_EXCLUSION_POLICIES)[number]
