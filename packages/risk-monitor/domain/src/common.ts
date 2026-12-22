import { z } from 'zod'
import {
  COLLECTION_STATUSES,
  DATA_QUALITY_STATUSES,
  PII_LEVELS,
  REDACTION_LEVELS,
  type CollectionStatus,
  type DataQualityStatus,
  type PiiLevel,
  type RedactionLevel,
} from './enums.ts'

/** Schema-version string carried by every persisted object. */
export const CONTRACT_SCHEMA_VERSION = '1.0'

/** Schema for the risk-monitor contract version carried on objects. */
export const schemaVersionSchema = z.string().min(1)

/** Schema for a non-empty opaque identifier or logical name. */
export const idSchema = z.string().min(1)

/** Schema for a UTC ISO-8601 timestamp. */
export const isoDateTimeSchema = z.iso.datetime()

/** Schema for a UTF-8 SHA-256 hash rendered as lowercase hex. */
export const sha256HexSchema = z.string().regex(/^[0-9a-f]{64}$/u, 'Expected a lowercase SHA-256 hex digest')

/** Schema for a decimal string used for money and exact metric values. */
export const decimalStringSchema = z.string().regex(/^-?\d+(?:\.\d+)?$/u, 'Expected a decimal string')

/** Schema for a half-open UTC window `[start, end)`. */
export const windowSchema = z
  .strictObject({ start: isoDateTimeSchema, end: isoDateTimeSchema })
  .refine(window => window.start < window.end, { message: 'window.start must be earlier than window.end', path: ['end'] })

/** A half-open UTC window. */
export type Window = z.infer<typeof windowSchema>

/** Schema for a PII level. */
export const piiLevelSchema = z.enum(PII_LEVELS)
/** PII level. */
export type PiiLevelValue = PiiLevel

/** Schema for a query redaction level. */
export const redactionLevelSchema = z.enum(REDACTION_LEVELS)
/** Query redaction level. */
export type RedactionLevelValue = RedactionLevel

/** Schema for a data-quality status. */
export const dataQualityStatusSchema = z.enum(DATA_QUALITY_STATUSES)
/** Data-quality status. */
export type DataQualityStatusValue = DataQualityStatus

/** Schema for a data-quality record. */
export const dataQualitySchema = z.strictObject({
  status: dataQualityStatusSchema,
  completeness: z.number().min(0).max(1).nullable().optional(),
  freshness: z
    .strictObject({ latestSourceAt: isoDateTimeSchema, maxAgeMs: z.number().int().nonnegative() })
    .nullable()
    .optional(),
  parseErrorRate: z.number().min(0).max(1).nullable().optional(),
  missingFields: z.array(z.string()),
  reasons: z.array(z.string()),
  sampledAt: isoDateTimeSchema,
})

/** Data-quality record. */
export type DataQuality = z.infer<typeof dataQualitySchema>

/** Schema for a collection status. */
export const collectionStatusSchema = z.strictObject({
  status: z.enum(COLLECTION_STATUSES),
  coveredCount: z.number().int().nonnegative(),
  expectedCount: z.number().int().nonnegative(),
  reasons: z.array(z.string()),
  lastUpdatedAt: isoDateTimeSchema,
})

/** Collection status. */
export type CollectionStatusValue = z.infer<typeof collectionStatusSchema>

/** Schema for a collection status enum value. */
export const collectionStatusValueSchema = z.enum(COLLECTION_STATUSES)
/** Collection status enum value. */
export type CollectionStatusEnum = CollectionStatus

/** Schema for an event or metric source reference. */
export const sourceReferenceSchema = z.strictObject({
  table: z.string().min(1).optional(),
  primaryKey: z.array(z.string().min(1)).optional(),
  logSourceId: z.string().min(1).optional(),
  sourceVersion: z.string().min(1).optional(),
})

/** Source reference. */
export type SourceReference = z.infer<typeof sourceReferenceSchema>

/** Schema for a free-form `sourceVersions` map (source, rule set, metric, formula versions). */
export const sourceVersionsSchema = z.record(z.string(), z.string())

/** Schema for a list of string references. */
export const stringListSchema = z.array(z.string().min(1))

/** DSH POSIX credential reference name pattern: a reference only, never a secret value. */
export const credentialReferenceNamePattern = /^[A-Za-z_][A-Za-z0-9_]*$/

/** Schema for a DSH POSIX credential reference name. */
export const credentialReferenceNameSchema = z.string().regex(credentialReferenceNamePattern, 'Expected a DSH POSIX credential reference name')

/** Schema for an entity-scope filter. */
export const entityScopeSchema = z.strictObject({
  subjectType: z.string().min(1).optional(),
  subjectIds: z.array(z.string().min(1)).optional(),
})

/** Entity-scope filter. */
export type EntityScope = z.infer<typeof entityScopeSchema>

/** Schema for a subject scope used by collection tools. */
export const subjectScopeSchema = entityScopeSchema

/** Subject scope. */
export type SubjectScope = EntityScope

/** Schema for a config snapshot reference. */
export const configSnapshotIdSchema = idSchema.nullable()

/** Schema for an audit reference. */
export const auditRefSchema = idSchema

/** Required fields shared by every persisted object (03 §4.1). */
export const persistedCommonFields = {
  schemaVersion: schemaVersionSchema,
  createdAt: isoDateTimeSchema,
  updatedAt: isoDateTimeSchema,
  piiLevel: piiLevelSchema,
  auditRef: idSchema,
} as const

/** Optional fields shared by every persisted object (03 §4.1). */
export const persistedOptionalFields = {
  configSnapshotId: configSnapshotIdSchema.optional(),
  sourceVersions: sourceVersionsSchema.optional(),
  dataQuality: dataQualitySchema.optional(),
} as const
