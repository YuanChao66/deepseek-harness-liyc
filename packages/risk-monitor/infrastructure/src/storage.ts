/**
 * Compatibility entry point for the authoritative SQLite persistence adapter.
 * Prefer importing from persistence.ts in new code.
 */
export {
  SqlitePersistenceAdapter,
  SqlitePersistenceAdapter as SqliteBootstrapStorageAdapter,
  type SqlitePersistenceOptions,
} from './persistence.ts'
