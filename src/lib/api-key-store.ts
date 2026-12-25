/**
 * How the main API stores an API key, and the values a lookup has to try.
 *
 * moltrust-api owns the table `api_keys`; this service only reads it, in
 * services/plan-coverage.ts and services/free-tier.ts. `api_keys.key` holds
 * `sha256:` plus the unpadded base64url SHA-256 of the key, or, in a row that
 * was not converted yet, the key itself. Same rule as app/api_key_store.py
 * there; both test suites carry the same vector.
 *
 * The keys this service issues, `brands.api_key` and `hackathon_keys.api_key`,
 * are stored in the same form (docs/invariants/stored-keys-digest.md).
 */
import { createHash } from 'node:crypto';

export const STORED_PREFIX = 'sha256:';

export function storedForm(key: string): string {
  return STORED_PREFIX + createHash('sha256').update(key, 'utf8').digest('base64url');
}

/**
 * The column values that belong to a key, for `WHERE key = ANY($1::text[])`.
 * A value that carries the prefix is never looked up as presented: what the
 * table holds must not work as a key.
 */
export function lookupForms(key: string): string[] {
  if (!key) return [];
  return key.startsWith(STORED_PREFIX) ? [storedForm(key)] : [storedForm(key), key];
}
