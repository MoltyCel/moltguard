// Whether the registry has revoked a DID.
//
// `agents.revoked_at` is the one place a revocation lives; moltrust-api reads it
// through app/revocation.py. The registry keeps the public key of a revoked DID,
// so a signature that verifies says nothing about it.
import { query } from './db.js';

export interface Revocation {
  /** RFC 3339. */
  at: string;
  reason: string | null;
}

/**
 * `{ at, reason }` when `did` is revoked, null when it is not or is unknown.
 * A failed lookup throws. A caller must not read it as "not revoked".
 */
export async function revocationOf(did: string): Promise<Revocation | null> {
  const { rows } = await query(
    'SELECT revoked_at, revocation_reason FROM agents WHERE did = $1 AND revoked_at IS NOT NULL',
    [did],
  );
  return rows.length === 0 ? null : revocationIn(rows[0]);
}

/**
 * The revoked ones among `dids`, with one query. A DID without an entry is not
 * revoked or unknown. Null, for a record bound to no DID, is skipped. A failed
 * lookup throws, as above.
 */
export async function revocationsAmong(dids: (string | null)[]): Promise<Map<string | null, Revocation>> {
  const asked = [...new Set(dids.filter((d) => d !== null))];
  if (asked.length === 0) return new Map();
  const { rows } = await query(
    'SELECT did, revoked_at, revocation_reason FROM agents WHERE did = ANY($1::text[]) AND revoked_at IS NOT NULL',
    [asked],
  );
  return new Map(rows.map((r) => [r.did, revocationIn(r)]));
}

function revocationIn(row: { revoked_at: unknown; revocation_reason?: string | null }): Revocation {
  const at = row.revoked_at;
  return { at: at instanceof Date ? at.toISOString() : String(at), reason: row.revocation_reason ?? null };
}

/** Body of the 503 a route gives instead of a rating when the lookup failed. */
export const REVOCATION_UNAVAILABLE = {
  error: 'revocation_status_unavailable',
  message: 'The registry could not be asked whether this DID is revoked. Try again later.',
} as const;

/** Error code, status and text of a refusal because of a revoked DID. */
export const DID_REVOKED = {
  error: 'did_revoked',
  status: 403,
  detail: 'This DID has been revoked. Nothing is issued to it or accepted from it.',
} as const;
