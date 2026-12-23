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
  if (rows.length === 0) return null;
  const at = rows[0].revoked_at;
  return {
    at: at instanceof Date ? at.toISOString() : String(at),
    reason: rows[0].revocation_reason ?? null,
  };
}

/** Error code, status and text of a refusal because of a revoked DID. */
export const DID_REVOKED = {
  error: 'did_revoked',
  status: 403,
  detail: 'This DID has been revoked. Nothing is issued to it or accepted from it.',
} as const;
