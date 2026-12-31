// Envelope lookup for relying parties: credential id + DID -> envelope, or a
// refusal with a reason. Invariant: docs/invariants/envelope-lookup-bound.md.
//
// @moltrust/sdk asks this on behalf of a caller that names both the DID and
// the credential in request headers. An agent can name any credential, so the
// DID is part of the question and every check below runs before an envelope is
// returned. There is one `ok: true` result in this file.
import { isActive, validate } from '@moltrust/aae';
import type { AAE } from '@moltrust/aae';
import { verifyJWS } from './credential.js';
import { credentialRevocationOf } from './credential-status.js';
import { query } from './db.js';

export type EnvelopeRefusal =
  | 'credential_not_found'
  | 'holder_mismatch'
  | 'credential_revoked'
  | 'holder_revoked'
  | 'credential_unverifiable'
  | 'credential_expired'
  | 'no_envelope'
  | 'invalid_envelope'
  | 'inactive_envelope';

type RefusalStatus = 403 | 404 | 410 | 422;

export type EnvelopeLookup =
  | { ok: true; credentialId: string; did: string; authorizationEnvelope: AAE }
  | { ok: false; status: RefusalStatus; error: EnvelopeRefusal; message: string };

function refuse(status: RefusalStatus, error: EnvelopeRefusal, message: string): EnvelopeLookup {
  return { ok: false, status, error, message };
}

interface Found {
  subject: string;
  revoked: boolean;
  expiresAt: string | Date | null;
  envelope: unknown;
  /** Only for credentials held as a signed JWS: does it verify for this row? */
  signatureOk?: boolean;
}

const MAX_INT4 = 2147483647;
const ROW_NUMBER = /^[1-9][0-9]{0,9}$/;
const SKILL_HASH = /^sha256:[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * credentials.id is an integer column; any other form of value raises in Postgres.
 *
 * moltrust-api issues these credentials, and none of them carries an envelope.
 * The table has a column `authorization_envelope` that no code fills
 * (docs/invariants/db-columns-written.md), so it is not read.
 */
async function findCredential(id: number): Promise<Found | null> {
  if (id > MAX_INT4) return null;
  const { rows } = await query(
    'SELECT subject_did, revoked, expires_at FROM credentials WHERE id = $1',
    [id],
  );
  if (rows.length === 0) return null;
  return {
    subject: rows[0].subject_did,
    // Anything but a stated `false` counts as revoked.
    revoked: rows[0].revoked !== false,
    expiresAt: rows[0].expires_at,
    envelope: null,
  };
}

/**
 * A skill credential is named by its skill hash (unique per credential and
 * printed in it) or by its row id. The envelope is read from the signed
 * payload, never from the JSON next to it: only the payload is signed.
 */
async function findSkillCredential(column: 'skill_hash' | 'id', value: string): Promise<Found | null> {
  const { rows } = await query(
    'SELECT agent_did, credential FROM skill_credentials WHERE ' + column + ' = $1',
    [value],
  );
  if (rows.length === 0) return null;
  const subject = rows[0].agent_did;
  const jws = rows[0].credential?.proof?.jws;
  const { valid, payload } = verifyJWS(typeof jws === 'string' ? jws : '');
  return {
    subject,
    // Read from the signed payload. Without a valid signature there is no envelope either.
    revoked: valid && await credentialRevocationOf(payload?.credentialStatus) !== null,
    expiresAt: typeof payload?.exp === 'number' ? new Date(payload.exp * 1000) : null,
    envelope: payload?.vc?.authorizationEnvelope,
    signatureOk: valid && payload?.sub === subject && payload?.vc?.id === subject,
  };
}

async function find(credentialId: string): Promise<Found | null> {
  if (ROW_NUMBER.test(credentialId)) return findCredential(Number(credentialId));
  if (SKILL_HASH.test(credentialId)) return findSkillCredential('skill_hash', credentialId);
  if (UUID.test(credentialId)) return findSkillCredential('id', credentialId);
  return null;
}

async function didRevoked(did: string): Promise<boolean> {
  const { rows } = await query('SELECT revoked_at FROM agents WHERE did = $1', [did]);
  return rows.length > 0 && rows[0].revoked_at !== null;
}

/** Throws only when the database does; the route answers that with 503. */
export async function lookupEnvelope(credentialId: string, did: string): Promise<EnvelopeLookup> {
  const found = await find(credentialId);
  if (!found) {
    return refuse(404, 'credential_not_found', 'No credential with this id.');
  }
  // First, so that nothing else about the credential is told to a DID it was
  // not issued to.
  if (found.subject !== did) {
    return refuse(403, 'holder_mismatch', 'This credential was not issued to the requested DID.');
  }
  if (found.revoked) {
    return refuse(410, 'credential_revoked', 'This credential has been revoked.');
  }
  if (await didRevoked(did)) {
    return refuse(410, 'holder_revoked', 'The requested DID has been revoked.');
  }
  if (found.signatureOk === false) {
    return refuse(422, 'credential_unverifiable', 'The stored credential does not verify against the MolTrust key.');
  }
  // `!(a > now)` also refuses an unreadable date.
  if (found.expiresAt !== null && !(new Date(found.expiresAt).getTime() > Date.now())) {
    return refuse(410, 'credential_expired', 'This credential has expired.');
  }
  if (found.envelope === null || found.envelope === undefined) {
    return refuse(404, 'no_envelope', 'This credential carries no authorization envelope.');
  }
  if (!validate(found.envelope).valid) {
    return refuse(422, 'invalid_envelope', 'The stored envelope does not match the AAE schema.');
  }
  const envelope = found.envelope as AAE;
  if (envelope.validity.holderBinding !== did) {
    return refuse(403, 'holder_mismatch', 'The envelope is bound to another holder.');
  }
  if (!isActive(envelope)) {
    return refuse(410, 'inactive_envelope', 'The envelope is expired or not yet valid.');
  }
  return { ok: true, credentialId, did, authorizationEnvelope: envelope };
}

/** The credential is over, or never had an envelope: it says nothing about its holder. */
const NOT_IN_FORCE: ReadonlySet<EnvelopeRefusal> = new Set([
  'no_envelope', 'credential_expired', 'inactive_envelope',
]);

/**
 * The envelope an agent acts under, for a caller that knows only the DID: the
 * newest stored credential that is in force decides. null means there is none.
 * A refusal means there is one and it must not be used (signature, schema,
 * holder, revoked DID); the caller must not treat that as "no envelope".
 */
export async function envelopeHeldBy(did: string): Promise<EnvelopeLookup | null> {
  const { rows } = await query(
    'SELECT skill_hash FROM skill_credentials WHERE agent_did = $1 ORDER BY issued_at DESC',
    [did],
  );
  for (const { skill_hash } of rows) {
    const found = await lookupEnvelope(skill_hash, did);
    if (found.ok || !NOT_IN_FORCE.has(found.error)) return found;
  }
  return null;
}
