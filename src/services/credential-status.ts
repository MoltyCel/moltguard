// Where a credential MoltGuard signs shows its revocation
// (docs/invariants/credential-names-status.md).
//
// Whoever checks a credential without asking us sees a revocation only in the
// list the credential names (W3C Bitstring Status List). moltrust-api keeps and
// signs these lists, for its own credentials and for ours
// (app/credential_revocation.py there). A position is reserved before we sign,
// and without one nothing is signed: that credential could not be revoked visibly.
import { INTERNAL_API } from '../lib/internal-api.js';
import { logInternal, Unavailable } from '../lib/internal-error.js';
import type { Revocation } from './revocation.js';

/** Defines the terms of the entries for credentials of the data model 1.1. */
export const STATUS_CONTEXT = 'https://www.w3.org/ns/credentials/status/v1';

export interface StatusEntry {
  id: string;
  type: 'BitstringStatusListEntry';
  statusPurpose: 'revocation' | 'suspension';
  statusListIndex: string;
  statusListCredential: string;
}

const LISTS = 'https://api.moltrust.ch/status-lists';
const ROUTES = `${INTERNAL_API}/internal/credential-status`;
const TIMEOUT_MS = 5_000;
/** Names per request that moltrust-api takes. */
const BATCH = 500;

async function ask(route: '/reserve' | '/revoked', body: object): Promise<any> {
  try {
    const res = await fetch(ROUTES + route, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`moltrust-api answered ${res.status}`);
    return await res.json();
  } catch (err) {
    throw new Unavailable('credential_status_unavailable',
      'The status list for credentials could not be reached, so nothing was issued. Try again later.',
      logInternal(`credential status ${route}`, err));
  }
}

const isEntry = (e: any, purpose: StatusEntry['statusPurpose']): e is StatusEntry =>
  e?.type === 'BitstringStatusListEntry' && e.statusPurpose === purpose
  && typeof e.statusListIndex === 'string' && /^\d+$/.test(e.statusListIndex)
  && typeof e.statusListCredential === 'string' && e.statusListCredential.startsWith(`${LISTS}/${purpose}/`)
  && e.id === `${e.statusListCredential}#${e.statusListIndex}`;

/**
 * The `credentialStatus` for a credential about to be signed for `subject`.
 * `reference` names it later where we do not keep the credential itself.
 */
export async function reserveStatus(subject: string, type: string, reference?: string): Promise<StatusEntry[]> {
  const answer = await ask('/reserve', {
    subject_did: subject, credential_type: type, ...(reference ? { reference } : {}),
  });
  const status = answer?.credentialStatus;
  if (!Array.isArray(status) || status.length !== 2
      || !isEntry(status[0], 'revocation') || !isEntry(status[1], 'suspension')) {
    throw new Error('moltrust-api reserved no usable status entry');
  }
  return status;
}

/**
 * Whether the credential itself was revoked, from the `credentialStatus` of its
 * signed payload. Null for one from before the lists, which names no status and
 * can only be revoked with the DID of its subject. A failed lookup throws.
 */
export async function credentialRevocationOf(credentialStatus: unknown): Promise<Revocation | null> {
  if (credentialStatus === undefined) return null;
  const entry = Array.isArray(credentialStatus)
    ? credentialStatus.find((e) => isEntry(e, 'revocation')) : undefined;
  if (!entry) throw new Error('a signed credential names no entry of our revocation list');
  const { revoked } = await ask('/revoked', { status_ids: [entry.id] });
  return revoked[entry.id] ?? null;
}

/** The revoked ones among the references given to reserveStatus(). A failed lookup throws. */
export async function revokedReferences(references: string[]): Promise<Map<string, Revocation>> {
  const out = new Map<string, Revocation>();
  for (let i = 0; i < references.length; i += BATCH) {
    const { revoked } = await ask('/revoked', { references: references.slice(i, i + BATCH) });
    for (const [reference, revocation] of Object.entries(revoked)) out.set(reference, revocation as Revocation);
  }
  return out;
}
