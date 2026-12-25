// Holder binding checked before a paid issuance request is settled.
//
// The issuance routes refuse a request without proof that the caller holds the
// key registered for the subject DID (requireHolderBinding in the handler). The
// x402 middleware settles these routes before the handler runs, so a paid
// request without valid proof would be charged and then refused. This
// middleware runs in front of x402 and answers such a request first, so nothing
// is settled.
//
// It runs only when a payment header is present. An unpaid request keeps its
// 402: crawlers read the price from that answer and send no body.
//
// The check here does not consume the nonce. The handler still runs
// requireHolderBinding, which verifies again and marks the nonce used; this
// only decides whether the request is worth settling.
import { createPublicKey, verify } from 'node:crypto';
import type { MiddlewareHandler } from 'hono';
import { assessmentEnvelopeProblem } from '../lib/assessment-request.js';
import { holderProofText, MOLTRUST_AUDIENCE, type RoutePurpose } from '../lib/holder-proof.js';
import { logInternal } from '../lib/internal-error.js';
import { holderProofHowTo, nonceOnly } from '../services/challenge.js';
import { query } from '../services/db.js';
import { checkTrackRecord } from '../services/prediction-freshness.js';
import { refusePlatform } from '../services/prediction-platform.js';
import { DID_REVOKED, revocationOf } from '../services/revocation.js';
import { verifyPredictionWalletSignature } from '../services/wallet-proof.js';
import { normalizePath } from './x402-prices.js';

/** Issuance route → body field that names the credential subject. */
export const ISSUANCE_SUBJECT_FIELD: Readonly<Partial<Record<RoutePurpose, string>>> = {
  '/vc/skill/issue': 'authorDID',
  '/vc/prediction/issue': 'did',
  '/vc/buyer-agent/issue': 'agentDID',
  '/vc/travel-agent/issue': 'agentDID',
};

export type ProofCheck =
  | { ok: true }
  | { ok: false; error: string; status: number; detail: string };

/**
 * The checks of verifyBinding (services/challenge.ts) without the final
 * UPDATE that marks the nonce used. Same errors and status codes.
 */
export async function checkHolderProof(did: string, proof: unknown, purpose: RoutePurpose): Promise<ProofCheck> {
  const p = proof as { nonce?: unknown; signatureB64url?: unknown } | null | undefined;
  if (!p || typeof p.nonce !== 'string' || typeof p.signatureB64url !== 'string') {
    return { ok: false, error: 'proof_required', status: 401, detail: holderProofHowTo(purpose) };
  }

  const { rows } = await query(
    'SELECT id, did, expires_at, used FROM vc_challenges WHERE nonce = $1',
    [p.nonce],
  );
  if (rows.length === 0) {
    return { ok: false, error: 'nonce_not_found', status: 404, detail: 'Challenge nonce not found.' };
  }
  const challenge = rows[0];
  if (challenge.used) {
    return { ok: false, error: 'nonce_already_used', status: 409, detail: 'This nonce has already been consumed (replay protection).' };
  }
  if (new Date(challenge.expires_at) < new Date()) {
    return { ok: false, error: 'nonce_expired', status: 410, detail: 'Challenge nonce has expired. Request a new one.' };
  }
  if (challenge.did && challenge.did !== did) {
    return { ok: false, error: 'did_mismatch', status: 403, detail: 'Nonce was issued for a different DID.' };
  }

  const agent = await query('SELECT public_key_hex FROM agents WHERE did = $1', [did]);
  if (agent.rows.length === 0) {
    return { ok: false, error: 'did_not_found', status: 404, detail: 'DID is not registered in the agent registry.' };
  }
  const publicKeyHex = agent.rows[0].public_key_hex;
  if (!publicKeyHex) {
    return { ok: false, error: 'no_public_key', status: 404, detail: 'Agent has no public key registered. Register one first.' };
  }

  try {
    const publicKey = createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicKeyHex, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    const signature = Buffer.from(p.signatureB64url, 'base64url');
    const scope = { purpose, audience: MOLTRUST_AUDIENCE };
    const valid = verify(null, Buffer.from(holderProofText(scope, did, p.nonce), 'utf8'), publicKey, signature);
    if (!valid && verify(null, Buffer.from(p.nonce, 'hex'), publicKey, signature)) {
      return { ok: false, ...nonceOnly(scope) };
    }
    if (!valid) {
      return { ok: false, error: 'invalid_signature', status: 401, detail: 'Signature does not match the public key registered for this DID.' };
    }
  } catch (err) {
    const id = logInternal('issuance precheck: signature verification', err);
    return { ok: false, error: 'invalid_signature', status: 401, detail: `Signature verification failed. Reference: ${id}` };
  }
  if (await revocationOf(did)) return { ok: false, ...DID_REVOKED };
  return { ok: true };
}

function refuse(c: any, error: string, message: string, status: number, reason = 'holder_binding') {
  c.header('X-MolTrust-Charged', `no; reason=${reason}`);
  return c.json({ error, message, charged: false }, status as any);
}

export function issuanceProofPrecheck(): MiddlewareHandler {
  return async (c, next) => {
    if (c.req.method !== 'POST') return next();
    if (!c.req.header('PAYMENT-SIGNATURE') && !c.req.header('X-PAYMENT')) return next();

    let path: string;
    try {
      path = normalizePath(new URL(c.req.url).pathname);
    } catch {
      return next();
    }
    // No holder to prove here, but a refusal that has to come before settlement.
    if (path === '/api/credential/issue') {
      const problem = assessmentEnvelopeProblem(await c.req.json().catch(() => null));
      if (problem) return refuse(c, problem.error, `${problem.message} Nothing was charged.`, 400, problem.error);
      return next();
    }

    const purpose = path as RoutePurpose; // only the paths in the table go on
    const field = ISSUANCE_SUBJECT_FIELD[purpose];
    if (!field) return next();

    const body = await c.req.json().catch(() => null);
    const b = body && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
    const did = b[field];
    if (typeof did !== 'string' || !did) {
      return refuse(c, 'missing_field', `${field} is required: the credential is issued to this DID. Nothing was charged.`, 400);
    }

    if (path === '/vc/prediction/issue') {
      const address = b.address;
      if (typeof address !== 'string' || !/^0x[a-fA-F0-9]{40}$/.test(address)) {
        return refuse(c, 'missing_field', 'address required (0x followed by 40 hex characters). Nothing was charged.', 400);
      }
      const refused = refusePlatform(b.platform);
      if (refused) return refuse(c, refused.error, `${refused.message} Nothing was charged.`, 400, 'platform');
      const nonce = (b.proof as { nonce?: unknown } | undefined)?.nonce;
      const wallet = await verifyPredictionWalletSignature('issue', address, did, nonce, b.walletSignature);
      if (!wallet.ok) return refuse(c, wallet.error, `${wallet.detail} Nothing was charged.`, wallet.status);
    }

    let check: ProofCheck;
    try {
      check = await checkHolderProof(did, b.proof, purpose);
    } catch {
      return refuse(c, 'holder_binding_unavailable', 'Holder binding could not be checked right now. Nothing was charged; try again later.', 503);
    }
    if (!check.ok) return refuse(c, check.error, `${check.detail} Nothing was charged.`, check.status);

    // The handler refuses a missing or old track record, and it runs after settlement.
    if (path === '/vc/prediction/issue') {
      let record;
      try {
        const { rows } = await query('SELECT prediction_score, last_synced FROM prediction_wallets WHERE address = $1',
          [(b.address as string).toLowerCase()]);
        record = checkTrackRecord(rows[0]);
      } catch {
        return refuse(c, 'prediction_data_unavailable', 'The track record could not be read right now. Nothing was charged; try again later.', 503, 'prediction_data');
      }
      if (!record.ok) return refuse(c, record.error, `${record.detail} Nothing was charged.`, record.status, 'prediction_data');
    }

    return next();
  };
}
