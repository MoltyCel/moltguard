// Request and holder binding checked before a paid issuance request is settled.
//
// The issuance routes refuse a body they cannot use, and a request without proof
// that the caller holds the key registered for the subject DID
// (requireHolderBinding in the handler). The x402 middleware settles these routes
// before the handler runs, so such a request would be charged and then refused.
// This middleware runs in front of x402 and answers it first, so nothing is
// settled.
//
// It runs only when a payment header is present. An unpaid request keeps its
// 402: crawlers read the price from that answer and send no body.
//
// The check here does not consume the nonce. The handler still runs
// requireHolderBinding, which verifies again and marks the nonce used; this
// only decides whether the request is worth settling.
import { createPublicKey, verify } from 'node:crypto';
import type { MiddlewareHandler } from 'hono';
import {
  assessmentAddress, assessmentEnvelopeProblem, INVALID_ADDRESS, PAYER_MISMATCH,
} from '../lib/assessment-request.js';
import { holderProofText, MOLTRUST_AUDIENCE, type RoutePurpose } from '../lib/holder-proof.js';
import { logInternal } from '../lib/internal-error.js';
import { ISSUANCE_REQUESTS } from '../lib/issuance-request.js';
import { holderProofHowTo, nonceOnly } from '../services/challenge.js';
import { query } from '../services/db.js';
import { checkTrackRecord } from '../services/prediction-freshness.js';
import { DID_REVOKED, revocationOf } from '../services/revocation.js';
import { verifyPredictionWalletSignature } from '../services/wallet-proof.js';
import { authorizationPayer } from '../services/x402-verify.js';
import { normalizePath } from './x402-prices.js';
import { answerRepeat } from './x402-repeat.js';
import { hasRoute } from './x402-route.js';

/** Issuance route → body field that names the credential subject. */
export const ISSUANCE_SUBJECT_FIELD: Readonly<Record<keyof typeof ISSUANCE_REQUESTS, string>> = {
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

function refuse(c: any, error: string, message: string, status: number, reason = 'holder_binding', more = {}) {
  c.header('X-MolTrust-Charged', `no; reason=${reason}`);
  return c.json({ error, message, ...more, charged: false }, status as any);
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
    if (!hasRoute(c, 'POST')) return next(); // x402 answers 404
    // A repeat comes first: the request before it may have used the proof up.
    if (path === '/api/credential/issue' || path in ISSUANCE_REQUESTS) {
      const repeat = await answerRepeat(c, 'POST', path, `POST ${path}`);
      if (repeat) return repeat;
    }
    // No holder to prove here, but refusals that have to come before settlement
    // (docs/invariants/credential-refused-before-charge.md).
    if (path === '/api/credential/issue') {
      const no = (p: { error: string; message: string }, status: number) =>
        refuse(c, p.error, `${p.message} Nothing was charged.`, status, p.error);
      const request = await c.req.json().catch(() => null);
      const address = assessmentAddress(request);
      if (!address) return no(INVALID_ADDRESS, 400);
      const problem = assessmentEnvelopeProblem(request);
      if (problem) return no(problem, 400);
      // An authorization names the wallet it moves the money from. The sender of
      // a direct transfer is only known once the chain has been read, so that
      // comparison is left to verifyPayment().
      const payer = authorizationPayer(c.req.header('PAYMENT-SIGNATURE') || c.req.header('X-PAYMENT') || '');
      if (payer !== null && payer.toLowerCase() !== address.toLowerCase()) return no(PAYER_MISMATCH, 403);
      c.set('x402_expected_payer', address);
      return next();
    }

    if (!(path in ISSUANCE_REQUESTS)) return next();
    const purpose = path as keyof typeof ISSUANCE_REQUESTS;

    // Everything the body alone decides comes first, with the function the
    // handler uses (docs/invariants/issuance-refused-before-charge.md).
    const request = ISSUANCE_REQUESTS[purpose](await c.req.json().catch(() => null));
    if (!request.ok) {
      const { error, message, field } = request.problem;
      return refuse(c, error, `${message.replace(/\.$/, '')}. Nothing was charged.`, 400, error, field ? { field } : {});
    }
    const b = request.value as Record<string, any>;
    const did = b[ISSUANCE_SUBJECT_FIELD[purpose]] as string;

    if (purpose === '/vc/prediction/issue') {
      const wallet = await verifyPredictionWalletSignature('issue', b.address, did, b.proof?.nonce, b.walletSignature);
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
    if (purpose === '/vc/prediction/issue') {
      let record;
      try {
        const { rows } = await query('SELECT prediction_score, last_synced FROM prediction_wallets WHERE address = $1',
          [b.address.toLowerCase()]);
        record = checkTrackRecord(rows[0]);
      } catch {
        return refuse(c, 'prediction_data_unavailable', 'The track record could not be read right now. Nothing was charged; try again later.', 503, 'prediction_data');
      }
      if (!record.ok) return refuse(c, record.error, `${record.detail} Nothing was charged.`, record.status, 'prediction_data');
    }

    return next();
  };
}
