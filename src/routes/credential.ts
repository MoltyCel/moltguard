import { Hono } from 'hono';
import {
  assessmentAddress, assessmentEnvelopeProblem, INVALID_ADDRESS, PAYER_MISMATCH,
} from '../lib/assessment-request.js';
import { issueCredential, verifyJWS } from '../services/credential.js';
import { revocationOf, type Revocation } from '../services/revocation.js';
import { credentialRevocationOf } from '../services/credential-status.js';

const app = new Hono();

// With x402 off (early access) nothing is paid, so there is no payer to bind to.
const X402_ENABLED = process.env.X402_ENABLED === 'true';

// A credential is valid only until its expiry: the JWT `exp` claim (seconds),
// or an `expirationDate` on the signed vc or on the submitted VC object.
function isExpired(payload: any, body: any, nowMs: number = Date.now()): boolean {
  if (payload && typeof payload.exp === 'number' && payload.exp * 1000 <= nowMs) return true;
  for (const d of [payload?.vc?.expirationDate, payload?.expirationDate, body?.expirationDate]) {
    if (typeof d === 'string') {
      const t = Date.parse(d);
      if (Number.isNaN(t) || t <= nowMs) return true;
    }
  }
  return false;
}

// The DID a signed payload was issued to: `sub`, or `credentialSubject.id` where
// the credential itself is the payload (prediction). Null for a statement about
// no agent, such as the MoltRadar feed.
function subjectOf(payload: any): string | null {
  for (const s of [payload?.sub, payload?.credentialSubject?.id]) {
    if (typeof s === 'string' && s.startsWith('did:')) return s;
  }
  return null;
}

// Paid (x402 enforced globally): issue credential
app.post('/api/credential/issue', async (c) => {
  const body = await c.req.json().catch(() => ({}));

  // On a paid request the precheck (middleware/issuance-proof.ts) makes each
  // refusal below before x402 settles. Here they catch calls that carry no
  // payment. A new refusal goes into the precheck too
  // (docs/invariants/credential-refused-before-charge.md).
  const addr = assessmentAddress(body);
  if (!addr) return c.json(INVALID_ADDRESS, 400);

  const problem = assessmentEnvelopeProblem(body);
  if (problem) return c.json(problem, 400);

  // The credential names `address` as its subject, so the payment must come
  // from that address. The x402 middleware sets the payer on a paid request;
  // a missing payer is refused, not waved through.
  if (X402_ENABLED) {
    const payer = c.get('x402_payer');
    if (typeof payer !== 'string' || payer.toLowerCase() !== addr.toLowerCase()) {
      return c.json(PAYER_MISMATCH, 403);
    }
  }

  const credential = await issueCredential(addr, c.get('wallet_reading')?.score, c.var.credential_status);
  return c.json(credential);
});

// Free: verify a credential JWS
app.post('/api/credential/verify', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const jws = body.jws || body.proof?.jws || '';

  if (!jws || typeof jws !== 'string') {
    return c.json({ error: 'missing_jws', message: 'Provide a JWS string in the request body.' }, 400);
  }

  const result = verifyJWS(jws);
  const expired = result.valid && isExpired(result.payload, body);

  // Signature and expiry outlast a revocation of the subject's DID. Same answer
  // as POST /credentials/verify in moltrust-api: not valid, and no verdict when
  // the registry cannot be read. Undefined, and so not in the answer, when the
  // registry was not asked.
  let subjectRevoked: ({ did: string } & Revocation) | null | undefined;
  let credentialRevoked: Revocation | null | undefined;
  const did = result.valid && !expired ? subjectOf(result.payload) : null;
  if (did) {
    try {
      const revocation = await revocationOf(did);
      subjectRevoked = revocation && { did, ...revocation };
      credentialRevoked = await credentialRevocationOf(result.payload.credentialStatus);
    } catch {
      return c.json({ valid: null, error: 'revocation_status_unavailable' }, 503);
    }
  }

  const reason = expired ? 'expired' : credentialRevoked ? 'credential_revoked'
    : subjectRevoked ? 'subject_revoked' : null;
  return c.json({
    valid: result.valid && reason === null,
    ...(reason ? { reason } : {}),
    subject_revoked: subjectRevoked,
    credential_revoked: credentialRevoked,
    payload: result.payload,
    _meta: {
      service: 'moltguard',
      version: '1.1.0',
      verificationMethod: result.kid,
      algorithm: 'EdDSA',
    },
  });
});

export default app;
