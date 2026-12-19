import { Hono } from 'hono';
import { resolveAAE } from '../lib/aae.js';
import type { Address } from 'viem';
import { issueCredential, verifyJWS } from '../services/credential.js';
import { isValidAddress } from '../types/index.js';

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

// Paid (x402 enforced globally): issue credential
app.post('/api/credential/issue', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const addr = body.address || '';
  const authorizationEnvelope = body.authorizationEnvelope;

  if (!isValidAddress(addr)) {
    return c.json({ error: 'invalid_address', message: 'Provide a valid 0x Ethereum address in the request body.' }, 400);
  }

  // The credential names `address` as its subject, so the payment must come
  // from that address. The x402 middleware sets the payer on a paid request;
  // a missing payer is refused, not waved through.
  if (X402_ENABLED) {
    const payer = c.get('x402_payer');
    if (typeof payer !== 'string' || payer.toLowerCase() !== String(addr).toLowerCase()) {
      return c.json({
        error: 'payer_mismatch',
        message: 'The payment must come from the address the credential is issued to.',
      }, 403);
    }
  }

  const credential = await issueCredential(addr as Address, authorizationEnvelope);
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
  return c.json({
    valid: result.valid && !expired,
    ...(expired ? { reason: 'expired' } : {}),
    payload: result.payload,
    _meta: {
      service: 'moltguard',
      version: '1.1.0',
      verificationMethod: 'did:web:moltrust.ch#moltguard-key-1',
      algorithm: 'EdDSA',
    },
  });
});

export default app;
