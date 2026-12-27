// Challenge-Response Holder Binding — Routes
import { Hono } from 'hono';

import { createChallenge, verifyBinding, keyRegistrationRefusal } from '../services/challenge.js';
import {
  AUTHENTICATION, HOLDER_PROOF_FORMAT, isAudience, MOLTRUST_AUDIENCE, NONCE_ONLY_UNTIL,
} from '../lib/holder-proof.js';
import { internalError } from '../lib/internal-error.js';

const app = new Hono();

// GET /vc/challenge — Generate a new challenge nonce
app.get('/challenge', async (c) => {
  const did = c.req.query('did') || undefined;

  try {
    const challenge = await createChallenge(did);

    return c.json({
      nonce: challenge.nonce,
      expires_at: challenge.expires_at,
      format: HOLDER_PROOF_FORMAT,
      message: 'To prove that you hold the key of your DID, build the text in `format` yourself, fill it in and sign its UTF-8 bytes '
        + `with that key (Ed25519). For a route of MolTrust the purpose is the path of the route without /guard, such as /vc/skill/issue, and the audience is ${MOLTRUST_AUDIENCE}. `
        + `To identify yourself to anybody else the purpose is ${AUTHENTICATION} and the audience is the name you know them by. `
        + 'Take from others only the nonce, 64 hex characters, never the text or the audience.',
    });
  } catch (err) {
    return internalError(c, 'vc/challenge', err);
  }
});

// POST /vc/verify-binding — Verify a signed challenge
app.post('/verify-binding', async (c) => {
  const body = await c.req.json().catch(() => ({} as any));
  const { did, nonce, signature, audience } = body;

  // Validate required fields
  if (!did || typeof did !== 'string') {
    return c.json({ error: 'validation_error', message: 'did is required (string)' }, 422);
  }
  if (!nonce || typeof nonce !== 'string') {
    return c.json({ error: 'validation_error', message: 'nonce is required (hex string from /vc/challenge)' }, 422);
  }
  if (!signature || typeof signature !== 'string') {
    return c.json({ error: 'validation_error', message: 'signature is required (base64url-encoded Ed25519 signature)' }, 422);
  }
  if (audience !== undefined && !isAudience(audience)) {
    return c.json({ error: 'validation_error', message: 'audience must be 1 to 255 printable ASCII characters without spaces, such as shop.example' }, 422);
  }

  try {
    const scope = audience === undefined ? null : { purpose: AUTHENTICATION, audience };
    const result = await verifyBinding(did, nonce, signature, scope);

    if (result.verified) {
      if (!scope) c.header('Sunset', NONCE_ONLY_UNTIL.toUTCString());
      return c.json({
        binding_verified: true,
        did: result.did,
        purpose: scope?.purpose ?? null,
        audience: scope?.audience ?? null,
        verified_at: result.verified_at,
        method: 'ed25519-challenge-response',
        ...(scope ? {} : {
          warning: 'The signature covers the nonce alone, so the agent may have given it to somebody else. '
            + `Send \`audience\`, your own name, and have the agent sign for it. From ${NONCE_ONLY_UNTIL.toISOString()} on it is required.`,
        }),
      });
    }

    return c.json({
      binding_verified: false,
      error: result.error,
      detail: result.detail,
    }, result.status as any);
  } catch (err) {
    return internalError(c, 'vc/verify-binding', err);
  }
});

// POST /vc/register-key — Closed. Sets no key and replaces none.
//
// A DID with a key on record: 410, use POST /identity/rotate-key in
// moltrust-api. A DID without one: 403, first-time registration is locked (E1),
// use POST /identity/first-key in moltrust-api.
app.post('/register-key', async (c) => {
  const body = await c.req.json().catch(() => ({} as any));
  const { did, publicKeyHex } = body;

  if (!did || typeof did !== 'string') {
    return c.json({ error: 'validation_error', message: 'did is required' }, 422);
  }
  if (!publicKeyHex || typeof publicKeyHex !== 'string') {
    return c.json({ error: 'validation_error', message: 'publicKeyHex is required (64 hex chars, Ed25519)' }, 422);
  }

  const { error, status, detail, use } = await keyRegistrationRefusal(did, publicKeyHex);
  return c.json({ error, message: detail, ...(use ? { use } : {}) }, status);
});

export default app;
