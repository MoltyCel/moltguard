// Challenge-Response Holder Binding — Service Layer
import {
  AUTHENTICATION, holderProofText, howToSign, MOLTRUST_AUDIENCE, NONCE_ONLY_UNTIL, type RoutePurpose, type ProofScope,
} from '../lib/holder-proof.js';
import { logInternal } from '../lib/internal-error.js';
import { randomBytes, verify, createPublicKey } from 'node:crypto';
import { query } from './db.js';
import { DID_REVOKED, revocationOf } from './revocation.js';

const NONCE_BYTES = 32;
const EXPIRY_MINUTES = 5;

// ── Generate Challenge ──

export async function createChallenge(did?: string): Promise<{
  nonce: string;
  expires_at: string;
}> {
  const nonce = randomBytes(NONCE_BYTES).toString('hex');
  const expiresAt = new Date(Date.now() + EXPIRY_MINUTES * 60 * 1000);

  // Lazy cleanup: delete expired nonces
  await query('DELETE FROM vc_challenges WHERE expires_at < NOW()');

  await query(
    'INSERT INTO vc_challenges (nonce, did, expires_at) VALUES ($1, $2, $3)',
    [nonce, did || null, expiresAt.toISOString()]
  );

  return { nonce, expires_at: expiresAt.toISOString() };
}

// ── Verify Binding ──

export type VerifyBindingResult =
  | { verified: true; did: string; verified_at: string }
  | { verified: false; error: string; status: number; detail?: string };

/**
 * Whether the key registered for `did` signed `nonce` for `scope`. With
 * null it is a signature over the nonce alone that counts, which says nothing
 * about its purpose; only POST /vc/verify-binding asks for that, and only until
 * NONCE_ONLY_UNTIL.
 */
export async function verifyBinding(
  did: string,
  nonce: string,
  signatureB64url: string,
  scope: ProofScope | null,
): Promise<VerifyBindingResult> {
  if (!scope && Date.now() >= NONCE_ONLY_UNTIL.getTime()) {
    return {
      verified: false, error: 'audience_required', status: 422,
      detail: 'Send `audience`, the name the agent knows you by, and have the agent '
        + howToSign(AUTHENTICATION, '<audience>') + '.',
    };
  }

  // 1. Look up nonce
  const { rows } = await query(
    'SELECT id, did, expires_at, used FROM vc_challenges WHERE nonce = $1',
    [nonce]
  );

  if (rows.length === 0) {
    return { verified: false, error: 'nonce_not_found', status: 404, detail: 'Challenge nonce not found.' };
  }

  const challenge = rows[0];

  if (challenge.used) {
    return { verified: false, error: 'nonce_already_used', status: 409, detail: 'This nonce has already been consumed (replay protection).' };
  }

  if (new Date(challenge.expires_at) < new Date()) {
    return { verified: false, error: 'nonce_expired', status: 410, detail: 'Challenge nonce has expired. Request a new one.' };
  }

  // 2. If nonce was bound to a DID at generation, verify match
  if (challenge.did && challenge.did !== did) {
    return { verified: false, error: 'did_mismatch', status: 403, detail: 'Nonce was issued for a different DID.' };
  }

  // 3. Look up agent public key
  const agentResult = await query(
    'SELECT public_key_hex FROM agents WHERE did = $1',
    [did]
  );

  if (agentResult.rows.length === 0) {
    return { verified: false, error: 'did_not_found', status: 404, detail: 'DID is not registered in the agent registry.' };
  }

  const publicKeyHex = agentResult.rows[0].public_key_hex;
  if (!publicKeyHex) {
    return { verified: false, error: 'no_public_key', status: 404, detail: 'Agent has no public key registered. Register one first.' };
  }

  // 4. Verify Ed25519 signature
  try {
    const nonceBytes = Buffer.from(nonce, 'hex');
    const signatureBytes = Buffer.from(signatureB64url, 'base64url');
    const publicKey = createPublicKey({
      key: Buffer.concat([
        // Ed25519 public key DER prefix (mandatory for node:crypto)
        Buffer.from('302a300506032b6570032100', 'hex'),
        Buffer.from(publicKeyHex, 'hex'),
      ]),
      format: 'der',
      type: 'spki',
    });

    const message = scope ? Buffer.from(holderProofText(scope, did, nonce), 'utf8') : nonceBytes;
    const valid = verify(null, message, publicKey, signatureBytes);

    if (!valid && scope && verify(null, nonceBytes, publicKey, signatureBytes)) {
      return { verified: false, ...nonceOnly(scope) };
    }
    if (!valid) {
      const hint = scope
        ? ` Expected: ${howToSign(scope.purpose, scope.audience)}.`
        : ' If the agent signed for a purpose and an audience, send `audience` too.';
      return { verified: false, error: 'invalid_signature', status: 401, detail: 'Signature does not match the public key registered for this DID.' + hint };
    }
  } catch (err) {
    const id = logInternal('holder binding: signature verification', err);
    return { verified: false, error: 'invalid_signature', status: 401, detail: `Signature verification failed. Reference: ${id}` };
  }

  // 5. The key of a revoked DID is still on record and still signs. Asked after
  // the signature, before the nonce is spent; a failed lookup throws.
  if (await revocationOf(did)) {
    return { verified: false, ...DID_REVOKED };
  }

  // 6. Mark nonce as used (prevent replay). The read in step 1 and this write
  // are two statements, so only the request whose UPDATE flips the row wins.
  const consumed = await query(
    'UPDATE vc_challenges SET used = TRUE WHERE nonce = $1 AND used = FALSE',
    [nonce]
  );
  if (!consumed.rowCount) {
    return { verified: false, error: 'nonce_already_used', status: 409, detail: 'This nonce has already been consumed (replay protection).' };
  }

  return {
    verified: true,
    did,
    verified_at: new Date().toISOString(),
  };
}

/** A signature over the nonce alone, where one with a purpose is required. */
export function nonceOnly(scope: ProofScope) {
  return {
    error: 'nonce_only_signature',
    status: 401,
    detail: 'The signature covers the nonce alone and does not say what it is for. The nonce is still unused: '
      + `${howToSign(scope.purpose, scope.audience)}.`,
  };
}

// ── Holder-Binding Gate (credential issuance) ──

export type HolderProof = { nonce: string; signatureB64url: string };

export type HolderGateResult =
  | { ok: true }
  | { ok: false; error: string; status: number; detail: string };

export const holderProofHowTo = (purpose: RoutePurpose): string =>
  `Holder binding required: GET /vc/challenge?did=<did>, ${howToSign(purpose, MOLTRUST_AUDIENCE)}, `
  + 'and send proof: { nonce, signatureB64url }.';

/**
 * Require the caller to prove it holds the key registered for `did` before a
 * credential is signed for that subject. `purpose` is the path of the route that
 * asks; a signature given for another route or to another service is refused.
 *
 * Issuance routes take the subject DID from the request body, so without this
 * anyone can obtain a genuinely signed credential naming a foreign agent. The
 * x402 price in front of those routes gates cost, not ownership.
 */
export async function requireHolderBinding(
  did: string,
  proof: unknown,
  purpose: RoutePurpose,
): Promise<HolderGateResult> {
  const p = proof as HolderProof | null | undefined;
  if (!p || typeof p.nonce !== 'string' || typeof p.signatureB64url !== 'string') {
    return {
      ok: false,
      error: 'proof_required',
      status: 401,
      detail: holderProofHowTo(purpose),
    };
  }

  const result = await verifyBinding(did, p.nonce, p.signatureB64url, { purpose, audience: MOLTRUST_AUDIENCE });
  if (!result.verified) {
    return {
      ok: false,
      error: result.error,
      status: result.status,
      detail: result.detail ?? 'Holder binding could not be verified.',
    };
  }

  return { ok: true };
}

// ── Register Public Key (closed) ──

/**
 * 403 and 410 concern a registered DID. For those there is a call that does what
 * was asked for, and the refusal has to name it in `use`.
 */
export type KeyRegistrationRefusal =
  | { error: string; status: 400 | 404; detail: string; use?: undefined }
  | { error: string; status: 403 | 410; detail: string; use: string };

const FIRST_KEY = 'POST https://api.moltrust.ch/identity/first-key';
const ROTATE_KEY = 'POST https://api.moltrust.ch/identity/rotate-key';

/**
 * Why POST /vc/register-key does not set `publicKeyHex` for `did`.
 *
 * MoltGuard writes no agent key (docs/invariants/agent-key-one-writer.md). A
 * key is replaced through /identity/rotate-key in moltrust-api, which keeps the
 * retired key in the DID document and raises `key_rotated`.
 *
 * First-time registration is closed (E1). An agent with no key on record has
 * nothing to prove possession of, so there is no way to tell the owner from
 * anyone else at this endpoint. /identity/first-key in moltrust-api asks for the
 * API key of the DID.
 */
export async function keyRegistrationRefusal(
  did: string,
  publicKeyHex: string,
): Promise<KeyRegistrationRefusal> {
  // Validate hex format (Ed25519 public key = 32 bytes = 64 hex chars)
  if (!/^[a-fA-F0-9]{64}$/.test(publicKeyHex)) {
    return {
      error: 'invalid_public_key',
      status: 400,
      detail: 'publicKeyHex must be 64 hex characters (Ed25519).',
    };
  }

  const { rows } = await query('SELECT public_key_hex FROM agents WHERE did = $1', [did]);
  if (rows.length === 0) {
    return {
      error: 'did_not_found',
      status: 404,
      detail: 'DID is not registered in the agent registry.',
    };
  }

  if (!rows[0].public_key_hex) {
    return {
      error: 'first_registration_locked',
      status: 403,
      detail:
        `This endpoint registers no first key. Use ${FIRST_KEY} with the API key of the ` +
        'agent and a signature by the new key over a challenge from ' +
        'GET https://api.moltrust.ch/identity/register-challenge.',
      use: FIRST_KEY,
    };
  }

  return {
    error: 'key_replacement_moved',
    status: 410,
    detail:
      `This endpoint no longer replaces keys. Use ${ROTATE_KEY} with the API key of the ` +
      'agent and a signature by the current key. The retired key stays in the DID document.',
    use: ROTATE_KEY,
  };
}
