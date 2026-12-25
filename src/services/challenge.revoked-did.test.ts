// A revoked DID passes no holder binding, although its key still signs.
//
// The registry keeps the public key of a revoked DID. Holder binding read only
// that key, so the owner of a revoked DID could still obtain every credential
// MoltGuard issues, have a wallet attested, replace the key on record, and be
// answered `binding_verified: true` by POST /vc/verify-binding. The key
// replacement is gone for every DID: src/routes/challenge.register-key.test.ts.
//
// Real Ed25519 signatures; the database is stubbed.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

const DID = 'did:moltrust:aaaabbbbccccdddd';
const REVOKED_AT = new Date('2026-12-01T00:00:00.000Z');

let publicKeyHex = '';
let revoked = false;
let registryDown = false;
let challenge: { id: number; did: string; expires_at: string; used: boolean };
let writes: string[] = [];

vi.mock('./db.js', () => ({
  default: {},
  query: vi.fn(async (text: string) => {
    if (text.includes('FROM vc_challenges WHERE nonce')) return { rows: [{ ...challenge }], rowCount: 1 };
    if (/^\s*UPDATE/.test(text)) {
      writes.push(text);
      return { rows: [], rowCount: 1 };
    }
    if (text.includes('revoked_at')) {
      if (registryDown) throw new Error('connection terminated');
      return revoked
        ? { rows: [{ revoked_at: REVOKED_AT, revocation_reason: 'key_compromise' }], rowCount: 1 }
        : { rows: [], rowCount: 0 };
    }
    if (text.includes('public_key_hex FROM agents')) return { rows: [{ public_key_hex: publicKeyHex }], rowCount: 1 };
    throw new Error(`unexpected query: ${text.slice(0, 60)}`);
  }),
}));

const { requireHolderBinding, verifyBinding } = await import('./challenge.js');
const { checkHolderProof } = await import('../middleware/issuance-proof.js');

const PURPOSE = '/vc/skill/issue';
const SCOPE = { purpose: PURPOSE, audience: MOLTRUST_AUDIENCE };
let nonce = '';
let signature = '';

beforeEach(() => {
  const pair = generateKeyPairSync('ed25519');
  publicKeyHex = (pair.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
  nonce = randomBytes(32).toString('hex');
  signature = edSign(null, Buffer.from(holderProofText(SCOPE, DID, nonce)), pair.privateKey).toString('base64url');
  challenge = { id: 1, did: DID, expires_at: new Date(Date.now() + 60_000).toISOString(), used: false };
  revoked = false;
  registryDown = false;
  writes = [];
});

const proof = () => ({ nonce, signatureB64url: signature });

describe('a revoked DID with its own valid key', () => {
  beforeEach(() => { revoked = true; });

  it('verifyBinding: 403 did_revoked, the nonce is not consumed', async () => {
    const r = await verifyBinding(DID, nonce, signature, SCOPE);
    expect(r).toMatchObject({ verified: false, error: 'did_revoked', status: 403 });
    expect(writes).toHaveLength(0);
  });

  it('requireHolderBinding, the gate in front of every issuer: 403 did_revoked', async () => {
    expect(await requireHolderBinding(DID, proof(), PURPOSE)).toMatchObject({ ok: false, error: 'did_revoked', status: 403 });
  });

  it('checkHolderProof, the check before a payment settles: 403 did_revoked', async () => {
    expect(await checkHolderProof(DID, proof(), PURPOSE)).toMatchObject({ ok: false, error: 'did_revoked', status: 403 });
  });
});

describe('a live DID (silence probe)', () => {
  it('verifyBinding, requireHolderBinding and checkHolderProof accept it', async () => {
    expect(await checkHolderProof(DID, proof(), PURPOSE)).toEqual({ ok: true });
    expect(await requireHolderBinding(DID, proof(), PURPOSE)).toEqual({ ok: true });
    expect(await verifyBinding(DID, nonce, signature, SCOPE)).toMatchObject({ verified: true, did: DID });
  });
});

describe('the revocation status cannot be read', () => {
  it('no pass: the lookup error propagates and nothing is consumed', async () => {
    registryDown = true;
    await expect(verifyBinding(DID, nonce, signature, SCOPE)).rejects.toThrow('connection terminated');
    await expect(checkHolderProof(DID, proof(), PURPOSE)).rejects.toThrow('connection terminated');
    expect(writes).toHaveLength(0);
  });
});
