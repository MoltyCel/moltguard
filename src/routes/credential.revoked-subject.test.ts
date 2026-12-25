// POST /api/credential/verify does not call a credential valid when the DID it
// was issued to has been revoked. MoltGuard's signature and the expiry still
// hold then, and the route looked at nothing else.
//
// Real Ed25519 signatures with a throwaway key; the database is stubbed.
import { generateKeyPairSync } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const DID = 'did:moltrust:aaaabbbbccccdddd';
const REVOKED = { did: DID, at: '2026-12-01T00:00:00.000Z', reason: 'key_compromise' };

let revoked = false;
let registryDown = false;
let lookups: string[] = [];

vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async (text: string, params: any[] = []) => {
    if (text.includes('revoked_at')) {
      lookups.push(params[0]);
      if (registryDown) throw new Error('connection terminated');
      if (revoked && params[0] === DID) {
        return { rows: [{ revoked_at: new Date(REVOKED.at), revocation_reason: REVOKED.reason }], rowCount: 1 };
      }
    }
    return { rows: [], rowCount: 0 };
  }),
}));

const { default: app } = await import('./credential.js');
const { createJWS } = await import('../services/credential.js');

const now = () => Math.floor(Date.now() / 1000);
/** The payload skill, shopping, travel and salesguard sign. */
const subPayload = (extra: object = {}) => ({
  sub: DID, iss: 'did:web:moltrust.ch', iat: now(), exp: now() + 3600, vc: { id: DID }, type: 'BuyerAgentCredential', ...extra,
});
/** The payload POST /vc/prediction/issue signs: the credential itself, no `sub`. */
const vcPayload = () => ({
  type: ['VerifiableCredential', 'PredictionTrackCredential'],
  issuer: 'did:web:moltrust.ch',
  expirationDate: new Date(Date.now() + 3_600_000).toISOString(),
  credentialSubject: { id: DID },
});

async function verify(body: unknown) {
  const r = await app.request('/api/credential/verify', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  return { status: r.status, body: (await r.json()) as any };
}

beforeEach(() => {
  revoked = false;
  registryDown = false;
  lookups = [];
});

describe('POST /api/credential/verify, subject revoked', () => {
  beforeEach(() => { revoked = true; });

  it('credential with `sub`: valid false, with when and why', async () => {
    const r = await verify({ jws: await createJWS(subPayload()) });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ valid: false, reason: 'subject_revoked', subject_revoked: REVOKED });
    expect(r.body.payload.sub).toBe(DID);
  });

  it('prediction credential, which names its subject in credentialSubject.id: valid false', async () => {
    const r = await verify({ jws: await createJWS(vcPayload()) });
    expect(r.body).toMatchObject({ valid: false, reason: 'subject_revoked', subject_revoked: REVOKED });
  });

  it('jws nested in proof: valid false', async () => {
    const r = await verify({ credentialSubject: { id: DID }, proof: { jws: await createJWS(subPayload()) } });
    expect(r.body.valid).toBe(false);
  });

  it('the subject is read from the signed payload, not from the JSON next to it', async () => {
    const r = await verify({
      credentialSubject: { id: 'did:moltrust:0000000000000000' },
      proof: { jws: await createJWS(subPayload()) },
    });
    expect(r.body).toMatchObject({ valid: false, reason: 'subject_revoked' });
  });
});

describe('POST /api/credential/verify, silence probes', () => {
  it('live subject: valid true, no reason, nothing said about a revocation', async () => {
    for (const p of [subPayload(), vcPayload()]) {
      const r = await verify({ jws: await createJWS(p) });
      expect(r.status).toBe(200);
      expect(r.body.valid).toBe(true);
      expect(r.body.reason).toBeUndefined();
      expect(r.body.subject_revoked ?? null).toBeNull();
    }
  });

  it('signed statement without a subject DID: valid true, no lookup', async () => {
    const r = await verify({ jws: await createJWS({ iss: 'did:web:moltrust.ch', feed: 'moltradar' }) });
    expect(r.body.valid).toBe(true);
    expect(lookups).toEqual([]);
  });

  it('expired or forged: refused without a lookup', async () => {
    revoked = true;
    const expired = await verify({ jws: await createJWS(subPayload({ exp: now() - 1 })) });
    expect(expired.body).toMatchObject({ valid: false, reason: 'expired' });
    const [h, p] = (await createJWS(subPayload())).split('.');
    const forged = await verify({ jws: `${h}.${p}.${'A'.repeat(86)}` });
    expect(forged.body).toMatchObject({ valid: false, payload: null });
    expect(lookups).toEqual([]);
  });
});

describe('the revocation status cannot be read', () => {
  it('503 and no verdict', async () => {
    registryDown = true;
    const r = await verify({ jws: await createJWS(subPayload()) });
    expect(r.status).toBe(503);
    expect(r.body).toMatchObject({ valid: null, error: 'revocation_status_unavailable' });
  });
});
