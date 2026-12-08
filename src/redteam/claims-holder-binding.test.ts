// Attack tests for holder binding: G014 (issuance needs proof of the agent's
// key) and G015 (what POST /vc/verify-binding accepts). Real Ed25519 keys,
// generated here; the challenge and agent tables are an in-memory stand-in.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { generateKeyPairSync, sign as edSign, type KeyObject } from 'node:crypto';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const lab = await import('./lab.js');
const app = await lab.loadApp();

type Challenge = { id: number; did: string | null; expires_at: string; used: boolean };
let challenges: Map<string, Challenge>;
let agents: Map<string, string | null>;

function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { privateKey, hex: (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex') };
}
const signNonce = (key: KeyObject, nonce: string) => edSign(null, Buffer.from(nonce, 'hex'), key).toString('base64url');

const VICTIM = 'did:moltrust:00000000000000a1';
const ATTACKER = 'did:moltrust:00000000000000b2';
const NOKEY = 'did:moltrust:00000000000000c3';
const victim = keypair();
const attacker = keypair();

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
  challenges = new Map();
  agents = new Map([[VICTIM, victim.hex], [ATTACKER, attacker.hex], [NOKEY, null]]);
  let id = 0;
  lab.db.on((text, params) => {
    if (text.startsWith('DELETE FROM vc_challenges')) return { rows: [] };
    if (text.startsWith('INSERT INTO vc_challenges')) {
      challenges.set(params[0], { id: ++id, did: params[1], expires_at: params[2], used: false });
      return { rows: [] };
    }
    if (text.includes('FROM vc_challenges WHERE nonce')) {
      const c = challenges.get(params[0]);
      return { rows: c ? [{ ...c }] : [] };
    }
    if (text.startsWith('UPDATE vc_challenges SET used')) {
      const c = challenges.get(params[0]);
      if (c) c.used = true;
      return { rows: [], rowCount: c ? 1 : 0 };
    }
    if (text.includes('SELECT public_key_hex FROM agents')) {
      return agents.has(params[0]) ? { rows: [{ public_key_hex: agents.get(params[0]) }] } : { rows: [] };
    }
    return undefined;
  });
});

const postJson = (body: unknown) =>
  ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

async function challenge(did?: string): Promise<string> {
  const res = await app.request(`/vc/challenge${did ? `?did=${encodeURIComponent(did)}` : ''}`);
  expect(res.status).toBe(200);
  return (await res.json()).nonce;
}

const buyer = (agentDID: string, proof?: unknown) =>
  app.request('/vc/buyer-agent/issue', postJson({ agentDID, humanDID: 'did:web:human.example', spendLimit: 300, ...(proof ? { proof } : {}) }));
const travel = (agentDID: string, proof?: unknown) =>
  app.request('/vc/travel-agent/issue', postJson({
    agentDID, principalDID: 'did:web:company.example', travelers: [{ name: 'A. Traveller' }], ...(proof ? { proof } : {}),
  }));

async function expectNoCredential(res: Response, status: number, error?: string) {
  expect(res.status).toBe(status);
  const text = await res.text();
  if (error) expect(JSON.parse(text).error).toBe(error);
  expect(text).not.toMatch(/"jws"|credentialSubject/);
}

describe('G014: issuance for agentDID needs proof of the key registered for agentDID', () => {
  for (const [route, issue] of [['POST /vc/buyer-agent/issue', buyer], ['POST /vc/travel-agent/issue', travel]] as const) {
    it(`G014: ${route} without proof signs nothing`, async () => {
      await expectNoCredential(await issue(VICTIM), 401, 'proof_required');
    });

    it(`G014: ${route} with a malformed proof signs nothing`, async () => {
      await expectNoCredential(await issue(VICTIM, { nonce: 123, signatureB64url: ['x'] }), 401, 'proof_required');
    });

    it(`G014: ${route} for a foreign DID with a nonce signed by the attacker's key signs nothing`, async () => {
      const nonce = await challenge(VICTIM);
      await expectNoCredential(await issue(VICTIM, { nonce, signatureB64url: signNonce(attacker.privateKey, nonce) }), 401, 'invalid_signature');
    });

    it(`G014: ${route} with a nonce issued for the attacker's own DID signs nothing for the victim`, async () => {
      const nonce = await challenge(ATTACKER);
      await expectNoCredential(await issue(VICTIM, { nonce, signatureB64url: signNonce(attacker.privateKey, nonce) }), 403, 'did_mismatch');
    });

    it(`G014: ${route} with an expired nonce signs nothing`, async () => {
      const nonce = 'ab'.repeat(32);
      challenges.set(nonce, { id: 99, did: VICTIM, expires_at: new Date(Date.now() - 1000).toISOString(), used: false });
      await expectNoCredential(await issue(VICTIM, { nonce, signatureB64url: signNonce(victim.privateKey, nonce) }), 410, 'nonce_expired');
    });

    it(`G014: ${route} with a nonce already used signs nothing`, async () => {
      const nonce = 'cd'.repeat(32);
      challenges.set(nonce, { id: 98, did: VICTIM, expires_at: new Date(Date.now() + 60_000).toISOString(), used: true });
      await expectNoCredential(await issue(VICTIM, { nonce, signatureB64url: signNonce(victim.privateKey, nonce) }), 409, 'nonce_already_used');
    });

    it(`G014: ${route} for a DID with no key on record signs nothing`, async () => {
      const nonce = await challenge(NOKEY);
      await expectNoCredential(await issue(NOKEY, { nonce, signatureB64url: signNonce(attacker.privateKey, nonce) }), 404, 'no_public_key');
    });

    it(`G014 silence: ${route} for the holder of the registered key with a fresh nonce is 201`, async () => {
      const nonce = await challenge(VICTIM);
      const res = await issue(VICTIM, { nonce, signatureB64url: signNonce(victim.privateKey, nonce) });
      expect(res.status).toBe(201);
      const vc = await res.json();
      expect(vc.credentialSubject.id).toBe(VICTIM);
      expect(lab.jwsVerifies(vc.proof.jws)).toBe(true);
    });
  }
});

describe('G015: POST /vc/verify-binding verifies only the registered key over a usable nonce', () => {
  const bind = (body: unknown) => app.request('/vc/verify-binding', postJson(body));

  for (const [name, body] of [
    ['no did', { nonce: 'aa', signature: 'bb' }],
    ['no nonce', { did: VICTIM, signature: 'bb' }],
    ['no signature', { did: VICTIM, nonce: 'aa' }],
    ['a numeric did', { did: 7, nonce: 'aa', signature: 'bb' }],
  ] as const) {
    it(`G015: POST /vc/verify-binding with ${name} is 422`, async () => {
      const res = await bind(body);
      expect(res.status).toBe(422);
      expect((await res.json()).binding_verified).not.toBe(true);
    });
  }

  it('G015: POST /vc/verify-binding with an unknown nonce is refused', async () => {
    const nonce = 'ef'.repeat(32);
    const res = await bind({ did: VICTIM, nonce, signature: signNonce(victim.privateKey, nonce) });
    expect(res.status).toBe(404);
    expect((await res.json()).binding_verified).toBe(false);
  });

  it('G015: POST /vc/verify-binding with an expired nonce is refused', async () => {
    const nonce = '12'.repeat(32);
    challenges.set(nonce, { id: 50, did: null, expires_at: new Date(Date.now() - 1).toISOString(), used: false });
    const res = await bind({ did: VICTIM, nonce, signature: signNonce(victim.privateKey, nonce) });
    expect(res.status).toBe(410);
    expect((await res.json()).binding_verified).toBe(false);
  });

  it('G015: POST /vc/verify-binding with a nonce bound to another DID is refused', async () => {
    const nonce = await challenge(ATTACKER);
    const res = await bind({ did: VICTIM, nonce, signature: signNonce(victim.privateKey, nonce) });
    expect(res.status).toBe(403);
    expect((await res.json()).binding_verified).toBe(false);
  });

  it('G015: POST /vc/verify-binding with a signature by another key is refused and leaves the nonce usable', async () => {
    const nonce = await challenge(VICTIM);
    const res = await bind({ did: VICTIM, nonce, signature: signNonce(attacker.privateKey, nonce) });
    expect(res.status).toBe(401);
    expect((await res.json()).binding_verified).toBe(false);
    expect(challenges.get(nonce)!.used).toBe(false);
  });

  it('G015: POST /vc/verify-binding with a signature over another nonce is refused', async () => {
    const nonce = await challenge(VICTIM);
    const other = await challenge(VICTIM);
    const res = await bind({ did: VICTIM, nonce, signature: signNonce(victim.privateKey, other) });
    expect(res.status).toBe(401);
  });

  it('G015: POST /vc/verify-binding for an unregistered DID is refused', async () => {
    const nonce = await challenge();
    const res = await bind({ did: 'did:moltrust:00000000000000ff', nonce, signature: signNonce(attacker.privateKey, nonce) });
    expect(res.status).toBe(404);
    expect((await res.json()).binding_verified).toBe(false);
  });

  it('G015: POST /vc/verify-binding with garbage in the signature field is refused', async () => {
    const nonce = await challenge(VICTIM);
    const res = await bind({ did: VICTIM, nonce, signature: '!!not-base64url!!' });
    expect(res.status).toBe(401);
    expect((await res.json()).binding_verified).toBe(false);
  });

  it('G015 silence: POST /vc/verify-binding with the registered key over a fresh nonce verifies', async () => {
    const nonce = await challenge(VICTIM);
    const res = await bind({ did: VICTIM, nonce, signature: signNonce(victim.privateKey, nonce) });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ binding_verified: true, did: VICTIM });
  });
});
