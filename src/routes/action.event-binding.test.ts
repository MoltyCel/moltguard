// POST /api/action/check returns a verdict to anyone, but on WARN/BLOCK it also
// files an event under `did` in sas_events, which GET /api/action/events/:did
// serves. The event is written only with a holder-binding proof for that DID.
// Real Ed25519 signatures; database and the SAS verdict stubbed, no network.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

vi.mock('../services/sas.js', () => ({
  checkAction: () => ({ safe: false, verdict: 'WARN', residual: 0.5, reason: 'test', conflicting_action: null }),
}));

type Challenge = { did: string | null; expires_at: string; used: boolean };
const agents = new Map<string, string>();
const challenges = new Map<string, Challenge>();
let events = 0;

const query = vi.fn(async (text: string, params: any[] = []) => {
  if (text.includes('FROM vc_challenges WHERE nonce')) {
    const row = challenges.get(params[0]);
    return { rows: row ? [{ id: 1, ...row }] : [], rowCount: row ? 1 : 0 };
  }
  if (text.includes('UPDATE vc_challenges SET used')) {
    const row = challenges.get(params[0]);
    if (!row || row.used) return { rows: [], rowCount: 0 };
    row.used = true;
    return { rows: [], rowCount: 1 };
  }
  if (text.includes('SELECT public_key_hex FROM agents')) {
    const key = agents.get(params[0]);
    return { rows: key ? [{ public_key_hex: key }] : [], rowCount: key ? 1 : 0 };
  }
  if (text.includes('revoked_at IS NOT NULL')) return { rows: [], rowCount: 0 };
  if (text.includes('INSERT INTO sas_events')) { events++; return { rows: [], rowCount: 1 }; }
  throw new Error(`unexpected query: ${text.slice(0, 60)}`);
});
vi.mock('../services/db.js', () => ({
  default: { connect: async () => ({ query, release: () => {} }), query },
  query,
}));

const { default: action } = await import('./action.js');

function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const hex = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
  return { privateKey, hex };
}
const DID = 'did:moltrust:sasowner0000001';
const OTHER = 'did:moltrust:sasother0000001';
const key = keypair();
const otherKey = keypair();

function proof(did: string, k: ReturnType<typeof keypair>) {
  const nonce = randomBytes(32).toString('hex');
  challenges.set(nonce, { did, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
  return { nonce, signatureB64url: edSign(null, Buffer.from(holderProofText({ purpose: '/api/action/check', audience: MOLTRUST_AUDIENCE }, did, nonce)), k.privateKey).toString('base64url') };
}

const check = async (body: Record<string, unknown>) => {
  const r = await action.request('/api/action/check', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session_id: 's1', proposed_action: { type: 'write', resource: 'r1' }, ...body }),
  });
  return { status: r.status, body: (await r.json()) as any };
};

beforeEach(() => {
  agents.clear(); challenges.clear(); events = 0;
  agents.set(DID, key.hex);
  agents.set(OTHER, otherKey.hex);
});

describe('POST /api/action/check files an event only for a proven DID', () => {
  it('did without proof: verdict returned, no event written', async () => {
    const r = await check({ did: DID });
    expect(r.status).toBe(200);
    expect(r.body.verdict).toBe('WARN');
    expect(r.body.event_recorded).toBe(false);
    expect(events).toBe(0);
  });

  it("did with a proof made by another DID's key: no event written", async () => {
    const r = await check({ did: DID, proof: proof(DID, otherKey) });
    expect(r.body.verdict).toBe('WARN');
    expect(r.body.event_recorded).toBe(false);
    expect(events).toBe(0);
  });

  it('did with its own proof: event written (no false refusal)', async () => {
    const r = await check({ did: DID, proof: proof(DID, key) });
    expect(r.status).toBe(200);
    expect(r.body.verdict).toBe('WARN');
    expect(events).toBe(1);
  });

  it('no did: verdict returned, nothing written', async () => {
    const r = await check({});
    expect(r.body.verdict).toBe('WARN');
    expect(events).toBe(0);
  });
});
