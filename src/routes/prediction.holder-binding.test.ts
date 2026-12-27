// /prediction/wallet-link and /vc/prediction/issue: a wallet is bound to a DID,
// and its track record signed for a DID, only when the caller proves both the
// wallet (EIP-191 signature naming the DID and the nonce) and the DID (Ed25519
// signature over the same nonce with the registered key).
//
// Real signatures on both sides; the database and Polymarket are stubbed.
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

type Challenge = { did: string | null; expires_at: string; used: boolean };
const agents = new Map<string, string>();
const challenges = new Map<string, Challenge>();
const wallets = new Map<string, Record<string, any>>();

vi.mock('../services/db.js', () => ({
  query: vi.fn(async (text: string, params: any[] = []) => {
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
    if (text.includes('INSERT INTO prediction_wallets')) {
      if (text.includes('linked_did')) throw new Error('registration must not write linked_did');
      const [addr, platform] = params;
      const row = wallets.get(addr) ?? { address: addr, platform, linked_did: null, prediction_score: 0, total_bets: 0,
        total_volume: 0, net_pnl: 0, score_breakdown: null, created_at: '2026-01-01T00:00:00Z' };
      wallets.set(addr, row);
      return { rows: [row], rowCount: 1 };
    }
    if (text.includes('UPDATE prediction_wallets SET linked_did')) {
      const row = wallets.get(params[0]);
      if (!row) return { rows: [], rowCount: 0 };
      row.linked_did = params[1];
      row.linked_at = new Date();
      return { rows: [row], rowCount: 1 };
    }
    if (text.startsWith('SELECT * FROM prediction_wallets WHERE address')) {
      const row = wallets.get(params[0]);
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }
    if (text.includes('SELECT revoked_at')) return { rows: [], rowCount: 0 }; // not revoked
    throw new Error(`unexpected query: ${text.slice(0, 60)}`);
  }),
}));

const signed: any[] = [];
vi.mock('../services/credential.js', async (orig) => ({
  ...(await orig<typeof import('../services/credential.js')>()),
  createJWS: vi.fn(async (payload: any) => { signed.push(payload); return 'header.payload.signature'; }),
}));

const { default: prediction, vcPredictionRoute } = await import('./prediction.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');

const realFetch = globalThis.fetch;
beforeAll(() => {
  globalThis.fetch = (async () => new Response('[]', { status: 200 })) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; });

function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const hex = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
  return { privateKey, hex };
}

const OWNER_DID = 'did:moltrust:owner00000000001';
const OTHER_DID = 'did:moltrust:other00000000001';
const ownerKey = keypair();
const otherKey = keypair();
const ownerWallet = privateKeyToAccount(generatePrivateKey());
const otherWallet = privateKeyToAccount(generatePrivateKey());
const ADDR = ownerWallet.address.toLowerCase();

function didProof(action: 'link' | 'issue', did: string, key: ReturnType<typeof keypair>) {
  const nonce = randomBytes(32).toString('hex');
  challenges.set(nonce, { did, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
  return { nonce, signatureB64url: edSign(null, Buffer.from(holderProofText({ purpose: action === 'link' ? '/prediction/wallet-link' : '/vc/prediction/issue', audience: MOLTRUST_AUDIENCE }, did, nonce)), key.privateKey).toString('base64url') };
}

async function both(action: 'link' | 'issue', did: string, key: ReturnType<typeof keypair>, wallet = ownerWallet) {
  const proof = didProof(action, did, key);
  const walletSignature = await wallet.signMessage({ message: predictionWalletMessage(action, ADDR, did, proof.nonce) });
  return { proof, walletSignature };
}

const post = async (app: any, path: string, body: unknown) => {
  const r = await app.request(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status, body: (await r.json()) as any };
};
const link = (body: Record<string, unknown>) => post(prediction, '/wallet-link', { address: ADDR, ...body });
const issue = (body: Record<string, unknown>) => post(vcPredictionRoute, '/issue', { address: ADDR, ...body });

const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000);

function scoredWallet(linked: string | null, lastSynced: Date | null = daysAgo(1)) {
  wallets.set(ADDR, { address: ADDR, platform: 'polymarket', linked_did: linked, prediction_score: 640, total_bets: 30,
    total_volume: 1200, net_pnl: 80, score_breakdown: null, created_at: '2026-01-01T00:00:00Z', last_synced: lastSynced });
}

beforeEach(() => {
  agents.clear();
  challenges.clear();
  wallets.clear();
  signed.length = 0;
  agents.set(OWNER_DID, ownerKey.hex);
  agents.set(OTHER_DID, otherKey.hex);
});

describe('POST /prediction/wallet-link', () => {
  it('without a DID: registers the wallet, binds nothing', async () => {
    const r = await link({});
    expect(r.status).toBe(200);
    expect(wallets.get(ADDR)!.linked_did).toBeNull();
  });

  it('with a DID but no proofs: 401, nothing written', async () => {
    const r = await link({ did: OWNER_DID });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('wallet_signature_required');
    expect(wallets.has(ADDR)).toBe(false);
  });

  it('with wallet signature and DID proof: binds (no false refusal)', async () => {
    const r = await link({ did: OWNER_DID, ...(await both('link', OWNER_DID, ownerKey)) });
    expect(r.status).toBe(200);
    expect(r.body.linked_did).toBe(OWNER_DID);
  });

  it('foreign DID: wallet signs, but the DID proof is made with another key: 401, binding unchanged', async () => {
    scoredWallet(OWNER_DID);
    const r = await link({ did: OTHER_DID, ...(await both('link', OTHER_DID, ownerKey)) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_signature');
    expect(wallets.get(ADDR)!.linked_did).toBe(OWNER_DID);
  });

  it('foreign wallet: DID proven, but another wallet signs: 401, existing binding not overwritten', async () => {
    scoredWallet(OWNER_DID);
    const r = await link({ did: OTHER_DID, ...(await both('link', OTHER_DID, otherKey, otherWallet)) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_wallet_signature');
    expect(wallets.get(ADDR)!.linked_did).toBe(OWNER_DID);
  });

  it('a registration call without a DID leaves an existing binding as it is', async () => {
    scoredWallet(OWNER_DID);
    await link({});
    expect(wallets.get(ADDR)!.linked_did).toBe(OWNER_DID);
  });

  it('an existing binding is replaced only with both proofs', async () => {
    scoredWallet(OTHER_DID);
    const r = await link({ did: OWNER_DID, ...(await both('link', OWNER_DID, ownerKey)) });
    expect(r.status).toBe(200);
    expect(wallets.get(ADDR)!.linked_did).toBe(OWNER_DID);
  });
});

describe('POST /vc/prediction/issue', () => {
  it('without proofs: 401, nothing signed', async () => {
    scoredWallet(OWNER_DID);
    const r = await issue({ did: OWNER_DID });
    expect(r.status).toBe(401);
    expect(signed).toHaveLength(0);
  });

  it('without a DID: 400, the stored linked_did is not used as subject', async () => {
    scoredWallet(OWNER_DID);
    const r = await issue({});
    expect(r.status).toBe(400);
    expect(signed).toHaveLength(0);
  });

  it('with both proofs: 200, subject is the proven DID (no false refusal)', async () => {
    scoredWallet(OWNER_DID);
    const r = await issue({ did: OWNER_DID, ...(await both('issue', OWNER_DID, ownerKey)) });
    expect(r.status).toBe(200);
    expect(r.body.credential.credentialSubject.id).toBe(OWNER_DID);
    expect(signed).toHaveLength(1);
  });

  it('foreign DID: the wallet owner names a DID it cannot sign for: 401, nothing signed', async () => {
    scoredWallet(null);
    const r = await issue({ did: OTHER_DID, ...(await both('issue', OTHER_DID, ownerKey)) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_signature');
    expect(signed).toHaveLength(0);
  });

  it('foreign wallet: a proven DID cannot take the record of a wallet it does not control', async () => {
    scoredWallet(OTHER_DID);
    const r = await issue({ did: OTHER_DID, ...(await both('issue', OTHER_DID, otherKey, otherWallet)) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_wallet_signature');
    expect(signed).toHaveLength(0);
  });

  it.each([['8 days old', daysAgo(8)], ['from October', new Date('2026-10-24T00:00:00Z')], ['never synced', null]])(
    'track record %s: 409, nothing signed', async (_name, lastSynced) => {
      scoredWallet(OWNER_DID, lastSynced);
      const r = await issue({ did: OWNER_DID, ...(await both('issue', OWNER_DID, ownerKey)) });
      expect(r.status).toBe(409);
      expect(r.body).toMatchObject({ error: 'prediction_data_stale', maxAgeDays: 7 });
      expect(signed).toHaveLength(0);
    });

  it('track record 6 days old: issued, and the credential names the day of the sync', async () => {
    const lastSynced = daysAgo(6);
    scoredWallet(OWNER_DID, lastSynced);
    const r = await issue({ did: OWNER_DID, ...(await both('issue', OWNER_DID, ownerKey)) });
    expect(r.status).toBe(200);
    expect(r.body.credential.credentialSubject.period.to).toBe(lastSynced.toISOString());
  });

  it('a link signature does not serve as an issue signature', async () => {
    scoredWallet(OWNER_DID);
    const proof = didProof('issue', OWNER_DID, ownerKey);
    const walletSignature = await ownerWallet.signMessage({ message: predictionWalletMessage('link', ADDR, OWNER_DID, proof.nonce) });
    const r = await issue({ did: OWNER_DID, proof, walletSignature });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_wallet_signature');
  });
});
