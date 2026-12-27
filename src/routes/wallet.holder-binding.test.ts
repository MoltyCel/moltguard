// POST /api/wallet/attest writes wallet_attestations.wallet_score, which the
// trust score reads. A row is written for a DID only when the caller proves
// both the wallet (EIP-191 signature naming the DID and the nonce) and the DID
// (Ed25519 signature over the same nonce with the registered key).
//
// Real signatures on both sides; the database and the USDC balance reads are stubbed.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, randomBytes, sign as edSign } from 'node:crypto';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

const USDC_BASE = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const balances = new Map<string, bigint>();

vi.mock('viem', async (orig) => ({
  ...(await orig<typeof import('viem')>()),
  createPublicClient: () => ({
    readContract: async ({ address, args }: any) =>
      address.toLowerCase() === USDC_BASE ? (balances.get(String(args[0]).toLowerCase()) ?? 0n) : 0n,
  }),
}));

type Challenge = { did: string | null; expires_at: string; used: boolean };
const agents = new Map<string, string>();
const challenges = new Map<string, Challenge>();
const attestations = new Map<string, { did: string; wallet: string; total_usdc: number; wallet_score: number }>();
let writes = 0;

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
  if (text.includes('INSERT INTO wallet_attestations')) {
    const [did, wallet, total_usdc, wallet_score] = params;
    writes++;
    attestations.set(did, { did, wallet, total_usdc, wallet_score });
    return { rows: [], rowCount: 1 };
  }
  if (text.includes('SELECT revoked_at')) return { rows: [], rowCount: 0 }; // not revoked
  throw new Error(`unexpected query: ${text.slice(0, 60)}`);
});

vi.mock('../services/db.js', () => ({
  default: { connect: async () => ({ query, release: () => {} }), query },
  query,
}));

const { default: wallet } = await import('./wallet.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');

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
const OTHER_ADDR = otherWallet.address.toLowerCase();

function didProof(did: string, key: ReturnType<typeof keypair>, challengeDid: string | null = did) {
  const nonce = randomBytes(32).toString('hex');
  challenges.set(nonce, { did: challengeDid, expires_at: new Date(Date.now() + 300_000).toISOString(), used: false });
  return { nonce, signatureB64url: edSign(null, Buffer.from(holderProofText({ purpose: '/api/wallet/attest', audience: MOLTRUST_AUDIENCE }, did, nonce)), key.privateKey).toString('base64url') };
}

async function both(address: string, did: string, key: ReturnType<typeof keypair>, signer = ownerWallet, action: 'attest' | 'link' = 'attest') {
  const proof = didProof(did, key);
  const walletSignature = await signer.signMessage({ message: predictionWalletMessage(action, address, did, proof.nonce) });
  return { proof, walletSignature };
}

const attest = async (body: Record<string, unknown>) => {
  const r = await wallet.request('/api/wallet/attest', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  return { status: r.status, body: (await r.json()) as any };
};

beforeEach(() => {
  agents.clear();
  challenges.clear();
  attestations.clear();
  balances.clear();
  writes = 0;
  agents.set(OWNER_DID, ownerKey.hex);
  agents.set(OTHER_DID, otherKey.hex);
  balances.set(ADDR, 2000n * 1_000_000n);
});

describe('POST /api/wallet/attest', () => {
  it('without a DID: returns the balance view, writes nothing', async () => {
    const r = await attest({ wallet: ADDR });
    expect(r.status).toBe(200);
    expect(r.body.wallet_score).toBe(20);
    expect(writes).toBe(0);
  });

  it('with a DID but no proofs: 401, nothing written', async () => {
    const r = await attest({ wallet: ADDR, did: OWNER_DID });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('wallet_signature_required');
    expect(writes).toBe(0);
  });

  it('with a DID proof but no wallet signature: 401, nothing written', async () => {
    const r = await attest({ wallet: ADDR, did: OWNER_DID, proof: didProof(OWNER_DID, ownerKey) });
    expect(r.status).toBe(401);
    expect(writes).toBe(0);
  });

  it('a non-string DID: 400, nothing written', async () => {
    const r = await attest({ wallet: ADDR, did: { id: OWNER_DID } });
    expect(r.status).toBe(400);
    expect(writes).toBe(0);
  });

  it('wallet signature from a different wallet: 401, nothing written', async () => {
    const r = await attest({ wallet: ADDR, did: OWNER_DID, ...(await both(ADDR, OWNER_DID, ownerKey, otherWallet)) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_wallet_signature');
    expect(writes).toBe(0);
  });

  it('DID proof made with the key of a different DID: 401, nothing written', async () => {
    const r = await attest({ wallet: ADDR, did: OTHER_DID, ...(await both(ADDR, OTHER_DID, ownerKey)) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_signature');
    expect(writes).toBe(0);
  });

  it('challenge nonce issued for a different DID: 403, nothing written', async () => {
    const proof = didProof(OTHER_DID, otherKey, OWNER_DID);
    const walletSignature = await ownerWallet.signMessage({ message: predictionWalletMessage('attest', ADDR, OTHER_DID, proof.nonce) });
    const r = await attest({ wallet: ADDR, did: OTHER_DID, proof, walletSignature });
    expect(r.status).toBe(403);
    expect(writes).toBe(0);
  });

  it("another DID's row is not overwritten without that DID's proof", async () => {
    attestations.set(OWNER_DID, { did: OWNER_DID, wallet: ADDR, total_usdc: 2000, wallet_score: 20 });
    const unproven = await attest({ wallet: OTHER_ADDR, did: OWNER_DID });
    expect(unproven.status).toBe(401);
    // the caller controls its own wallet and DID, but names OWNER_DID
    const foreign = await attest({ wallet: OTHER_ADDR, did: OWNER_DID, ...(await both(OTHER_ADDR, OWNER_DID, otherKey, otherWallet)) });
    expect(foreign.status).toBe(401);
    expect(writes).toBe(0);
    expect(attestations.get(OWNER_DID)).toMatchObject({ wallet: ADDR, wallet_score: 20 });
  });

  it('a wallet-link signature does not serve as an attest signature', async () => {
    const r = await attest({ wallet: ADDR, did: OWNER_DID, ...(await both(ADDR, OWNER_DID, ownerKey, ownerWallet, 'link')) });
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('invalid_wallet_signature');
    expect(writes).toBe(0);
  });

  it('a proof is single-use: replaying it is refused', async () => {
    const proofs = await both(ADDR, OWNER_DID, ownerKey);
    expect((await attest({ wallet: ADDR, did: OWNER_DID, ...proofs })).status).toBe(200);
    const again = await attest({ wallet: ADDR, did: OWNER_DID, ...proofs });
    expect(again.status).toBe(409);
    expect(writes).toBe(1);
  });

  it('with wallet signature and DID proof: 200, row written (no false refusal)', async () => {
    const r = await attest({ wallet: ADDR, did: OWNER_DID, ...(await both(ADDR, OWNER_DID, ownerKey)) });
    expect(r.status).toBe(200);
    expect(r.body.wallet_score).toBe(20);
    expect(writes).toBe(1);
    expect(attestations.get(OWNER_DID)).toMatchObject({ wallet: ADDR, wallet_score: 20 });
  });

  it('the owner can replace its own row with both proofs', async () => {
    attestations.set(OWNER_DID, { did: OWNER_DID, wallet: OTHER_ADDR, total_usdc: 0, wallet_score: 0 });
    const r = await attest({ wallet: ADDR, did: OWNER_DID, ...(await both(ADDR, OWNER_DID, ownerKey)) });
    expect(r.status).toBe(200);
    expect(attestations.get(OWNER_DID)).toMatchObject({ wallet: ADDR, wallet_score: 20 });
  });
});
