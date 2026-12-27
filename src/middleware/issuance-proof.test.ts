// A paid issuance request without valid holder binding is refused before x402
// settles it. Without the precheck, x402 settles /vc/*/issue before the handler
// runs, and a refused request would have been charged 5 USDC.
//
// Real Ed25519 and EIP-191/EIP-712 signatures with test-only keys; the
// database, the facilitator and the chain client are stubbed.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { privateKeyToAccount } from 'viem/accounts';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';

const WALLET = '0x00000000000000000000000000000000000Ab123';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const SETTLED_TX = '0x' + 'cf'.repeat(32);
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const PRICE = '5000000';
// Test-only keys, hold nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);
const predictionWallet = privateKeyToAccount(('0x' + '43'.repeat(32)) as `0x${string}`);

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

const queryMock = vi.fn();
vi.mock('../services/db.js', () => ({
  query: (text: string, params?: unknown[]) => queryMock(text, params),
  default: {},
}));
const settleMock = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({
  settle: (payload: unknown, requirements: unknown) => settleMock(payload, requirements),
}));
const getTransactionReceipt = vi.fn();
vi.mock('viem', async (importOriginal) => {
  const actual = await importOriginal<typeof import('viem')>();
  return { ...actual, createPublicClient: () => ({ getTransactionReceipt }) };
});

const { createX402Middleware } = await import('./x402.js');
const { issuanceProofPrecheck } = await import('./issuance-proof.js');
const { requireHolderBinding } = await import('../services/challenge.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');
const { setSkillTransport } = await import('../services/skillFetch.js');

function makeKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  return { privateKey, publicKeyHex: der.subarray(12).toString('hex') };
}
const owner = makeKeypair();
const stranger = makeKeypair();
const SUBJECT = 'did:moltrust:aaaabbbbccccdddd';
const NONCE = 'ab'.repeat(32);
const sig = (key: any, purpose: string) =>
  edSign(null, Buffer.from(holderProofText({ purpose, audience: MOLTRUST_AUDIENCE }, SUBJECT, NONCE)), key).toString('base64url');

// Stand-ins for the four handlers: they run the real requireHolderBinding, as
// the routes do, and answer 200 with a credential.
let handlerRuns = 0;
let settledBeforeHandler: boolean | null = null;
function handler(field: string) {
  return async (c: any) => {
    handlerRuns += 1;
    settledBeforeHandler = settleMock.mock.calls.length > 0;
    const body = await c.req.json();
    const pop = await requireHolderBinding(body[field], body.proof, c.req.path);
    if (!pop.ok) return c.json({ error: pop.error, message: pop.detail }, pop.status);
    return c.json({ credential: { credentialSubject: { id: body[field] } } });
  };
}

function buildApp(withPrecheck: boolean) {
  const app = new Hono();
  if (withPrecheck) app.use('*', issuanceProofPrecheck());
  app.use('*', createX402Middleware());
  app.post('/vc/skill/issue', handler('authorDID'));
  app.post('/vc/prediction/issue', handler('did'));
  app.post('/vc/buyer-agent/issue', handler('agentDID'));
  app.post('/vc/travel-agent/issue', handler('agentDID'));
  return app;
}
const app = buildApp(true);
const unprotected = buildApp(false);

let challenge: { id: number; did: string | null; expires_at: string; used: boolean };
let nonceUpdates = 0;
let predictionRow: Record<string, unknown> | null;

async function payment(path: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const authorization = {
    from: payer.address, to: WALLET, value: PRICE,
    validAfter: String(now - 60), validBefore: String(now + 600),
    nonce: ('0x' + 'a7'.repeat(32)) as `0x${string}`,
  };
  const signature = await payer.signTypedData({
    domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: USDC },
    types: {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' }, { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    message: {
      from: authorization.from, to: WALLET.toLowerCase() as `0x${string}`, value: BigInt(PRICE),
      validAfter: BigInt(authorization.validAfter), validBefore: BigInt(authorization.validBefore),
      nonce: authorization.nonce,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: `https://api.moltrust.ch/guard${path}`, mimeType: 'application/json' },
    accepted: {
      scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: PRICE, payTo: WALLET,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' },
    },
    payload: { signature, authorization },
  })).toString('base64');
}

const pad = (a: string) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();

// The SKILL.md the precheck reads, by the subject of these requests.
setSkillTransport({
  resolve: async () => [{ address: '140.82.121.3', family: 4 }],
  send: async () => ({
    status: 200, location: null,
    body: `---\nname: s\ndescription: d\nlicense: MIT\nauthor: ${SUBJECT}\n---\n# S\n`,
  }),
});

beforeEach(() => {
  vi.stubGlobal('fetch', async () => { throw new Error('no network in this test'); });
  handlerRuns = 0;
  settledBeforeHandler = null;
  nonceUpdates = 0;
  predictionRow = { prediction_score: 61, last_synced: new Date() };
  challenge = { id: 1, did: SUBJECT, expires_at: new Date(Date.now() + 60_000).toISOString(), used: false };
  queryMock.mockReset();
  settleMock.mockReset();
  getTransactionReceipt.mockReset();
  queryMock.mockImplementation(async (text: string) => {
    if (text.includes('FROM vc_challenges WHERE nonce')) return { rows: [{ ...challenge }], rowCount: 1 };
    if (text.includes('SELECT public_key_hex FROM agents')) return { rows: [{ public_key_hex: owner.publicKeyHex }], rowCount: 1 };
    if (text.includes('UPDATE vc_challenges SET used')) { nonceUpdates += 1; challenge.used = true; return { rows: [], rowCount: 1 }; }
    if (text.includes('FROM prediction_wallets')) return { rows: predictionRow ? [predictionRow] : [], rowCount: predictionRow ? 1 : 0 };
    return { rows: [], rowCount: 1 };
  });
  settleMock.mockResolvedValue({ ok: true, txHash: SETTLED_TX, payer: payer.address.toLowerCase() });
  getTransactionReceipt.mockResolvedValue({
    status: 'success',
    blockNumber: 23456789n,
    logs: [{
      address: USDC,
      topics: [TRANSFER_TOPIC, pad(payer.address), pad(WALLET)],
      data: ('0x' + BigInt(PRICE).toString(16).padStart(64, '0')) as `0x${string}`,
    }],
  });
});

async function walletSig(did: string) {
  return predictionWallet.signMessage({ message: predictionWalletMessage('issue', predictionWallet.address, did, NONCE) });
}

const ROUTES = [
  { path: '/vc/skill/issue', field: 'authorDID' },
  { path: '/vc/prediction/issue', field: 'did' },
  { path: '/vc/buyer-agent/issue', field: 'agentDID' },
  { path: '/vc/travel-agent/issue', field: 'agentDID' },
];

/** What each route needs besides its subject; without it the body is refused before the proof is read. */
const REST: Record<string, Record<string, unknown>> = {
  '/vc/skill/issue': { repositoryUrl: 'https://github.com/example/skill' },
  '/vc/buyer-agent/issue': { humanDID: 'did:web:human.example' },
  '/vc/travel-agent/issue': { principalDID: 'did:web:principal.example', travelers: [{ name: 'A' }] },
};

async function body(path: string, field: string, proof: unknown, extra: Record<string, unknown> = {}) {
  const b: Record<string, unknown> = { [field]: SUBJECT, ...REST[path], ...extra };
  if (proof !== undefined) b.proof = proof;
  if (path === '/vc/prediction/issue') {
    b.address = predictionWallet.address;
    if (!('walletSignature' in extra)) b.walletSignature = await walletSig(SUBJECT);
  }
  return JSON.stringify(b);
}

async function post(target: Hono, path: string, payload: string, paid = true) {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (paid) headers['PAYMENT-SIGNATURE'] = await payment(path);
  return target.request(path, { method: 'POST', headers, body: payload });
}

describe('before the precheck: a paid request without proof was charged, then refused', () => {
  it('/vc/skill/issue: settled, then 401', async () => {
    const res = await post(unprotected, '/vc/skill/issue', await body('/vc/skill/issue', 'authorDID', undefined));
    expect(res.status).toBe(401);
    expect(settleMock).toHaveBeenCalledTimes(1);
    expect(settledBeforeHandler).toBe(true);
  });
});

describe.each(ROUTES)('$path: holder binding before settlement', (r) => {
  it('paid, no proof: 401, nothing settled, handler not reached', async () => {
    const res = await post(app, r.path, await body(r.path, r.field, undefined));
    expect(res.status).toBe(401);
    // The prediction route checks the wallet signature over the proof nonce
    // first, as its handler does; without a nonce that fails first.
    expect((await res.json()).error).toBe(r.path === '/vc/prediction/issue' ? 'wallet_signature_required' : 'proof_required');
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=holder_binding');
    expect(settleMock).not.toHaveBeenCalled();
    expect(handlerRuns).toBe(0);
  });

  it('paid, foreign DID (proof signed by another key): 401, nothing settled', async () => {
    const res = await post(app, r.path, await body(r.path, r.field, { nonce: NONCE, signatureB64url: sig(stranger.privateKey, r.path) }));
    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe('invalid_signature');
    expect(settleMock).not.toHaveBeenCalled();
    expect(handlerRuns).toBe(0);
  });

  it('paid, nonce issued for another DID: 403, nothing settled', async () => {
    challenge.did = 'did:moltrust:1111222233334444';
    const res = await post(app, r.path, await body(r.path, r.field, { nonce: NONCE, signatureB64url: sig(owner.privateKey, r.path) }));
    expect(res.status).toBe(403);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('paid, used nonce: 409, nothing settled', async () => {
    challenge.used = true;
    const res = await post(app, r.path, await body(r.path, r.field, { nonce: NONCE, signatureB64url: sig(owner.privateKey, r.path) }));
    expect(res.status).toBe(409);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('paid, subject DID missing: 400, nothing settled', async () => {
    const res = await post(app, r.path, JSON.stringify({ proof: { nonce: NONCE, signatureB64url: sig(owner.privateKey, r.path) } }));
    expect(res.status).toBe(400);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('silence probe: paid with valid proof, the precheck lets it through and the handler issues', async () => {
    const res = await post(app, r.path, await body(r.path, r.field, { nonce: NONCE, signatureB64url: sig(owner.privateKey, r.path) }));
    expect(res.status).toBe(200);
    expect((await res.json()).credential.credentialSubject.id).toBe(SUBJECT);
    expect(handlerRuns).toBe(1);
    expect(settleMock).toHaveBeenCalledTimes(1);
    // Only the handler consumes the nonce; the precheck reads it.
    expect(nonceUpdates).toBe(1);
  });

  it('unpaid, empty body: 402 stays for price discovery, no proof lookup', async () => {
    const res = await app.request(r.path, { method: 'POST' });
    expect(res.status).toBe(402);
    expect(queryMock.mock.calls.filter(([t]) => String(t).includes('vc_challenges'))).toHaveLength(0);
  });
});

describe('/vc/prediction/issue: wallet signature before settlement', () => {
  it('paid, valid proofs, a platform the figures do not come from: 400, nothing settled', async () => {
    const res = await post(app, '/vc/prediction/issue', await body('/vc/prediction/issue', 'did',
      { nonce: NONCE, signatureB64url: sig(owner.privateKey, '/vc/prediction/issue') }, { platform: 'kalshi' }));
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'unsupported_platform', charged: false });
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('paid, valid DID proof, no wallet signature: 401, nothing settled', async () => {
    const res = await post(app, '/vc/prediction/issue', await body('/vc/prediction/issue', 'did',
      { nonce: NONCE, signatureB64url: sig(owner.privateKey, '/vc/prediction/issue') }, { walletSignature: undefined }));
    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe('wallet_signature_required');
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('paid, wallet signature for another DID: 401, nothing settled', async () => {
    const res = await post(app, '/vc/prediction/issue', await body('/vc/prediction/issue', 'did',
      { nonce: NONCE, signatureB64url: sig(owner.privateKey, '/vc/prediction/issue') },
      { walletSignature: await walletSig('did:moltrust:1111222233334444') }));
    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe('invalid_wallet_signature');
    expect(settleMock).not.toHaveBeenCalled();
  });
});

describe('/vc/prediction/issue: track record before settlement', () => {
  const paid = async () => post(app, '/vc/prediction/issue',
    await body('/vc/prediction/issue', 'did', { nonce: NONCE, signatureB64url: sig(owner.privateKey, '/vc/prediction/issue') }));

  it('paid, last sync older than the limit: 409, nothing settled', async () => {
    predictionRow = { prediction_score: 61, last_synced: new Date(Date.now() - 8 * 86_400_000) };
    const res = await paid();
    expect(res.status).toBe(409);
    expect((await res.json()).error).toBe('prediction_data_stale');
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=prediction_data');
    expect(settleMock).not.toHaveBeenCalled();
    expect(handlerRuns).toBe(0);
  });

  it('paid, wallet without a track record: 404, nothing settled', async () => {
    predictionRow = null;
    const res = await paid();
    expect(res.status).toBe(404);
    expect(settleMock).not.toHaveBeenCalled();
  });
});

describe('the precheck stays out of everything else', () => {
  it('GET on an issuance path is not prechecked', async () => {
    const res = await app.request('/vc/skill/issue', { headers: { 'PAYMENT-SIGNATURE': 'x' } });
    expect(queryMock.mock.calls.filter(([t]) => String(t).includes('vc_challenges'))).toHaveLength(0);
    expect(res.status).not.toBe(401);
  });

  it('database error during the check: 503, nothing settled', async () => {
    queryMock.mockImplementation(async () => { throw new Error('db down'); });
    const res = await post(app, '/vc/skill/issue', await body('/vc/skill/issue', 'authorDID', { nonce: NONCE, signatureB64url: sig(owner.privateKey, '/vc/skill/issue') }));
    expect(res.status).toBe(503);
    expect(settleMock).not.toHaveBeenCalled();
  });
});
