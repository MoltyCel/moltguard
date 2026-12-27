// Enforces docs/invariants/assessment-no-mandate.md: an AgentTrustCredential is
// an assessment of a wallet and carries no authorization envelope, and a
// request that brings one is refused before it is charged.
//
// The real route, precheck and x402 middleware run; the signing key, the score,
// the database, the facilitator and the chain client are stubbed.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { generateKeyPairSync } from 'node:crypto';
import { privateKeyToAccount } from 'viem/accounts';

const PAY_TO = '0x00000000000000000000000000000000000Ab123';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const PRICE = '20000';
const PATH = '/api/credential/issue';
// Test-only key, holds nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);

const keys = vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  return { priv: '' };
});
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
vi.mock('../services/db.js', () => ({ query: vi.fn(async () => ({ rows: [], rowCount: 1 })), default: {} }));
vi.mock('../services/scoring.js', () => ({
  calculateAgentScore: vi.fn(async () => ({
    score: 50, signals: { sybilScore: 0, erc8004Registered: false, moltrustVerified: false },
  })),
}));
const settle = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...a: unknown[]) => settle(...a) }));
const getTransactionReceipt = vi.fn();
vi.mock('viem', async (importOriginal) => ({
  ...(await importOriginal<typeof import('viem')>()),
  createPublicClient: () => ({ getTransactionReceipt }),
}));

const { createX402Middleware } = await import('../middleware/x402.js');
const { issuanceProofPrecheck } = await import('../middleware/issuance-proof.js');
const { default: credentialRoutes } = await import('../routes/credential.js');

// The order of src/index.ts.
const app = new Hono();
app.use('*', issuanceProofPrecheck());
app.use('*', createX402Middleware());
app.route('/', credentialRoutes);

/** A narrowing and a widening envelope, and values that are no envelope. */
const ENVELOPES: Array<[string, unknown]> = [
  ['a narrower envelope', { constraints: { limits: { autonomousThreshold: 10 } } }],
  ['a wider envelope', { mandate: { allowedActions: ['**'] } }],
  ['an empty envelope', {}],
  ['a string', 'x'],
  ['false', false],
];

async function payment(): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const authorization = {
    from: payer.address, to: PAY_TO, value: PRICE, validAfter: String(now - 60), validBefore: String(now + 600),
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
      from: authorization.from, to: PAY_TO.toLowerCase() as `0x${string}`, value: BigInt(PRICE),
      validAfter: BigInt(authorization.validAfter), validBefore: BigInt(authorization.validBefore),
      nonce: authorization.nonce,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: `https://api.moltrust.ch/guard${PATH}`, mimeType: 'application/json' },
    accepted: {
      scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: PRICE, payTo: PAY_TO,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' },
    },
    payload: { signature, authorization },
  })).toString('base64');
}

const post = (target: Hono<any>, body: unknown, headers: Record<string, string> = {}) => target.request(PATH, {
  method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
});
const paid = async (body: unknown) => post(app, body, { 'PAYMENT-SIGNATURE': await payment() });

/** Every key of a JSON value, at any depth. */
const keysOf = (v: unknown): string[] => (v && typeof v === 'object'
  ? Object.entries(v).flatMap(([k, x]) => [k, ...keysOf(x)]) : []);

beforeAll(async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  keys.priv = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64');
  (await import('../config.js')).CONFIG.publicKey =
    Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })).toString('base64');
});

beforeEach(() => {
  settle.mockReset().mockResolvedValue({ ok: true, txHash: '0x' + 'cf'.repeat(32), payer: payer.address.toLowerCase() });
  const pad = (a: string) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();
  getTransactionReceipt.mockReset().mockResolvedValue({
    status: 'success', blockNumber: 23456789n,
    logs: [{
      address: USDC, topics: [TRANSFER_TOPIC, pad(payer.address), pad(PAY_TO)],
      data: '0x' + BigInt(PRICE).toString(16).padStart(64, '0'),
    }],
  });
});

describe('invariant: an assessment carries no mandate', () => {
  it('a paid AgentTrustCredential has no envelope, in the answer or in the signed payload', async () => {
    const res = await paid({ address: payer.address });
    expect(res.status).toBe(200);
    expect(settle).toHaveBeenCalledTimes(1);
    const vc = (await res.json()) as any;
    const payload = JSON.parse(Buffer.from(vc.proof.jws.split('.')[1], 'base64url').toString());
    expect(vc.type).toContain('AgentTrustCredential');
    expect(payload.vc).toMatchObject({ id: `did:pkh:eip155:8453:${payer.address}`, trustScore: 50, chain: 'base' });
    for (const k of ['authorizationEnvelope', 'mandate', 'constraints', 'allowedActions', 'holderBinding']) {
      expect(keysOf(vc), `${k} in the answer`).not.toContain(k);
      expect(keysOf(payload), `${k} in the signed payload`).not.toContain(k);
    }
  });

  it.each(ENVELOPES)('a paid request with %s is refused with a reason and not charged', async (_name, authorizationEnvelope) => {
    const res = await paid({ address: payer.address, authorizationEnvelope });
    const text = await res.text();
    expect(settle).not.toHaveBeenCalled();
    expect(res.status).toBe(400);
    expect(JSON.parse(text)).toMatchObject({ error: 'envelope_not_supported', charged: false });
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=envelope_not_supported');
    expect(text).not.toMatch(/"jws"/);
  });

  // Without a payment header the precheck does not see the request. The route
  // refuses it, and does so before it asks for a payer.
  it.each(ENVELOPES)('the route itself refuses %s', async (_name, authorizationEnvelope) => {
    const res = await post(credentialRoutes, { address: payer.address, authorizationEnvelope });
    expect(res.status).toBe(400);
    expect(((await res.json()) as any).error).toBe('envelope_not_supported');
  });

  it('an unpaid request keeps its 402, whatever the body', async () => {
    expect((await post(app, {})).status).toBe(402);
    expect((await post(app, { address: payer.address, authorizationEnvelope: {} })).status).toBe(402);
  });

  it('null counts as no envelope', async () => {
    expect((await paid({ address: payer.address, authorizationEnvelope: null })).status).toBe(200);
  });
});
