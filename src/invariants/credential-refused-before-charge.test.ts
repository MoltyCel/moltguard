// Enforces docs/invariants/credential-refused-before-charge.md: a paid
// POST /api/credential/issue that is refused costs nothing.
//
// The real route, precheck and x402 middleware run in the order of
// src/index.ts; the signing key, the score, the database, the facilitator and
// the chain client are stubbed.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { generateKeyPairSync } from 'node:crypto';
import { privateKeyToAccount } from 'viem/accounts';

const PAY_TO = '0x00000000000000000000000000000000000Ab123';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const PRICE = '20000';
const PATH = '/api/credential/issue';
const TX = '0x' + 'cf'.repeat(32);
// Test-only key, holds nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);
const OTHER = '0x1111111111111111111111111111111111111111';

const keys = vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  return { priv: '' };
});
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
vi.mock('../services/scoring.js', () => ({
  calculateAgentScore: vi.fn(async () => ({
    score: 50, signals: { sybilScore: 0, erc8004Registered: false, moltrustVerified: false },
  })),
}));

/** What the payment tables hold: spent nonces, spent transaction hashes, booked payments. */
const db = { nonces: new Set<string>(), hashes: new Set<string>(), booked: 0 };
const query = async (text: string, params: any[] = []) => {
  const add = (set: Set<string>) => {
    const fresh = !set.has(params[0]);
    set.add(params[0]);
    return { rows: [], rowCount: fresh ? 1 : 0 };
  };
  if (text.includes('INSERT INTO x402_authorizations')) return add(db.nonces);
  if (text.includes('INSERT INTO x402_receipts')) {
    return text.includes('DO UPDATE') ? { rows: [], rowCount: 1 } : add(db.hashes);
  }
  if (text.includes('DELETE FROM x402_receipts')) db.hashes.delete(params[0]);
  if (text.includes('INSERT INTO payment_events')) db.booked += 1;
  return { rows: [], rowCount: 1 };
};
vi.mock('../services/db.js', () => ({ query: (t: string, p?: any[]) => query(t, p), default: {} }));
const settle = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...a: unknown[]) => settle(...a) }));
const chain = vi.hoisted(() => ({ getTransactionReceipt: null as any, getBlock: null as any }));
vi.mock('viem', async (importOriginal) => ({
  ...(await importOriginal<typeof import('viem')>()),
  createPublicClient: () => chain,
}));

const { createX402Middleware } = await import('../middleware/x402.js');
const { issuanceProofPrecheck } = await import('../middleware/issuance-proof.js');
const { default: credentialRoutes } = await import('../routes/credential.js');

const app = new Hono();
app.use('*', issuanceProofPrecheck());
app.use('*', createX402Middleware());
app.route('/', credentialRoutes);
app.onError((_err, c) => c.json({ error: 'internal_error' }, 500));

const of = (address: unknown) => JSON.stringify({ address });

/** Bodies without a usable address, as sent. */
const NO_ADDRESS: Array<[string, string]> = [
  ['no body', ''],
  ['no JSON', '['],
  ['null', 'null'],
  ['an empty object', JSON.stringify({})],
  ['a short address', of('0x123')],
  ['an ENS name', of('vitalik.eth')],
  ['a list holding the address', of([payer.address])],
];

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64');

/** An EIP-3009 authorization signed by `payer`: money moves only when it is settled. */
async function authorization(): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const a = {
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
      from: a.from, to: PAY_TO.toLowerCase() as `0x${string}`, value: BigInt(PRICE),
      validAfter: BigInt(a.validAfter), validBefore: BigInt(a.validBefore), nonce: a.nonce,
    },
  });
  return b64({
    x402Version: 2,
    resource: { url: `https://api.moltrust.ch/guard${PATH}`, mimeType: 'application/json' },
    accepted: {
      scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: PRICE, payTo: PAY_TO,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' },
    },
    payload: { signature, authorization: a },
  });
}

/** A USDC transfer already on chain, named by its hash. It pays for one request. */
const transfer = b64({ txHash: TX, network: 8453 });

const send = (body: string, headers: Record<string, string> = {}) => app.request(PATH, {
  method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body,
});

function expectNothingUsed() {
  expect(settle).not.toHaveBeenCalled();
  expect([...db.nonces, ...db.hashes]).toEqual([]);
  expect(db.booked).toBe(0);
}

beforeAll(async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  keys.priv = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64');
  (await import('../config.js')).CONFIG.publicKey =
    Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })).toString('base64');
});

beforeEach(() => {
  db.nonces.clear();
  db.hashes.clear();
  db.booked = 0;
  settle.mockReset().mockResolvedValue({ ok: true, txHash: TX, payer: payer.address.toLowerCase() });
  const pad = (a: string) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();
  chain.getTransactionReceipt = vi.fn(async () => ({
    status: 'success', blockNumber: 7n,
    logs: [{
      address: USDC, topics: [TRANSFER_TOPIC, pad(payer.address), pad(PAY_TO)],
      data: '0x' + BigInt(PRICE).toString(16).padStart(64, '0'),
    }],
  }));
  chain.getBlock = vi.fn(async () => ({ timestamp: BigInt(Math.floor(Date.now() / 1000) - 5) }));
});

describe('invariant: a refused AgentTrustCredential request is not charged', () => {
  describe.each(['PAYMENT-SIGNATURE', 'X-PAYMENT'])('payment in %s', (header) => {
    it.each(NO_ADDRESS)('%s: 400 invalid_address, nothing settled', async (_name, body) => {
      const res = await send(body, { [header]: await authorization() });
      expectNothingUsed();
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ error: 'invalid_address', charged: false });
      expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=invalid_address');
    });

    it('an address that does not pay: 403 payer_mismatch, nothing settled', async () => {
      const res = await send(of(OTHER), { [header]: await authorization() });
      expectNothingUsed();
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: 'payer_mismatch', charged: false });
      expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=payer_mismatch');
    });
  });

  it.each(NO_ADDRESS)('direct transfer, %s: the transfer is not used', async (_name, body) => {
    const res = await send(body, { 'PAYMENT-SIGNATURE': transfer });
    expectNothingUsed();
    expect(res.status).toBe(400);
  });

  it('direct transfer from another wallet: refused, and it still pays for its sender', async () => {
    const refused = await send(of(OTHER), { 'PAYMENT-SIGNATURE': transfer });
    expectNothingUsed();
    expect(refused.status).toBe(402);
    expect(await refused.json()).toMatchObject({ paymentError: 'payer_mismatch' });

    const issued = await send(of(payer.address), { 'PAYMENT-SIGNATURE': transfer });
    expect(issued.status).toBe(200);
    expect(db.booked).toBe(1);
  });

  it.each([['as signed', payer.address], ['in lower case', payer.address.toLowerCase()]])(
    'the payer itself (%s) is charged once and gets the credential',
    async (_name, address) => {
      const res = await send(of(address), { 'PAYMENT-SIGNATURE': await authorization() });
      expect(res.status).toBe(200);
      expect(((await res.json()) as any).type).toContain('AgentTrustCredential');
      expect(settle).toHaveBeenCalledTimes(1);
    },
  );

  it.each([...NO_ADDRESS, ['another wallet', of(OTHER)]])('unpaid, %s: 402 with the same offer', async (_name, body) => {
    const res = await send(body);
    expect(res.status).toBe(402);
    const good = await send(of(payer.address));
    expect(res.headers.get('PAYMENT-REQUIRED')).toBe(good.headers.get('PAYMENT-REQUIRED'));
    expectNothingUsed();
  });
});
