// Class K6 (ops KLASSEN-SWEEP-1219): a verifier binds every input field it
// trusts. POST /api/credential/issue issues a credential for `body.address`,
// paid through x402. The payment proves who paid, so the subject must be the
// payer: the paid request names the payer (x402_payer, set by the x402
// middleware), and the route answers 403 payer_mismatch when the address is a
// different one, or when no payer is known.
//
// First block: the route behind a stand-in for the middleware. Second block:
// the real x402 middleware in front, with the database, the facilitator and
// the chain client stubbed.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
});

const issueCredential = vi.fn();
vi.mock('../services/credential.js', () => ({
  issueCredential: (...args: unknown[]) => issueCredential(...args),
  verifyJWS: () => ({ valid: false, payload: null }),
}));
vi.mock('../lib/aae.js', () => ({ resolveAAE: () => null }));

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

const { default: credentialRoutes } = await import('./credential.js');
const { createX402Middleware } = await import('../middleware/x402.js');

const WALLET = '0x00000000000000000000000000000000000Ab123';
const PAYER = '0xd8f5bB747f7459BF3e1cc1aD041E2cA57B946C38';
const OTHER = '0x1111111111111111111111111111111111111111';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const SETTLED_TX = '0x' + 'ef'.repeat(32);
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

function pad(addr: string): string {
  return '0x' + '0'.repeat(24) + addr.slice(2).toLowerCase();
}

const post = (app: Hono, address: string, headers: Record<string, string> = {}) =>
  app.request('/api/credential/issue', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ address }),
  });

beforeEach(() => {
  issueCredential.mockReset();
  issueCredential.mockImplementation(async (addr: string) => ({ issued_to: addr }));
});

// --- the route ---------------------------------------------------------------------

/** Stands in for the x402 middleware: the payer comes from a test header. */
function behindPayer() {
  const app = new Hono();
  app.use('*', async (c, next) => {
    const payer = c.req.header('X-Test-Payer');
    if (payer !== undefined) c.set('x402_payer', payer === 'null' ? null : payer);
    await next();
  });
  app.route('/', credentialRoutes);
  return app;
}

describe('POST /api/credential/issue binds the subject to the payer', () => {
  it('issues when the payer is the address', async () => {
    const res = await post(behindPayer(), PAYER, { 'X-Test-Payer': PAYER });
    expect(res.status).toBe(200);
    expect(issueCredential).toHaveBeenCalledTimes(1);
    expect(issueCredential.mock.calls[0][0]).toBe(PAYER);
  });

  it('compares addresses without regard to letter case', async () => {
    const res = await post(behindPayer(), PAYER.toLowerCase(), { 'X-Test-Payer': PAYER.toUpperCase().replace('0X', '0x') });
    expect(res.status).toBe(200);
  });

  it('refuses an address that did not pay', async () => {
    const res = await post(behindPayer(), OTHER, { 'X-Test-Payer': PAYER });
    expect(res.status).toBe(403);
    expect((await res.json()).error).toBe('payer_mismatch');
    expect(issueCredential).not.toHaveBeenCalled();
  });

  it('refuses when the payer is unknown', async () => {
    const res = await post(behindPayer(), PAYER, { 'X-Test-Payer': 'null' });
    expect(res.status).toBe(403);
    expect(issueCredential).not.toHaveBeenCalled();
  });

  it('refuses when no payer was set at all', async () => {
    const res = await post(behindPayer(), PAYER);
    expect(res.status).toBe(403);
    expect(issueCredential).not.toHaveBeenCalled();
  });

  it('an invalid address is still a 400', async () => {
    const res = await post(behindPayer(), 'nope', { 'X-Test-Payer': PAYER });
    expect(res.status).toBe(400);
  });
});

// --- behind the real x402 middleware ------------------------------------------------------

function paymentHeader(from: string): string {
  const now = Math.floor(Date.now() / 1000);
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: 'https://api.moltrust.ch/guard/api/credential/issue', mimeType: 'application/json' },
    accepted: {
      scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: '20000', payTo: WALLET,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' },
    },
    payload: {
      signature: '0x' + '11'.repeat(65),
      authorization: {
        from, to: WALLET, value: '20000',
        validAfter: String(now - 60), validBefore: String(now + 600),
        nonce: '0x' + 'a7'.repeat(32),
      },
    },
  })).toString('base64');
}

describe('the x402 middleware hands the payer to the route', () => {
  const app = new Hono();
  app.use('*', createX402Middleware());
  app.route('/', credentialRoutes);

  beforeEach(() => {
    queryMock.mockReset();
    settleMock.mockReset();
    getTransactionReceipt.mockReset();
    queryMock.mockImplementation(async (text: string) => {
      if (text.includes('INSERT INTO x402_authorizations')) return { rows: [], rowCount: 1 };
      if (text.includes('INSERT INTO x402_receipts')) return { rows: [], rowCount: 1 };
      if (text.includes('UPDATE x402_authorizations')) return { rows: [], rowCount: 1 };
      return { rows: [], rowCount: 0 };
    });
    settleMock.mockResolvedValue({ ok: true, txHash: SETTLED_TX, payer: PAYER.toLowerCase() });
    getTransactionReceipt.mockResolvedValue({
      status: 'success', blockNumber: 7n,
      logs: [{
        address: USDC, topics: [TRANSFER_TOPIC, pad(PAYER), pad(WALLET)],
        data: ('0x' + (20_000n).toString(16).padStart(64, '0')) as `0x${string}`,
      }],
    });
  });

  it('a payment from the address issues', async () => {
    const res = await post(app, PAYER, { 'PAYMENT-SIGNATURE': paymentHeader(PAYER) });
    expect(res.status).toBe(200);
    expect(issueCredential).toHaveBeenCalledTimes(1);
  });

  it('a payment from another wallet issues nothing', async () => {
    const res = await post(app, OTHER, { 'PAYMENT-SIGNATURE': paymentHeader(PAYER) });
    expect(res.status).toBe(403);
    expect((await res.json()).error).toBe('payer_mismatch');
    expect(issueCredential).not.toHaveBeenCalled();
  });

  it('without a payment the route is not reached', async () => {
    const res = await post(app, PAYER);
    expect(res.status).toBe(402);
    expect(issueCredential).not.toHaveBeenCalled();
  });
});
