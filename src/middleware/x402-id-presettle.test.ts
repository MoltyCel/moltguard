// X402-FIX (2026-12-01): the three routes that take a market or condition id
// check it before anything is quoted or settled. On 17.11. and 25.11. a buyer
// paid 0.01 USDC for GET /api/market/check/0 and got a 400. Every case that
// must not charge asserts that settle() was never called.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';

const WALLET = '0x00000000000000000000000000000000000Ab123';
const PAYER = '0xd8f5bB747f7459BF3e1cc1aD041E2cA57B946C38';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const SETTLED_TX = '0x' + 'cf'.repeat(32);
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const CONDITION = '0x' + 'ab'.repeat(32);

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

vi.mock('../services/db.js', () => ({
  query: async () => ({ rows: [], rowCount: 1 }),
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
const radarExists = vi.fn();
const gammaExists = vi.fn();
vi.mock('./x402-id-exists.js', () => ({
  radarMarketExists: (id: string) => radarExists(id),
  polymarketMarketExists: (id: string) => gammaExists(id),
}));

const { createX402Middleware } = await import('./x402.js');
const app = new Hono();
app.use('*', createX402Middleware());
app.get('/api/market/check/:marketId', (c) => c.json({ served: c.req.param('marketId') }));
app.get('/prediction/integrity/:market_id', (c) => c.json({ served: c.req.param('market_id') }));
app.get('/radar/market/:id', (c) => c.json({ served: c.req.param('id') }));

const pad = (a: string) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();

function paid(path: string, amount: string): Record<string, string> {
  const now = Math.floor(Date.now() / 1000);
  return { 'PAYMENT-SIGNATURE': Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: `https://api.moltrust.ch/guard${path}`, mimeType: 'application/json' },
    accepted: { scheme: 'exact', network: 'eip155:8453', asset: USDC, amount, payTo: WALLET,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } },
    payload: { signature: '0x' + '11'.repeat(65), authorization: {
      from: PAYER, to: WALLET, value: amount, validAfter: String(now - 60),
      validBefore: String(now + 600), nonce: '0x' + 'c4'.repeat(32) } },
  })).toString('base64') };
}

beforeEach(() => {
  settleMock.mockReset();
  getTransactionReceipt.mockReset();
  radarExists.mockReset();
  gammaExists.mockReset();
  radarExists.mockResolvedValue(true);
  gammaExists.mockResolvedValue(true);
  settleMock.mockResolvedValue({ ok: true, txHash: SETTLED_TX, payer: PAYER.toLowerCase() });
  getTransactionReceipt.mockImplementation(async () => ({ status: 'success', logs: [] }));
});

const ROUTES = [
  { name: 'market/check', base: '/api/market/check', good: '1339767', bad: ['0', '0x…', 'abc', '0x' + 'ab'.repeat(32)], amount: '10000' },
  { name: 'prediction/integrity', base: '/prediction/integrity', good: CONDITION, bad: ['0', '0x…', '1339767', '0x123'], amount: '20000' },
  { name: 'radar/market', base: '/radar/market', good: CONDITION, bad: ['0', '0x…', '42'], amount: '10000' },
];

describe.each(ROUTES)('$name: id checked before quote and settlement', (r) => {
  it.each(r.bad)('paid request with id %s: 400, nothing settled', async (bad) => {
    const path = `${r.base}/${encodeURIComponent(bad)}`;
    const res = await app.request(path, { headers: paid(path, r.amount) });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_market_id');
    expect(settleMock).not.toHaveBeenCalled();
  });

  it.each(r.bad)('unpaid request with id %s: 400, no payment requested', async (bad) => {
    const res = await app.request(`${r.base}/${encodeURIComponent(bad)}`);
    expect(res.status).toBe(400);
    expect(res.headers.get('PAYMENT-REQUIRED')).toBeNull();
  });

  it('route template without payment keeps its 402 for crawlers', async () => {
    const tpl = r.base === '/radar/market' ? ':id' : r.base === '/prediction/integrity' ? ':market_id' : ':marketId';
    const res = await app.request(`${r.base}/${tpl}`);
    expect(res.status).toBe(402);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('route template with a payment: 400, nothing settled', async () => {
    const path = `${r.base}/:id`;
    const res = await app.request(path, { headers: paid(path, r.amount) });
    expect(res.status).toBe(400);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('well-formed id without payment: 402', async () => {
    const res = await app.request(`${r.base}/${r.good}`);
    expect(res.status).toBe(402);
  });
});

describe('a well-formed id whose market does not exist is not sold', () => {
  it('radar/market: unknown condition id answers 404 before any quote, nothing settled', async () => {
    radarExists.mockResolvedValue(false);
    const path = `/radar/market/${CONDITION}`;
    const res = await app.request(path, { headers: paid(path, '10000') });
    expect(res.status).toBe(404);
    expect((await res.json()).error).toBe('unknown_market');
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('market/check: Gamma answers 404, so 404 and nothing settled', async () => {
    gammaExists.mockResolvedValue(false);
    const path = '/api/market/check/999999999';
    const res = await app.request(path, { headers: paid(path, '10000') });
    expect(res.status).toBe(404);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('market/check: Gamma unreachable on a paid request, 503 and nothing settled', async () => {
    gammaExists.mockResolvedValue(null);
    const path = '/api/market/check/1339767';
    const res = await app.request(path, { headers: paid(path, '10000') });
    expect(res.status).toBe(503);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('market/check: Gamma unreachable on an unpaid request still quotes', async () => {
    gammaExists.mockResolvedValue(null);
    const res = await app.request('/api/market/check/1339767');
    expect(res.status).toBe(402);
  });

  it('prediction/integrity asks no existence source', async () => {
    const res = await app.request(`/prediction/integrity/${CONDITION}`);
    expect(res.status).toBe(402);
    expect(radarExists).not.toHaveBeenCalled();
    expect(gammaExists).not.toHaveBeenCalled();
  });
});

describe('a valid id is settled once and served', () => {
  it('market/check with a known numeric id: settled once', async () => {
    getTransactionReceipt.mockResolvedValue({ status: 'success', logs: [{
      address: USDC, topics: [TRANSFER_TOPIC, pad(PAYER), pad(WALLET)],
      data: ('0x' + (10_000n).toString(16).padStart(64, '0')) as `0x${string}` }] });
    const path = '/api/market/check/1339767';
    const res = await app.request(path, { headers: paid(path, '10000') });
    expect(settleMock).toHaveBeenCalledTimes(1);
    expect(res.status).toBe(200);
  });
});
