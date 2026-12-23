// Invariant (docs/invariants/priced-head.md): HEAD on a priced GET route
// answers with the offer GET makes, and never takes a payment.
//
// x402-conformance R16a found an unpaid HEAD answered 402 without
// PAYMENT-REQUIRED (ops X402-CONF-FIX-1213). The real middleware and verifier
// run; database, facilitator and chain client are stubbed.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';

const WALLET = '0x00000000000000000000000000000000000Ab123';
const ADDRESS = '0x1111111111111111111111111111111111111111';
const CONDITION = `0x${'1'.repeat(64)}`;

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

const statements: string[] = [];
vi.mock('../services/db.js', () => ({
  query: async (text: string) => {
    statements.push(text);
    return { rows: [], rowCount: /^\s*INSERT/.test(text) ? 1 : 0 };
  },
  default: {},
}));
const settle = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...args: unknown[]) => settle(...args) }));
vi.mock('../middleware/x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));
// A plan that covers every key: on GET it opens the route without a payment.
const planCovers = vi.fn(async () => ({ covered: true, payerRef: 'acct', callsThisMonth: 1 }));
vi.mock('../services/plan-coverage.js', () => ({ planCovers, FAIR_USE_PER_AGENT_MONTH: 1000 }));

const { createX402Middleware } = await import('../middleware/x402.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');

let served = 0;
const app = new Hono();
app.use('*', createX402Middleware());
app.all('*', (c) => {
  served += 1;
  return c.json({ served: true });
});

/** What each priced GET route needs after its price key to be a usable request. */
const SUFFIX: Record<string, string> = {
  'GET /api/agent/score': ADDRESS,
  'GET /api/agent/detail': ADDRESS,
  'GET /api/sybil/scan': ADDRESS,
  'GET /api/market/check': '1339767',
  'GET /prediction/integrity': CONDITION,
  'GET /radar/market': CONDITION,
};
const ROUTES = Object.keys(X402_PRICES)
  .filter((key) => key.startsWith('GET '))
  .map((key) => [key, `${key.split(' ')[1]}/${SUFFIX[key]}`]);

const decode = (v: string | null) => JSON.parse(Buffer.from(v ?? '', 'base64').toString('utf-8'));

function payment(): string {
  const now = Math.floor(Date.now() / 1000);
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: 'exact', network: 'eip155:8453' },
    payload: {
      signature: '0x' + '11'.repeat(65),
      authorization: {
        from: ADDRESS, to: WALLET, value: '5000000',
        validAfter: String(now - 60), validBefore: String(now + 600), nonce: '0x' + 'c3'.repeat(32),
      },
    },
  })).toString('base64');
}

beforeEach(() => {
  served = 0;
  statements.length = 0;
  settle.mockReset();
  settle.mockResolvedValue({ ok: false, reason: 'settlement_rejected', detail: 'test', unreachable: false });
  planCovers.mockClear();
});

describe('HEAD on a priced GET route', () => {
  it('covers every priced GET route', () => {
    expect(ROUTES.length).toBeGreaterThan(0);
    expect(ROUTES.filter(([, path]) => path.endsWith('undefined'))).toEqual([]);
  });

  it.each(ROUTES)('%s: unpaid HEAD gets the offer of GET, without a body', async (_key, path) => {
    const head = await app.request(path, { method: 'HEAD' });
    const get = await app.request(path);
    expect(head.status).toBe(402);
    expect(decode(head.headers.get('PAYMENT-REQUIRED')).accepts).toHaveLength(1);
    expect(head.headers.get('PAYMENT-REQUIRED')).toBe(get.headers.get('PAYMENT-REQUIRED'));
    expect(await head.text()).toBe('');
    expect(served).toBe(0);
  });

  it.each(ROUTES)('%s: HEAD with a payment settles nothing and claims nothing', async (_key, path) => {
    for (const name of ['PAYMENT-SIGNATURE', 'X-PAYMENT']) {
      const res = await app.request(path, { method: 'HEAD', headers: { [name]: payment() } });
      expect(res.status).toBe(402);
      expect(res.headers.get('PAYMENT-REQUIRED')).toBeTruthy();
    }
    expect(settle).not.toHaveBeenCalled();
    expect(statements.filter((s) => /INSERT INTO x402_(authorizations|receipts)/.test(s))).toEqual([]);
    expect(served).toBe(0);
  });

  it('HEAD with a plan key is not counted against the plan', async () => {
    const [, path] = ROUTES[0];
    const res = await app.request(path, { method: 'HEAD', headers: { 'X-API-Key': 'mt_live_x' } });
    expect(res.status).toBe(402);
    expect(planCovers).not.toHaveBeenCalled();
    expect(served).toBe(0);
  });

  it('HEAD outside the priced routes is untouched', async () => {
    expect((await app.request('/api/agent/score-free/x', { method: 'HEAD' })).status).toBe(200);
  });
});
