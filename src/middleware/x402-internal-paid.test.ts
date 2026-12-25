// MG-PAID: moltrust-api marks a request it has already been paid for through
// AWS Marketplace with X-MolTrust-Internal-Paid. The x402 middleware lets it
// through without a USDC payment on the three AWS routes and nowhere else.
// Every other case must be priced exactly as before; each test below that
// expects 402 is one way the free pass must not open.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { Hono } from 'hono';

const TOKEN = 'mg-paid-test-token-' + 'a'.repeat(40);
const ADDRESS = '0x1111111111111111111111111111111111111111';

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
});

const query = vi.fn(async () => ({ rows: [], rowCount: 0 }));
vi.mock('../services/db.js', () => ({
  query: (...args: unknown[]) => (query as any)(...args),
  default: { query: (...args: unknown[]) => (query as any)(...args) },
}));
const settleMock = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({
  settle: (payload: unknown, requirements: unknown) => settleMock(payload, requirements),
}));

const { createX402Middleware } = await import('./x402.js');
const { isInternallyPaid, internalToken, INTERNAL_PAID_KEYS, MIN_TOKEN_LENGTH } =
  await import('./x402-internal-paid.js');

const app = new Hono();
app.use('*', createX402Middleware());
const served = (c: any) => c.json({ served: c.req.path });
app.get('/api/agent/score/:address', served);
app.get('/api/agent/detail/:address', served);
app.get('/api/sybil/scan/:address', served);
app.get('/api/agent/score', served);
app.get('/api/market/check/:marketId', served);
app.post('/api/credential/issue', served);
app.post('/vc/skill/issue', served);

const AWS_PATHS = [
  `/api/agent/score/${ADDRESS}`,
  `/api/agent/detail/${ADDRESS}`,
  `/api/sybil/scan/${ADDRESS}`,
];

const marked = (value = TOKEN) => ({ 'X-MolTrust-Internal-Paid': value });

beforeEach(() => {
  process.env.MOLTGUARD_INTERNAL_TOKEN = TOKEN;
  settleMock.mockReset();
  query.mockClear();
});
afterEach(() => {
  delete process.env.MOLTGUARD_INTERNAL_TOKEN;
});

describe('valid token on the three AWS routes', () => {
  it.each(AWS_PATHS)('%s: answered without a payment, nothing settled', async (path) => {
    const res = await app.request(path, { headers: marked() });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ served: path });
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=paid_upstream');
    expect(res.headers.get('PAYMENT-REQUIRED')).toBeNull();
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('the price keys are exactly the three from offers.py DEFAULT_OPS', () => {
    expect([...INTERNAL_PAID_KEYS].sort()).toEqual(
      ['GET /api/agent/detail', 'GET /api/agent/score', 'GET /api/sybil/scan']);
  });
});

describe('fail closed: the usual 402', () => {
  const expect402 = async (res: Response) => {
    expect(res.status).toBe(402);
    expect(res.headers.get('PAYMENT-REQUIRED')).not.toBeNull();
    expect(res.headers.get('X-MolTrust-Charged')).toBeNull();
    expect(settleMock).not.toHaveBeenCalled();
  };

  it.each(AWS_PATHS)('token missing from the environment: %s', async (path) => {
    delete process.env.MOLTGUARD_INTERNAL_TOKEN;
    await expect402(await app.request(path, { headers: marked() }));
  });

  it('token empty in the environment, header empty too', async () => {
    process.env.MOLTGUARD_INTERNAL_TOKEN = '';
    await expect402(await app.request(AWS_PATHS[0], { headers: marked('') }));
  });

  it('token in the environment shorter than the minimum, header matching it', async () => {
    const short = 'x'.repeat(MIN_TOKEN_LENGTH - 1);
    process.env.MOLTGUARD_INTERNAL_TOKEN = short;
    await expect402(await app.request(AWS_PATHS[0], { headers: marked(short) }));
  });

  it.each(AWS_PATHS)('header missing: %s', async (path) => {
    await expect402(await app.request(path));
  });

  it.each([
    ['same length, one character off', TOKEN.slice(0, -1) + 'b'],
    ['a prefix of the token', TOKEN.slice(0, 20)],
    ['the token with a suffix', TOKEN + 'x'],
    ['another case', TOKEN.toUpperCase()],
    ['literal true', 'true'],
  ])('wrong header value (%s)', async (_label, value) => {
    await expect402(await app.request(AWS_PATHS[0], { headers: marked(value) }));
  });

  it('other priced read path (market check) with a valid token', async () => {
    await expect402(await app.request('/api/market/check/1339767', { headers: marked() }));
  });

  it.each(['/api/credential/issue', '/vc/skill/issue'])(
    'credential issuance %s with a valid token', async (path) => {
      await expect402(await app.request(path, { method: 'POST', headers: marked() }));
    });

  it('route template {address} with a valid token keeps its 402', async () => {
    await expect402(await app.request('/api/agent/score/%7Baddress%7D', { headers: marked() }));
  });

  it('POST to an AWS path with a valid token is not the priced GET', async () => {
    const res = await app.request(AWS_PATHS[0], { method: 'POST', headers: marked() });
    expect(res.status).not.toBe(200);
    expect(settleMock).not.toHaveBeenCalled();
  });
});

describe('the existing checks still come first', () => {
  it('bare path without an address, valid token: 400, as without it', async () => {
    const res = await app.request('/api/agent/score', { headers: marked() });
    expect(res.status).toBe(400);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('malformed address with a valid token: 400, as without it', async () => {
    const res = await app.request('/api/agent/score/0x123', { headers: marked() });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_address');
  });
});

describe('no log line carries the token or the header value', () => {
  it('startup and requests, valid and wrong', async () => {
    const lines: string[] = [];
    const capture = (...args: unknown[]) => { lines.push(args.map(String).join(' ')); };
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const)
      .map((m) => vi.spyOn(console, m).mockImplementation(capture));
    try {
      const fresh = new Hono();
      fresh.use('*', createX402Middleware());
      fresh.get('/api/agent/score/:address', served);
      await fresh.request(AWS_PATHS[0], { headers: marked() });
      await fresh.request(AWS_PATHS[0], { headers: marked('wrong-' + TOKEN) });
      await fresh.request(AWS_PATHS[0]);
    } finally {
      spies.forEach((s) => s.mockRestore());
    }
    expect(lines.some((l) => l.includes('upstream-paid path active'))).toBe(true);
    for (const line of lines) {
      expect(line).not.toContain(TOKEN);
      expect(line).not.toContain(TOKEN.slice(0, 16));
    }
  });
});

describe('isInternallyPaid, unit', () => {
  it('needs all of token, key and an equal header', () => {
    expect(isInternallyPaid('GET /api/agent/score', TOKEN, TOKEN)).toBe(true);
    expect(isInternallyPaid('GET /api/agent/score', TOKEN, null)).toBe(false);
    expect(isInternallyPaid('GET /api/agent/score', undefined, TOKEN)).toBe(false);
    expect(isInternallyPaid(null, TOKEN, TOKEN)).toBe(false);
    expect(isInternallyPaid('GET /api/market/check', TOKEN, TOKEN)).toBe(false);
  });

  it('reads the token from the environment, trimmed, and refuses a short one', () => {
    expect(internalToken({ MOLTGUARD_INTERNAL_TOKEN: `  ${TOKEN}\n` })).toBe(TOKEN);
    expect(internalToken({})).toBeNull();
    expect(internalToken({ MOLTGUARD_INTERNAL_TOKEN: '   ' })).toBeNull();
    expect(internalToken({ MOLTGUARD_INTERNAL_TOKEN: 'y'.repeat(MIN_TOKEN_LENGTH - 1) })).toBeNull();
  });
});
