// GUARD-EXAMPLE (2026-12-12): the example a catalogue shows is copied as it
// stands. Up to 2026-12-01 the GET examples read "0x…", and from 2026-11-22
// foreign callers sent /api/agent/score/0x… and /api/agent/detail/0x… every
// day, each one a 400. X402-FIX replaced the path examples; the POST bodies and
// the output examples still carried "0x…", "did:base:0x…", "sha256:…" and
// "eyJ…".
//
// These cases run the real middleware, ask every priced route without a
// payment, decode PAYMENT-REQUIRED and read what a catalogue would copy:
// pathParams, body and output example. None of it may be a placeholder.
import { describe, it, expect, vi } from 'vitest';
import { Hono } from 'hono';

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

vi.mock('../services/db.js', () => ({
  query: async () => ({ rows: [], rowCount: 0 }),
  default: {},
}));
vi.mock('../services/x402-facilitator.js', () => ({
  settle: async () => ({ ok: false }),
}));
// Existence lookups go to the radar store and Polymarket. Both say yes here:
// the question is what the 402 says, not whether the example id is still live.
vi.mock('./x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));

const { createX402Middleware } = await import('./x402.js');
const { X402_PRICES } = await import('./x402-prices.js');
const { BAZAAR_ENDPOINTS, EXAMPLE_WALLET, EXAMPLE_DID } = await import('../services/x402-bazaar.js');

const app = new Hono();
app.use('*', createX402Middleware());
app.all('*', (c) => c.json({ served: true }));

/** Every string in `value`, as `path -> value`. */
function strings(value: unknown, at = ''): Array<[string, string]> {
  if (typeof value === 'string') return [[at, value]];
  if (Array.isArray(value)) return value.flatMap((v, i) => strings(v, `${at}[${i}]`));
  if (value && typeof value === 'object') {
    return Object.entries(value).flatMap(([k, v]) => strings(v, at ? `${at}.${k}` : k));
  }
  return [];
}

/** The parts of a 402 a catalogue copies, with every placeholder found in them. */
function placeholdersIn(required: any): Array<[string, string]> {
  const info = required?.extensions?.bazaar?.info ?? {};
  const copied = {
    pathParams: info.input?.pathParams,
    body: info.input?.body,
    example: info.output?.example,
  };
  return strings(copied).filter(([, v]) => v.includes('…') || v.includes('0x...'));
}

/** One request per priced route, shaped the way the catalogue says to call it. */
function requestFor(key: string): [string, RequestInit] {
  const [method, route] = key.split(' ');
  const entry: any = BAZAAR_ENDPOINTS[key];
  if (method === 'GET') {
    const value = entry?.pathParamExample ? Object.values(entry.pathParamExample)[0] : undefined;
    return [value ? `${route}/${value}` : route, { method }];
  }
  return [route, {
    method,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(entry?.body ?? {}),
  }];
}

async function challenge(key: string): Promise<any> {
  const [path, init] = requestFor(key);
  const res = await app.request(path, init);
  expect(res.status, `${key} answered ${res.status}, not a 402`).toBe(402);
  const header = res.headers.get('PAYMENT-REQUIRED');
  expect(header, `${key} sent no PAYMENT-REQUIRED`).toBeTruthy();
  return JSON.parse(Buffer.from(header!, 'base64').toString('utf-8'));
}

describe('what a catalogue copies from PAYMENT-REQUIRED is a real value', () => {
  const keys = Object.keys(X402_PRICES);

  it('covers every priced route', () => {
    expect(keys.length).toBeGreaterThan(0);
    expect(keys.filter((k) => !BAZAAR_ENDPOINTS[k])).toEqual([]);
  });

  it.each(keys)('%s: no "…" or "0x..." in pathParams, body or output example', async (key) => {
    const required = await challenge(key);
    expect(required.extensions?.bazaar, `${key} has no bazaar extension`).toBeTruthy();
    expect(placeholdersIn(required)).toEqual([]);
  });

  it('the wallet routes show the example wallet, in the path and in the output', async () => {
    for (const key of ['GET /api/agent/score', 'GET /api/agent/detail']) {
      const info = (await challenge(key)).extensions.bazaar.info;
      expect(info.input.pathParams).toEqual({ address: EXAMPLE_WALLET });
      expect(info.output.example.wallet).toBe(EXAMPLE_WALLET);
    }
  });

  it('every DID in an example is the example wallet as did:base', () => {
    expect(EXAMPLE_DID).toBe(`did:base:${EXAMPLE_WALLET}`);
    const dids = Object.values(BAZAAR_ENDPOINTS)
      .flatMap((e: any) => strings({ body: e.body, example: e.output?.example }))
      .filter(([, v]) => v.startsWith('did:base:'));
    expect(dids.length).toBeGreaterThan(0);
    for (const [at, v] of dids) expect(v, at).toBe(EXAMPLE_DID);
  });

  it('fails when the placeholder is put back, so the rule is not vacuous', async () => {
    const required = await challenge('GET /api/agent/score');
    required.extensions.bazaar.info.input.pathParams.address = '0x…';
    required.extensions.bazaar.info.output.example.wallet = '0x...';
    expect(placeholdersIn(required).map(([at]) => at))
      .toEqual(['pathParams.address', 'example.wallet']);
  });
});
