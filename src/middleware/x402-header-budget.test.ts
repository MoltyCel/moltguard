// HEADER BUDGET (ops ADOPT-6-NUDGE). On 2026-12-13 from 05:28Z every priced
// route answered 502 instead of 402 while /guard/health stayed 200: a larger
// x402 `extensions` entry had grown PAYMENT-REQUIRED past what nginx accepts.
// nginx reads ALL response headers of the upstream answer into one buffer,
// proxy_buffer_size, 4k on our proxy; a header block bigger than that is
// "upstream sent too big header" and a 502 for the caller. Reverted in #85.
//
// These cases run the real middleware on every priced route, without a
// payment and with the longest path a route accepts, and pin the encoded
// PAYMENT-REQUIRED header below HEADER_BUDGET, and the whole header block
// below the 4k buffer. 3072 leaves room for what nginx itself and the other
// middleware add (Link, Vary, security headers, status line).
import { describe, it, expect, vi, afterAll } from 'vitest';
import { Hono } from 'hono';
import { HEADER_BUDGET, MOLTRUST_EXTENSION_KEY } from '../services/x402-moltrust-ext.js';

const NGINX_PROXY_BUFFER = 4096;

/**
 * Routes whose header was over HEADER_BUDGET before ADOPT-6-NUDGE, from their
 * bazaar entry alone (a request body schema). Measured live 2026-12-13 05:35Z:
 * POST /guard/api/molcheck/check sent PAYMENT-REQUIRED of 3359 bytes, header
 * block 3673. They carry no `moltrust` entry (withMoltrustExtension drops it)
 * and must still fit the nginx buffer; shrinking them is its own change.
 */
const OVER_BUDGET_BEFORE = new Set(['POST /api/molcheck/check']);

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
vi.mock('./x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));

const { createX402Middleware } = await import('./x402.js');
const { X402_PRICES } = await import('./x402-prices.js');
const { BAZAAR_ENDPOINTS } = await import('../services/x402-bazaar.js');

const app = new Hono();
app.use('*', createX402Middleware());
app.all('*', (c) => c.json({ served: true }));

/** The longest path parameter each GET route accepts (x402-prices.ts patterns). */
const LONGEST: Record<string, string> = {
  'GET /api/agent/score': '0x' + 'f'.repeat(40),
  'GET /api/agent/detail': '0x' + 'f'.repeat(40),
  'GET /api/sybil/scan': '0x' + 'f'.repeat(40),
  'GET /api/market/check': '9'.repeat(12),
  'GET /prediction/integrity': '0x' + 'f'.repeat(64),
  'GET /radar/market': '0x' + 'f'.repeat(64),
};

function requestFor(key: string): [string, RequestInit] {
  const [method, route] = key.split(' ');
  if (method === 'GET') {
    expect(LONGEST[key], `${key}: no longest parameter written down`).toBeTruthy();
    return [`${route}/${LONGEST[key]}`, { method }];
  }
  const entry: any = BAZAAR_ENDPOINTS[key];
  return [route, {
    method,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(entry?.body ?? {}),
  }];
}

/** Bytes of a header block as it goes over HTTP/1.1: "Name: value\r\n" each. */
function blockBytes(headers: Headers): number {
  let n = 'HTTP/1.1 402 Payment Required\r\n'.length + 2;
  headers.forEach((v, k) => { n += Buffer.byteLength(`${k}: ${v}\r\n`); });
  return n;
}

const measured: Record<string, { header: number; block: number; ext: boolean }> = {};

afterAll(() => {
  process.stdout.write(`[header-budget] ${JSON.stringify(measured)}\n`);
});

describe('the 402 headers fit through nginx', () => {
  for (const key of Object.keys(X402_PRICES)) {
    it(`${key}: PAYMENT-REQUIRED < ${HEADER_BUDGET} bytes, block < ${NGINX_PROXY_BUFFER}`, async () => {
      const [path, init] = requestFor(key);
      // Without an attestation, so the Link header of attestation_missing is
      // in the block too: the largest header set a 402 has.
      const res = await app.request(path, init);
      expect(res.status, `${key} answered ${res.status}`).toBe(402);
      const pr = res.headers.get('PAYMENT-REQUIRED')!;
      const header = Buffer.byteLength(`PAYMENT-REQUIRED: ${pr}\r\n`);
      const block = blockBytes(res.headers);
      const decoded = JSON.parse(Buffer.from(pr, 'base64').toString('utf-8'));
      const ext = Boolean(decoded.extensions?.[MOLTRUST_EXTENSION_KEY]);
      measured[key] = { header, block, ext };
      expect(block).toBeLessThan(NGINX_PROXY_BUFFER);
      if (OVER_BUDGET_BEFORE.has(key)) {
        expect(ext, `${key} is over budget and must not grow`).toBe(false);
      } else {
        expect(header).toBeLessThan(HEADER_BUDGET);
      }
      // Every read route under budget carries the pointer; issuance never.
      const issuance = /\/issue$/.test(key);
      if (!OVER_BUDGET_BEFORE.has(key)) expect(ext, key).toBe(!issuance);
      // The pointer itself stays small: with it, no route above 2700 bytes.
      // 2600 until 2026-12-24, when the example of /prediction/integrity got
      // the field names of the real answer, which are longer.
      if (ext) expect(header, `${key} with the moltrust entry`).toBeLessThan(2700);
      // Offered everywhere, also on the route that is over budget.
      expect(decoded.extensions['payment-identifier'], key).toBeTruthy();
    });
  }
});
