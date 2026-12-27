// Invariant (docs/invariants/priced-routes-unpaid-exits.md): a priced route is
// served without a payment only through a listed exit, and a key anyone can
// issue to themselves is none of them.
//
// The real middleware and the real /hackathon/register handler run; the
// database is an in-memory stand-in for hackathon_keys, and no network is used.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { Hono } from 'hono';
import { storedForm } from '../lib/api-key-store.js';

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
  // Registration may sit behind this switch; the invariant holds with it on.
  process.env.HACKATHON_REGISTRATION_ENABLED = '1';
});

const issued = new Set<string>();
const statements: string[] = [];
const query = async (text: string, params: unknown[] = []) => {
  statements.push(text);
  if (text.includes('INSERT INTO hackathon_keys')) issued.add(String(params[0]));
  // The key is live: a lookup by its digest finds it, as the table would.
  if (/hackathon_keys[\s\S]*api_key = /.test(text) && [params[0]].flat().some((p) => issued.has(String(p)))) {
    return { rows: [{ id: 1 }], rowCount: 1 };
  }
  return { rows: [], rowCount: 0 };
};
vi.mock('../services/db.js', () => ({
  query: (text: string, params?: unknown[]) => query(text, params),
  default: { connect: async () => ({ query, release: () => undefined }) },
}));
vi.mock('../middleware/x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));
// The receipt quota asks moltrust-api; it does not know this key.
vi.stubGlobal('fetch', async () => new Response('{"error":"not_a_plan_key"}', { status: 403 }));

const { createX402Middleware } = await import('../middleware/x402.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');
const { default: hackathon } = await import('../routes/hackathon.js');

const app = new Hono();
app.use('*', createX402Middleware());
app.route('/', hackathon);
app.all('*', (c) => c.json({ served: true }));

const ADDRESS = '0x1111111111111111111111111111111111111111';
const CONDITION = `0x${'1'.repeat(64)}`;
/** What each priced route needs after its price key to be a usable request. */
const SUFFIX: Record<string, string> = {
  'GET /api/agent/score': `/${ADDRESS}`,
  'GET /api/agent/detail': `/${ADDRESS}`,
  'GET /api/sybil/scan': `/${ADDRESS}`,
  'GET /api/market/check': '/1339767',
  'GET /prediction/integrity': `/${CONDITION}`,
  'GET /radar/market': `/${CONDITION}`,
};
const BODY = '{"mandate":{"grants":[]},"transaction":{"to":"0xab"}}';

function call(priceKey: string, headers: Record<string, string> = {}) {
  const [method, path] = priceKey.split(' ');
  return app.request(path + (SUFFIX[priceKey] ?? ''), {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    ...(method === 'POST' ? { body: BODY } : {}),
  });
}

describe('a self-issued hackathon key does not replace a payment', () => {
  let key = '';
  beforeAll(async () => {
    const res = await app.request('/hackathon/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'anyone@example.org' }),
    });
    expect(res.status).toBe(201);
    key = ((await res.json()) as { api_key: string }).api_key;
    expect(issued.has(storedForm(key))).toBe(true);
    statements.length = 0;
  });

  it.each(Object.keys(X402_PRICES))('%s: 402 with a fresh key and no payment', async (priceKey) => {
    const res = await call(priceKey, { 'X-API-Key': key });
    expect(res.status).toBe(402);
    expect(res.headers.get('PAYMENT-REQUIRED')).toBe((await call(priceKey)).headers.get('PAYMENT-REQUIRED'));
  });

  it('the middleware never looks the key up', () => {
    expect(statements.filter((s) => s.includes('hackathon_keys'))).toEqual([]);
  });
});

// --- the exits themselves ----------------------------------------------------

const SRC = join(__dirname, '..');

/**
 * The condition around every next() in the middleware: the nearest line above
 * with a smaller indentation that starts an `if`, or the same line's `if`.
 */
function exits(source: string): string[] {
  const lines = source.split('\n');
  const indent = (l: string) => l.length - l.trimStart().length;
  const condition = (l: string) => /^\s*if \((.*)\) (?:\{|return next\(\);)$/.exec(l)?.[1];
  return lines.flatMap((line, i) => {
    if (/^\s*(\/\/|\*|\/\*)/.test(line) || !/\bnext\(\)/.test(line)) return [];
    const own = condition(line);
    if (own) return [own];
    let depth = indent(line);
    for (let j = i - 1; j >= 0; j--) {
      if (!lines[j].trim() || indent(lines[j]) >= depth) continue;
      depth = indent(lines[j]);
      const found = condition(lines[j]);
      if (found) return [found];
    }
    return ['(unconditional)'];
  });
}

/** The table in docs/invariants/priced-routes-unpaid-exits.md, first column. */
function documented(): string[] {
  const doc = readFileSync(join(SRC, '..', 'docs', 'invariants', 'priced-routes-unpaid-exits.md'), 'utf8');
  return [...doc.matchAll(/^\| `([^`]+)` \|/gm)].map((m) => m[1]);
}

describe('every way through the x402 middleware is listed', () => {
  const source = readFileSync(join(SRC, 'middleware', 'x402.ts'), 'utf8');

  it('x402.ts and the table name the same exits, in the same order', () => {
    expect(exits(source)).toEqual(documented());
  });

  it('the scan sees a new exit, in both spellings', () => {
    expect(exits('  if (isTrial(key)) return next();')).toEqual(['isTrial(key)']);
    expect(exits('  if (apiKey && await isTrial(apiKey)) {\n    logGate(false);\n    return next();\n  }'))
      .toEqual(['apiKey && await isTrial(apiKey)']);
    expect(exits('  return next();')).toEqual(['(unconditional)']);
  });

  it('hackathon_keys is read and written by its own route only', () => {
    const users = (readdirSync(SRC, { recursive: true }) as string[])
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
      .filter((f) => readFileSync(join(SRC, f), 'utf8').includes('hackathon_keys'))
      .map((f) => relative(SRC, join(SRC, f)));
    expect(users).toEqual([join('routes', 'hackathon.ts')]);
  });
});
