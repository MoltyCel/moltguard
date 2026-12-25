// Enforces docs/invariants/priced-path-has-route.md: a price is quoted and a
// payment taken only on a path that a route answers.
//
// Every router is mounted as src/index.ts mounts it, behind the real precheck
// and x402 middleware. The database, the facilitator, the market lookups and the
// chain client are stubbed.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { privateKeyToAccount } from 'viem/accounts';

const stub = vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  return { query: null as any, settle: null as any, receipt: null as any };
});
vi.mock('../services/db.js', () => ({
  query: (...a: unknown[]) => stub.query(...a), default: { query: (...a: unknown[]) => stub.query(...a) },
}));
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...a: unknown[]) => stub.settle(...a) }));
vi.mock('viem', async (importOriginal) => ({
  ...(await importOriginal<typeof import('viem')>()),
  createPublicClient: () => ({ getTransactionReceipt: () => stub.receipt() }),
}));
vi.mock('../middleware/x402-id-exists.js', () => ({
  radarMarketExists: async () => true, polymarketMarketExists: async () => true,
}));
vi.mock('../lib/radar-fresh.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/radar-fresh.js')>()), staleRadarStore: async () => null,
}));

const { createX402Middleware } = await import('../middleware/x402.js');
const { issuanceProofPrecheck } = await import('../middleware/issuance-proof.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');

// --- a signed payment --------------------------------------------------------

const PAY_TO = '0x00000000000000000000000000000000000Ab123';
const SETTLED_TX = '0x' + 'cf'.repeat(32);
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Test-only key, holds nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);

const baseUnits = (price: number) => String(Math.round(price * 1_000_000));

/** The PAYMENT-SIGNATURE header for `price` USDC: an EIP-3009 authorization signed by `payer`. */
async function paymentHeader(path: string, price: number): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const value = baseUnits(price);
  const authorization = {
    from: payer.address, to: PAY_TO, value, validAfter: String(now - 60), validBefore: String(now + 600),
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
      from: payer.address, to: PAY_TO.toLowerCase() as `0x${string}`, value: BigInt(value),
      validAfter: BigInt(authorization.validAfter), validBefore: BigInt(authorization.validBefore),
      nonce: authorization.nonce,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: `https://api.moltrust.ch/guard${path}`, mimeType: 'application/json' },
    accepted: {
      scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: value, payTo: PAY_TO,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' },
    },
    payload: { signature, authorization },
  })).toString('base64');
}

/** The receipt of the settled payment, as the chain client returns it. */
function settledReceipt(price: number) {
  const topic = (address: string) => '0x' + '0'.repeat(24) + address.slice(2).toLowerCase();
  return {
    status: 'success',
    blockNumber: 7n,
    logs: [{
      address: USDC,
      topics: [TRANSFER_TOPIC, topic(payer.address), topic(PAY_TO)],
      data: '0x' + BigInt(baseUnits(price)).toString(16).padStart(64, '0'),
    }],
  };
}

// --- the app ------------------------------------------------------------------

const app = new Hono();
app.use('*', issuanceProofPrecheck());
app.use('*', createX402Middleware());

// The imports and mounts of src/index.ts, which starts a server and cannot be
// imported here.
const SRC = join(__dirname, '..');
const index = readFileSync(join(SRC, 'index.ts'), 'utf8');
const imported = new Map<string, { file: string; name: string }>();
for (const m of index.matchAll(/^import (\w+)(?:, \{ (\w+) \})? from '\.\/routes\/([\w-]+)\.js';$/gm)) {
  imported.set(m[1], { file: m[3], name: 'default' });
  if (m[2]) imported.set(m[2], { file: m[3], name: m[2] });
}
const mounts = [...index.matchAll(/^app\.route\('([^']+)', (\w+)\);$/gm)];
for (const [, prefix, router] of mounts) {
  const { file, name } = imported.get(router)!;
  app.route(prefix, (await import(/* @vite-ignore */ join(SRC, 'routes', `${file}.ts`)))[name]);
}
app.notFound((c) => c.json({ error: 'router_404' }, 404));

const ADDRESS = '0x1111111111111111111111111111111111111111';
const CONDITION = `0x${'1'.repeat(64)}`;
/** What the priced GET routes need after their price key. */
const SUFFIX: Record<string, string> = {
  'GET /api/agent/score': `/${ADDRESS}`,
  'GET /api/agent/detail': `/${ADDRESS}`,
  'GET /api/sybil/scan': `/${ADDRESS}`,
  'GET /api/market/check': '/1339767',
  'GET /prediction/integrity': `/${CONDITION}`,
  'GET /radar/market': `/${CONDITION}`,
};
const KEYS = Object.keys(X402_PRICES);
const at = (key: string) => {
  const [method, base] = key.split(' ');
  return { method, base, path: base + (SUFFIX[key] ?? '') };
};
/** Spellings that the price table tidies up and the router does not. */
const NO_ROUTE: Array<[string, (path: string) => string]> = [
  ['a slash at the end', (p) => `${p}/`],
  ['two slashes in front', (p) => `/${p}`],
  ['two slashes before the last segment', (p) => p.replace(/\/([^/]+)$/, '//$1')],
  ['an encoded slash', (p) => p.replace(/\/([^/]+)$/, '%2F$1')],
  ['one more segment', (p) => `${p}/x`],
];

async function send(method: string, path: string, price?: number) {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (price !== undefined) {
    headers['PAYMENT-SIGNATURE'] = await paymentHeader(path, price);
    stub.receipt = async () => settledReceipt(price);
  }
  // Request() keeps the path as written; '//api' alone would be read as a host.
  return app.fetch(new Request(`http://guard.test${path}`, {
    method, headers, ...(method === 'POST' ? { body: '{}' } : {}),
  }));
}

function expectNothingSold(res: Response) {
  expect(res.headers.get('PAYMENT-REQUIRED')).toBeNull();
  expect(res.headers.get('PAYMENT-RESPONSE')).toBeNull();
  expect(stub.settle).not.toHaveBeenCalled();
  expect(stub.query.mock.calls.filter(([t]: [string]) => t.includes('INSERT INTO x402_'))).toEqual([]);
}

beforeEach(() => {
  vi.stubGlobal('fetch', async () => { throw new Error('no network in this test'); });
  stub.query = vi.fn(async () => ({ rows: [], rowCount: 1 }));
  stub.settle = vi.fn(async () => ({ ok: true, txHash: SETTLED_TX, payer: payer.address.toLowerCase() }));
});

it('the routers of src/index.ts are mounted', () => {
  expect(mounts.length).toBe(index.match(/^app\.route\(/gm)!.length);
  expect(mounts.length).toBeGreaterThan(20);
});

describe.each(KEYS)('invariant: a price only where a route answers: %s', (key) => {
  const { method, base, path } = at(key);

  it('the route itself is there and keeps its price', async () => {
    const res = await send(method, path);
    expect(res.status).toBe(402);
    expect(res.headers.get('PAYMENT-REQUIRED')).toBeTruthy();
  });

  it('a letter written as %XX is the same route at the same price', async () => {
    const encoded = `/%${path.charCodeAt(1).toString(16)}${path.slice(2)}`;
    const res = await send(method, encoded);
    expect(res.status).toBe(402);
    expect(res.headers.get('PAYMENT-REQUIRED')).toBe((await send(method, path)).headers.get('PAYMENT-REQUIRED'));
  });

  it.each(NO_ROUTE)('%s: no price, no charge', async (name, spell) => {
    // Behind an address or a market id a further segment is a malformed id: 400.
    const status = name === 'one more segment' && SUFFIX[key] ? 400 : 404;
    const unpaid = await send(method, spell(path));
    expect(unpaid.status).toBe(status);
    expectNothingSold(unpaid);

    const paid = await send(method, spell(path), X402_PRICES[key]);
    expect(paid.status).toBe(status);
    expectNothingSold(paid);
    if (status === 404) {
      expect(await paid.json()).toMatchObject({ error: 'not_found', charged: false });
      expect(paid.headers.get('X-MolTrust-Charged')).toBe('no; reason=not_found');
    }
  });

  it('another method: 402 without an offer on the path itself, 404 below it', async () => {
    const other = method === 'GET' ? 'POST' : 'GET';
    for (const [at, status] of [[path, 402], [`${base}/x/y`, 404]] as const) {
      const res = await send(other, at);
      expect(res.status).toBe(status);
      expectNothingSold(res);
    }
  });
});

it('HEAD is answered like GET', async () => {
  expect((await send('HEAD', `/api/agent/score/${ADDRESS}`)).status).toBe(402);
  expect((await send('HEAD', `/api/agent/score/${ADDRESS}/`)).status).toBe(404);
});
