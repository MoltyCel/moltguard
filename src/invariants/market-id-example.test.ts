// Invariant (docs/invariants/market-id-schema.md): the OpenAPI document names,
// for every market id in a path, an example the route quotes a price for.
//
// Directories fill the path from the example. Without one they sent a value of
// their own, got 400 and listed three paid routes as "Needs input". The example
// goes through the x402 middleware here, as the unpaid probe of a directory does.
import { mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const TMP = mkdtempSync(join(tmpdir(), 'market-example-'));
const STORE = join(TMP, 'radar_store.json');
process.env.RADAR_STORE = STORE;
process.env.X402_ENABLED = 'true';
process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:00000000000000aa';
afterAll(() => rmSync(TMP, { recursive: true, force: true }));

vi.mock('../services/db.js', () => ({ query: async () => ({ rows: [], rowCount: 1 }), default: {} }));

const { Hono } = await import('hono');
const { default: openapi } = await import('../routes/openapi.js');
const { createX402Middleware } = await import('../middleware/x402.js');
const { ID_PARAM_ROUTES } = await import('../middleware/x402-prices.js');
const { EXAMPLE_CONDITION_ID, EXAMPLE_MARKET_ID } = await import('../services/x402-bazaar.js');

const app = new Hono();
app.use('*', createX402Middleware());

const id = (n: number) => '0x' + n.toString(16).padStart(64, '0');
const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
let writes = 0;
function writeStore(markets: Record<string, { endDate: string; identifiedWallets: number }>) {
  writeFileSync(STORE, JSON.stringify({ generated: new Date().toISOString(), markets }));
  utimesSync(STORE, 1, ++writes); // the cache goes by mtime
}

beforeEach(() => {
  writeStore({ [id(1)]: { endDate: inDays(200), identifiedWallets: 7 } });
  // Polymarket knows the market of the example and no other.
  vi.stubGlobal('fetch', vi.fn(async (url: string | URL) =>
    new Response('{}', { status: String(url).endsWith(`/markets/${EXAMPLE_MARKET_ID}`) ? 200 : 404 })));
});
afterEach(() => vi.unstubAllGlobals());

type Param = { in: string; example?: string; schema: { pattern?: string; example?: string } };
type Document = { paths: Record<string, Record<string, { parameters?: Param[] }>> };

/** The path parameter of a route key ("GET /radar/market") in the document as it is served. */
async function documented(key: string): Promise<Param> {
  const doc = await (await openapi.request('/openapi.json')).json() as Document;
  const [method, prefix] = key.split(' ');
  const params = Object.entries(doc.paths)
    .filter(([path]) => path.startsWith(`${prefix}/{`) && !path.slice(prefix.length + 1).includes('/'))
    .flatMap(([, item]) => item[method.toLowerCase()]?.parameters ?? [])
    .filter((p) => p.in === 'path');
  expect(params).toHaveLength(1);
  return params[0];
}

describe('OpenAPI: the example of a market id is one the route sells', () => {
  it.each(Object.entries(ID_PARAM_ROUTES))('%s', async (key, { pattern }) => {
    const param = await documented(key);
    expect(param.example).toMatch(pattern);
    expect(param.schema.example).toBe(param.example);
    expect((await app.request(`${key.split(' ')[1]}/${param.example}`)).status).toBe(402);
  });

  it('GET /api/market/check-free names the id of the paid route', async () => {
    expect((await documented('GET /api/market/check-free')).example).toBe(EXAMPLE_MARKET_ID);
    expect((await documented('GET /api/market/check')).example).toBe(EXAMPLE_MARKET_ID);
  });
});

// A market leaves the radar store when it closes or when the last identified
// wallet sells. A fixed id would answer 404 from then on.
describe('OpenAPI: the radar example follows the store', () => {
  const radar = async () => (await documented('GET /radar/market')).example;

  it('names another market once the first has left the store', async () => {
    expect(await radar()).toBe(id(1));
    writeStore({ [id(2)]: { endDate: inDays(200), identifiedWallets: 5 } });
    expect(await radar()).toBe(id(2));
    expect((await app.request(`/radar/market/${id(1)}`)).status).toBe(404);
    expect((await app.request(`/radar/market/${id(2)}`)).status).toBe(402);
  });

  it('prefers a market that stays open for a month, then the one with most wallets', async () => {
    writeStore({
      [id(3)]: { endDate: inDays(2), identifiedWallets: 90 },
      [id(4)]: { endDate: inDays(200), identifiedWallets: 5 },
      [id(5)]: { endDate: inDays(100), identifiedWallets: 12 },
    });
    expect(await radar()).toBe(id(5));
    writeStore({ [id(3)]: { endDate: inDays(2), identifiedWallets: 90 } });
    expect(await radar()).toBe(id(3));
  });

  it('still names an id of the right form when the store is empty or gone', async () => {
    writeStore({});
    expect(await radar()).toBe(EXAMPLE_CONDITION_ID);
    rmSync(STORE);
    expect(await radar()).toBe(EXAMPLE_CONDITION_ID);
  });
});
