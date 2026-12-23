// Enforces docs/invariants/radar-data-fresh.md: MoltRadar serves no data older
// than 12 hours, and a refresh that cannot read its source fails.
//
// The refresh part runs the real scripts/moltradar-cron.sh. A sitecustomize.py
// on PYTHONPATH replaces urlopen with a small ERC-8004 registry and Polymarket
// as it answers since 2026-11-02: v1 is 410, v2 has the documented shape.
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const TMP = mkdtempSync(join(tmpdir(), 'radar-fresh-'));
const STORE = join(TMP, 'data', 'radar_store.json');
mkdirSync(join(TMP, 'data'));
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');
process.env.RADAR_STORE = STORE;
process.env.X402_ENABLED = 'true';
process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:00000000000000aa';
afterAll(() => rmSync(TMP, { recursive: true, force: true }));

vi.mock('../services/db.js', () => ({ query: async () => ({ rows: [], rowCount: 1 }), default: {} }));
const settle = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...a: unknown[]) => settle(...a) }));

const { Hono } = await import('hono');
const { default: radar } = await import('../routes/radar.js');
const { createX402Middleware } = await import('../middleware/x402.js');
const app = new Hono();
app.use('*', createX402Middleware());
app.route('/radar', radar);

const ROOT = join(__dirname, '..', '..');
const CONDITION = '0x' + 'ab'.repeat(32);
const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();

const market = (id: string, endDate: string) => ({
  conditionId: id, question: `market ${id.slice(0, 6)}`, slug: 's', endDate, identifiedWallets: 6, distinctOperators: 1,
  concentration: 1, dominantOperator: 'op', dominantWallets: 6, netDirection: 'YES', netSize: 1, currentValueUsd: 1,
  flag: 'SINGLE_OPERATOR', operators: [{ operator: 'op', identitySource: 't', walletCount: 6, wallets: [], netDirection: 'YES', netSize: 1, valueUsd: 1 }],
});
let writes = 0;
function writeStore(generated: unknown, markets: Record<string, unknown> = { [CONDITION]: market(CONDITION, '2999-01-01') }) {
  writeFileSync(STORE, JSON.stringify({ generated, markets }));
  utimesSync(STORE, 1, ++writes); // the caches go by mtime
}
const many = (n: number, endDate: string) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`old${i}`, market(`old${i}`, endDate)]));

beforeEach(() => settle.mockReset());

// -------------------------------------------------------------- the routes

/** Routes of the radar router that do not answer from the store. */
const STATIC = ['/embed.js', '/widget'];
const STORE_ROUTES = [...new Set(radar.routes.filter((r) => r.method === 'GET').map((r) => r.path))].filter((p) => !STATIC.includes(p));
const url = (path: string) => path.replace(':id', CONDITION);

describe('no radar route answers with old data', () => {
  it('the router has routes to check', () => expect(STORE_ROUTES.length).toBeGreaterThanOrEqual(3));

  it.each(STORE_ROUTES)('%s: 503 with the date of the data once it is older than 12 hours', async (path) => {
    const generated = hoursAgo(12.1);
    writeStore(generated);
    const res = await radar.request(url(path));
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ error: 'radar_data_stale', generated, max_age_hours: 12 });
  });

  it.each([undefined, null, 'soon', 0])('a store with the date %s is refused', async (generated) => {
    writeStore(generated);
    expect((await radar.request('/clusters')).status).toBe(503);
  });

  it.each(STORE_ROUTES)('silence: %s answers 200 while the data is younger', async (path) => {
    writeStore(hoursAgo(11.9));
    expect((await radar.request(url(path))).status).toBe(200);
  });

  it('the widget shows a refusal as unavailable, not as "no clusters"', async () => {
    expect(await (await radar.request('/embed.js')).text()).toContain('if(!r.ok)throw');
  });
});

describe('old data is not sold', () => {
  const now = Math.floor(Date.now() / 1000);
  const headers = { 'PAYMENT-SIGNATURE': Buffer.from(JSON.stringify({
    x402Version: 2, resource: { url: `https://api.moltrust.ch/guard/radar/market/${CONDITION}`, mimeType: 'application/json' },
    accepted: { scheme: 'exact', network: 'eip155:8453', asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', amount: '10000',
      payTo: process.env.BASE_ADDR, maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } },
    payload: { signature: '0x' + '11'.repeat(65), authorization: { from: '0x' + '22'.repeat(20), to: process.env.BASE_ADDR,
      value: '10000', validAfter: String(now - 60), validBefore: String(now + 600), nonce: '0x' + 'c4'.repeat(32) } },
  })).toString('base64') };

  it.each([['unpaid', {}], ['paid', headers]])('%s: 503, no quote, nothing settled', async (_, h) => {
    writeStore(hoursAgo(13));
    const res = await app.request(`/radar/market/${CONDITION}`, { headers: h as Record<string, string> });
    expect(res.status).toBe(503);
    expect((await res.json() as any).error).toBe('radar_data_stale');
    expect(res.headers.get('PAYMENT-REQUIRED')).toBeNull();
    expect(settle).not.toHaveBeenCalled();
  });

  it('silence: fresh data is quoted, and so is the bare template for crawlers', async () => {
    writeStore(hoursAgo(1));
    expect((await app.request(`/radar/market/${CONDITION}`)).status).toBe(402);
    writeStore(hoursAgo(13));
    expect((await app.request('/radar/market/:id')).status).toBe(402);
  });
});

// ------------------------------------------------------------- the refresh

const FAKE = String.raw`
import base64, io, json, os, re, urllib.error, urllib.parse, urllib.request
S = json.loads(os.environ["RADAR_FAKE"])
OP = "0x" + "0a" * 20
WALLETS = ["0x" + format(i + 1, "02x") * 20 for i in range(S["wallets"])]
seen = {}
def reply(v): return io.BytesIO(json.dumps(v).encode())
def fail(url, code, headers=None): raise urllib.error.HTTPError(url, code, "x", headers or {}, io.BytesIO(b"{}"))
def rpc(call):
    if call["method"] == "eth_blockNumber": return "0x1"
    data = call["params"][0]["data"]; token = int(data[10:], 16)
    if token > 3: return "0x"
    if data.startswith("0x6352211e"): return "0x" + OP[2:].rjust(64, "0")
    doc = json.dumps({"name": "polymarket agent", "wallets": WALLETS if token == 1 else []}).encode()
    uri = b"data:application/json;base64," + base64.b64encode(doc)
    return "0x" + (32).to_bytes(32, "big").hex() + len(uri).to_bytes(32, "big").hex() + uri.hex()
def urlopen(req, timeout=None):
    url = req if isinstance(req, str) else req.full_url
    if "polygon" in url:
        body = json.loads(req.data)
        if isinstance(body, list): return reply([{"id": c["id"], "result": rpc(c)} for c in body])
        return reply({"id": 1, "result": rpc(body)})
    u = urllib.parse.urlparse(url); q = dict(urllib.parse.parse_qsl(u.query))
    assert u.netloc == "data-api.polymarket.com", url
    if not u.path.startswith("/v2/") or S.get("down"): fail(url, 410)
    seen[url] = seen.get(url, 0) + 1
    if S.get("busy") and seen[url] == 1: fail(url, 429, {"Retry-After": "0"})
    if q["user"] == S.get("broken"): fail(url, 400)
    held = q["user"] in WALLETS
    if u.path == "/v2/value": return reply({"data": {"proxy_wallet": q["user"], "value": 2.5 if held else 0.0}})
    n = int(q.get("cursor", "0"))
    row = lambda i, **over: {"proxy_wallet": q["user"], "condition_id": "0x" + format(i, "064x"), "current_size": 10.0, "current_value": 2.5,
        "redeemable": False, "title": "m%d" % i, "slug": "m-%d" % i, "outcome": "No", "end_date": "2999-01-01", **over}
    rows = [row(i) for i in range(n, min(n + 2, S["markets"]))]
    if n == 0: rows += [row(900, redeemable=True), row(901, end_date="1970-01-01")]
    more = n + 2 < S["markets"]
    return reply({"data": rows, "pagination": {"limit": 2, "offset": n, "has_more": more, "next_cursor": str(n + 2) if more else None}})
urllib.request.urlopen = urlopen
`;

const WORK = join(TMP, 'scripts');
cpSync(join(ROOT, 'scripts'), WORK, { recursive: true });
mkdirSync(join(TMP, 'fake'));
writeFileSync(join(TMP, 'fake', 'sitecustomize.py'), FAKE);

function refresh(state: object) {
  const run = spawnSync('bash', [join(WORK, 'moltradar-cron.sh')], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, RADAR_STORE: STORE, PYTHONPATH: join(TMP, 'fake'), PYTHONDONTWRITEBYTECODE: '1',
      RADAR_FAKE: JSON.stringify({ wallets: 6, markets: 5, ...state }) },
  });
  return { status: run.status, out: run.stdout + run.stderr, store: existsSync(STORE) ? JSON.parse(readFileSync(STORE, 'utf8')) : null };
}

// Each run starts five processes; the default of 5 s is short on a busy machine.
describe('the refresh', { timeout: 60_000 }, () => {
  it('replaces a store nobody renewed for weeks, although its closed markets outnumber the new ones', async () => {
    writeStore('2026-11-02T18:04:18.499152+00:00', { ...many(56, '2026-11-10'), ...many(15, '2999-01-01') });
    const { status, out, store } = refresh({});
    expect(status, out).toBe(0);
    expect(Date.now() - Date.parse(store.generated)).toBeLessThan(60_000);
    // Five markets over three pages, plus the one without an end date; the redeemable one is out.
    expect(Object.keys(store.markets)).toHaveLength(6);
    expect(store.markets['0x' + '0'.repeat(64)]).toMatchObject({
      question: 'm0', slug: 'm-0', endDate: '2999-01-01', identifiedWallets: 6, distinctOperators: 1,
      netDirection: 'NO', netSize: -60, currentValueUsd: 15, flag: 'SINGLE_OPERATOR',
    });
    expect(store.markets['0x' + (901).toString(16).padStart(64, '0')].endDate).toBe('');
    const res = await radar.request('/clusters');
    expect(res.status).toBe(200);
    expect((await res.json() as any).count).toBe(6);
  });

  it('fails when Polymarket retires the API: live store untouched, exit code not the 3 that systemd counts as success', () => {
    const generated = hoursAgo(6);
    writeStore(generated, many(20, '2999-01-01'));
    const { status, out, store } = refresh({ down: true });
    expect([0, 3], out).not.toContain(status);
    expect(out).toContain('HTTP 410');
    expect(store.generated).toBe(generated);
  });

  it('fails when one wallet of six cannot be read', () => {
    writeStore(hoursAgo(6));
    const { status, out } = refresh({ broken: '0x' + '01'.repeat(20) });
    expect([0, 3], out).not.toContain(status);
    expect(out).toContain('could not be read');
  });

  it('waits and retries when Polymarket is busy', () => {
    writeStore(hoursAgo(6));
    const { status, out } = refresh({ busy: true });
    expect(status, out).toBe(0);
  });

  it('never publishes an empty store', () => {
    writeStore(hoursAgo(20));
    const { status, out, store } = refresh({ wallets: 0 });
    expect([0, 3], out).not.toContain(status);
    expect(Object.keys(store.markets)).toHaveLength(1);
  });

  it('silence: a much thinner store still does not replace a live one that is young', () => {
    const generated = hoursAgo(6);
    writeStore(generated, many(20, '2999-01-01'));
    const { status, out, store } = refresh({});
    expect(status, out).toBe(3);
    expect(store.generated).toBe(generated);
  });

  it('leaves no temporary file behind', () => {
    expect(readdirSync(join(TMP, 'data'))).toEqual(['radar_store.json']);
  });
});

it('the routes and the gate use the same limit', () => {
  const limit = (file: string, line: RegExp) => Number(readFileSync(join(ROOT, file), 'utf8').match(line)?.[1]);
  expect(limit('src/lib/radar-fresh.ts', /RADAR_MAX_AGE_HOURS = (\d+);/)).toBe(12);
  expect(limit('scripts/moltradar_gate.py', /^MAX_AGE_HOURS = (\d+)/m)).toBe(12);
});
