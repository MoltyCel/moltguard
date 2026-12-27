// Enforces docs/invariants/rating-names-revocation.md: an answer that shows a
// rating next to a DID says whether that DID is revoked.
//
// The real handlers answer over a stubbed database. The chain, ERC-8004 and
// moltrust-api are stubbed for /api/agent/detail.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const ROOT = join(import.meta.dirname, '..', '..');
const REVOKED = 'did:moltrust:aaaabbbbccccdddd';
const LIVE = 'did:moltrust:1111222233334444';
const RATER = 'did:moltrust:5555666677778888';
const AT = '2026-10-24T05:25:31.655Z';
const NOTE = { at: AT, reason: 'key_compromise' };
const REVOKED_WALLET = '0x' + 'aa'.repeat(20);
const LIVE_WALLET = '0x' + '11'.repeat(20);
const UNBOUND_WALLET = '0x' + '22'.repeat(20);

let registryDown = false;
let lookups = 0;

const wallet = (address: string, linked_did: string | null) => ({
  address, platform: 'polymarket', linked_did, linked_at: linked_did && new Date('2026-12-20T00:00:00Z'), total_bets: 10, total_volume: '100', net_pnl: '5', prediction_score: 40,
  score_breakdown: { roi: 40, volume: 40, sampleSize: 40, recency: 40 }, last_synced: new Date(), created_at: new Date(),
  position: 'yes', amount_in: '1',
});
const WALLETS = [wallet(REVOKED_WALLET, REVOKED), wallet(LIVE_WALLET, LIVE), wallet(UNBOUND_WALLET, null)];

const query = vi.fn(async (sql: string, p: any[] = []) => {
  const rows = (r: any[]) => ({ rows: r, rowCount: r.length });
  if (sql.includes('revoked_at')) {
    lookups++;
    if (registryDown) throw new Error('connection terminated');
    const asked = [p[0]].flat();
    return rows(asked.includes(REVOKED) ? [{ did: REVOKED, revoked_at: new Date(AT), revocation_reason: NOTE.reason }] : []);
  }
  if (sql.includes('GROUP BY to_did')) {
    return rows([REVOKED, LIVE].map((to_did) => ({ to_did, context: 'task', interaction_count: 1, avg_score: 1, last_interaction: new Date() })));
  }
  if (sql.includes('FROM graph_edges')) return rows([{ outcome_score: 1, interaction_at: new Date(), neighbour_trust: 1 }]);
  if (sql.includes('FROM wallet_attestations')) {
    return rows([{ did: p[0], wallet: LIVE_WALLET, total_usdc: '100', wallet_score: 4, attested_at: new Date() }]);
  }
  if (sql.includes('FROM skill_credentials')) return rows([{ credential: { credentialSubject: { id: p[0], auditScore: 90 } } }]);
  if (sql.includes('JOIN prediction_wallets') || sql.includes('total_bets > 0')) return rows(WALLETS);
  if (sql.includes('prediction_wallets')) return rows(WALLETS.filter((w) => w.address === p[0]));
  if (sql.includes('FROM prediction_market_events')) return rows([]);
  throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
});
vi.mock('../services/db.js', () => ({ query, default: { query, connect: async () => ({ query, release: () => {} }) } }));
vi.mock('../services/polymarket-wallet.js', () => ({ fetchWalletActivity: async () => ({ status: 'no_activity' }) }));
vi.mock('../services/scoring.js', () => ({ calculateAgentScore: async () => ({ score: 50, breakdown: {}, _meta: {} }) }));
vi.mock('../services/chain.js', () => ({ getWalletData: async () => ({}), getUsdcBalance: async () => '0' }));
// The wallet address doubles as the agent id, so the registry stub can tell the two apart.
vi.mock('../services/erc8004.js', () => ({ getERC8004Data: async (a: string) => ({ registered: true, agentId: a }) }));

const routers = {
  graph: (await import('../routes/graph.js')).default,
  prediction: (await import('../routes/prediction.js')).default,
  wallet: (await import('../routes/wallet.js')).default,
  skill: (await import('../routes/skill.js')).default,
  agent: (await import('../routes/agent.js')).default,
};

async function ask(router: keyof typeof routers, path: string, body?: unknown) {
  const r = await routers[router].request(path, body
    ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : undefined);
  return { status: r.status, body: (await r.json()) as any };
}

const realFetch = globalThis.fetch;
beforeAll(() => {
  globalThis.fetch = (async (input: unknown) => {
    const url = String(input);
    if (url.includes('/resolve/erc8004/')) return Response.json({ moltrust_did: url.includes(REVOKED_WALLET) ? REVOKED : LIVE });
    if (url.includes('/identity/verify/')) {
      const gone = decodeURIComponent(url).includes(REVOKED);
      return Response.json({ verified: !gone, revoked: gone ? NOTE : null, reputation: 4 });
    }
    if (url.includes('/reputation/query/')) return Response.json({ score: 4, total_ratings: 3 });
    throw new Error(`unexpected call: ${url}`);
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; });
beforeEach(() => { registryDown = false; lookups = 0; });

const MARKET = '0x' + 'ab'.repeat(32);
const addressOf = (did: string) => (did === REVOKED ? REVOKED_WALLET : LIVE_WALLET);
type Case = { route: string; get: (did: string) => ReturnType<typeof ask>; field: (body: any, did: string) => unknown; rating: string };

/** One entry per field the table names. `rating` is what the answer shows and what a 503 leaves out. */
const CASES: Case[] = [
  { route: 'src/routes/graph.ts GET /api/graph/score/:fromDid/:toDid', rating: 'score',
    get: (did) => ask('graph', `/api/graph/score/${RATER}/${did}`), field: (b) => b.to_did_revoked },
  { route: 'src/routes/graph.ts GET /api/graph/score/:fromDid/:toDid', rating: 'score',
    get: (did) => ask('graph', `/api/graph/score/${did}/${RATER}`), field: (b) => b.from_did_revoked },
  { route: 'src/routes/graph.ts GET /api/graph/neighbours/:did', rating: 'neighbours',
    get: () => ask('graph', `/api/graph/neighbours/${RATER}`),
    field: (b, did) => b.neighbours.find((n: any) => n.to_did === did).to_did_revoked },
  { route: 'src/routes/prediction.ts GET /wallet/:address', rating: 'predictionScore',
    get: (did) => ask('prediction', `/wallet/${addressOf(did)}`), field: (b) => b.didRevoked },
  { route: 'src/routes/prediction.ts GET /integrity/:market_id', rating: 'topParticipants',
    get: () => ask('prediction', `/integrity/${MARKET}`),
    field: (b, did) => b.topParticipants.find((e: any) => e.did === did).didRevoked },
  { route: 'src/routes/prediction.ts GET /leaderboard', rating: 'entries',
    get: () => ask('prediction', '/leaderboard'), field: (b, did) => b.entries.find((e: any) => e.did === did).didRevoked },
  { route: 'src/routes/prediction.ts POST /wallet-link', rating: 'predictionScore',
    get: (did) => ask('prediction', '/wallet-link', { address: addressOf(did) }), field: (b) => b.didRevoked },
  { route: 'src/routes/wallet.ts GET /api/wallet/attest/:did', rating: 'wallet_score',
    get: (did) => ask('wallet', `/api/wallet/attest/${did}`), field: (b) => b.did_revoked },
  { route: 'src/routes/skill.ts GET /skill/verify/did/:did', rating: 'credentials',
    get: (did) => ask('skill', `/skill/verify/did/${did}`), field: (b) => b.authorRevoked },
  { route: 'src/routes/agent.ts GET /api/agent/detail/:address', rating: 'moltrust',
    get: (did) => ask('agent', `/api/agent/detail/${addressOf(did)}`), field: (b) => b.moltrust.revoked },
];
// Asks moltrust-api, not the database.
const VIA_API = 'src/routes/agent.ts GET /api/agent/detail/:address';

describe('invariant: an answer that rates a DID names its revocation', () => {
  it.each(CASES)('$route: revoked DID, with when and why', async ({ get, field, rating }) => {
    const r = await get(REVOKED);
    expect(r.status).toBe(200);
    expect(r.body[rating]).toBeTruthy(); // the rating is shown, so there is something to name it next to
    expect(field(r.body, REVOKED)).toEqual(NOTE);
  });

  it.each(CASES)('$route: live DID, the field says null', async ({ get, field, rating }) => {
    const r = await get(LIVE);
    expect(r.status).toBe(200);
    expect(r.body[rating]).toBeTruthy();
    expect(field(r.body, LIVE)).toBeNull();
  });

  it.each(CASES.filter((c) => c.route !== VIA_API))('$route: registry unreadable, 503 and no rating', async ({ get, rating }) => {
    registryDown = true;
    const r = await get(LIVE);
    expect(r.status).toBe(503);
    expect(r.body.error).toBe('revocation_status_unavailable');
    expect(r.body).not.toHaveProperty(rating);
  });
});

describe('prediction routes', () => {
  it('a wallet bound to a revoked DID is not counted as verified', async () => {
    const { body } = await ask('prediction', `/integrity/${MARKET}`);
    expect(body).toMatchObject({ trackedWallets: 3, verifiedWallets: 1 });
  });

  it('a wallet without a DID is served without asking the registry', async () => {
    registryDown = true;
    const r = await ask('prediction', `/wallet/${UNBOUND_WALLET}`);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ linked_did: null, didRevoked: null });
    expect(lookups).toBe(0);
  });

  it('a list asks the registry once, not once per row', async () => {
    await ask('prediction', '/leaderboard');
    expect(lookups).toBe(1);
  });
});

/** Route handlers in `src` whose code names a DID, as `METHOD /path`. Comments do not count. */
function routesNamingDid(src: string): string[] {
  const code = src.replace(/(^|\s)\/\/.*/g, '$1');
  const starts = [...code.matchAll(/\b\w+\.(get|post|put|patch|delete|all)\(\s*(['"`])(\/[^'"`]*)\2|\bfunction\s+\w+/g)];
  return starts.flatMap((m, i) => {
    if (!m[3]) return [];
    const body = code.slice(m.index, starts[i + 1]?.index ?? code.length);
    return /\bdids?\b|[a-z_]Did\b|_did\b|DID\b/.test(body) ? [`${m[1].toUpperCase()} ${m[3]}`] : [];
  });
}

describe('the table', () => {
  const table = readFileSync(join(ROOT, 'docs', 'invariants', 'rating-names-revocation.md'), 'utf8')
    .split('\n').filter((l) => l.startsWith('| src/'))
    .map((l) => l.split('|').slice(1, -1).map((s) => s.trim()))
    .map(([file, route, rule, text]) => ({ id: `${file} ${route}`, rule, text }));

  it('every route that names a DID has a row, and every row such a route', () => {
    const dir = join(ROOT, 'src', 'routes');
    const found = readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
      .flatMap((f) => routesNamingDid(readFileSync(join(dir, f), 'utf8')).map((r) => `src/routes/${f} ${r}`));
    expect(found.length).toBeGreaterThan(20); // the scan must not pass by finding nothing
    expect(found.sort()).toEqual(table.map((r) => r.id).sort());
  });

  it('every row has a known rule and a text', () => {
    for (const r of table) {
      expect(['names', 'exempt'], r.id).toContain(r.rule);
      expect(r.text.length, r.id).toBeGreaterThan(8);
    }
  });

  it('every route with a field is called above', () => {
    expect([...new Set(CASES.map((c) => c.route))].sort()).toEqual(table.filter((r) => r.rule === 'names').map((r) => r.id).sort());
  });

  it('the scan sees a new route that shows a DID, and not a comment', () => {
    const route = (body: string) => `app.get('/x/:id', async (c) => {\n${body}\n});`;
    expect(routesNamingDid(route('return c.json({ did: r.linked_did, score: r.score });'))).toEqual(['GET /x/:id']);
    expect(routesNamingDid(route('// no DID here\nreturn c.json({ score: 1 });'))).toEqual([]);
  });
});
