// Enforces docs/invariants/leaderboard-proven-binding.md: a prediction answer
// names the DID of a wallet only when that binding was proven, and the
// leaderboard leaves out a wallet whose binding was not.
//
// Half of the rule lives in SQL, so the rows go through the mounted routes and a
// real PostgreSQL. MOLTGUARD_TEST_PG names one that takes `postgres` without a
// password (CI: the service container in ci.yml). Without it that half is
// skipped on a developer's machine and fails in CI.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { sqlInSource } from './sql-statements.js';

const ROOT = join(import.meta.dirname, '..', '..');
const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;
const SCHEMA = 'leaderboard_binding_test';

let db: pg.Client;
vi.mock('../services/db.js', () => ({ default: {}, query: (text: string, params?: unknown[]) => db.query(text, params) }));
// Not what this test is about: rating-names-revocation.md, holder-binding-before-signing.md, prediction-sync.md.
vi.mock('../services/revocation.js', () => ({ REVOCATION_UNAVAILABLE: {}, revocationsAmong: async () => new Map() }));
vi.mock('../services/wallet-proof.js', () => ({ verifyPredictionWalletSignature: async () => ({ ok: true }) }));
vi.mock('../services/challenge.js', () => ({ requireHolderBinding: async () => ({ ok: true }) }));
vi.mock('../services/polymarket-wallet.js', () => ({
  fetchWalletActivity: async () => ({ status: 'no_activity' }), fetchFirstTradeAt: async () => null,
}));
vi.mock('../services/credential.js', () => ({ createJWS: async () => 'header.payload.signature' }));

const { default: prediction } = await import('../routes/prediction.js');

// ---------------------------------------------------------------- the source

const inSource = sqlInSource().statements.filter((s) => /\bprediction_wallets\b/.test(s.sql));
const statements = inSource.map((s) => s.sql);

describe('the statements on prediction_wallets', () => {
  it('a statement that writes a binding also writes when', () => {
    const writers = statements.filter((q) => /\bSET\s[^;]*\blinked_did\s*=|INSERT INTO prediction_wallets\s*\([^)]*\blinked_did\b/.test(q));
    expect(writers).toHaveLength(1);
    expect(writers[0]).toMatch(/\blinked_at\s*=\s*NOW\(\)/);
  });

  it('a list of wallets asks when a binding was made', () => {
    const lists = statements.filter((q) => /^\s*SELECT\b/.test(q) && /FROM prediction_wallets\b/.test(q) && !/\baddress = \$1/.test(q));
    expect(lists.length).toBeGreaterThan(0);
    for (const q of lists) expect(q).toMatch(/linked_did IS NULL OR linked_at >= '/);
  });

  it('a statement that reads the DID also reads when it was bound', () => {
    const readers = inSource.filter((s) => /\blinked_did\b/.test(s.sql) || /(SELECT|RETURNING)\s+\*/.test(s.sql));
    expect(readers.length).toBeGreaterThan(0);
    // Only prediction-db.ts takes an unproven DID out of a row.
    for (const s of readers) expect(s.where).toMatch(/^src\/services\/prediction-db\.ts:/);
    for (const s of readers) expect(s.sql).toMatch(/(SELECT|RETURNING)\s+\*|\blinked_at\b/);
  });
});

it('has a database to ask in CI', () => {
  if (process.env.CI) expect(ADMIN_URL, 'MOLTGUARD_TEST_PG').toBeTruthy();
});

// ------------------------------------------------------------- the behaviour

type Row = { n: number; did: string | null; linkedAt: string | null; bets: number; score: number };
const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;

/** The eight rows the live leaderboard served on 2026-12-25, with the time of each binding. */
const LIVE: Row[] = [
  { n: 1, did: 'did:moltrust:aaaaaaaaaaaaaaa1', linkedAt: '2026-10-23T00:09:48Z', bets: 149, score: 55 },
  { n: 2, did: 'did:moltrust:i6007w0', linkedAt: '2026-10-23T00:09:46Z', bets: 200, score: 55 },
  { n: 3, did: 'did:moltrust:i6007w5', linkedAt: '2026-10-23T00:09:58Z', bets: 200, score: 54 },
  { n: 4, did: 'did:moltrust:i6007w3', linkedAt: '2026-10-23T00:09:53Z', bets: 200, score: 54 },
  { n: 5, did: 'did:moltrust:i6007w4', linkedAt: '2026-10-23T00:09:55Z', bets: 165, score: 53 },
  { n: 6, did: 'did:moltrust:i6007w2', linkedAt: '2026-10-23T00:09:51Z', bets: 41, score: 46 },
  { n: 7, did: 'did:moltrust:ec021613ede6bac3', linkedAt: '2026-10-22T23:40:45Z', bets: 90, score: 42 },
  { n: 8, did: 'did:moltrust:i6007steal03', linkedAt: '2026-10-23T00:08:50Z', bets: 2, score: 19 },
];
const DID = 'did:moltrust:1111222233334444';

const MARKET = `0x${'ab'.repeat(32)}`;

/** Stores the wallets, each with one event on MARKET. */
async function fill(rows: Row[]) {
  await db.query('DELETE FROM prediction_market_events');
  await db.query('DELETE FROM prediction_wallets');
  for (const r of rows) {
    await db.query(
      `INSERT INTO prediction_wallets (address, linked_did, linked_at, total_bets, total_volume, prediction_score, last_synced)
       VALUES ($1, $2, $3, $4, 100, $5, now())`, [address(r.n), r.did, r.linkedAt, r.bets, r.score]);
    await db.query(
      `INSERT INTO prediction_market_events (wallet_address, market_id, position, amount_in) VALUES ($1, $2, 'yes', 10)`,
      [address(r.n), MARKET]);
  }
}

async function board(query = '') {
  const res = await prediction.request(`/leaderboard${query}`);
  expect(res.status).toBe(200);
  const { entries, total } = (await res.json()) as any;
  expect(total).toBe(entries.length);
  return entries.map((e: any) => [e.rank, e.address, e.did]);
}

async function link(n: number, did?: string) {
  const res = await prediction.request('/wallet-link', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address: address(n), did }),
  });
  expect(res.status).toBe(200);
  return ((await res.json()) as any).linked_did;
}

async function profile(n: number) {
  const res = await prediction.request(`/wallet/${address(n)}`);
  expect(res.status).toBe(200);
  return ((await res.json()) as any).linked_did;
}

async function market() {
  const res = await prediction.request(`/integrity/${MARKET}`);
  expect(res.status).toBe(200);
  const b = (await res.json()) as any;
  return { tracked: b.trackedWallets, verified: b.verifiedWallets, dids: b.topParticipants.map((p: any) => p.did) };
}

const storedDid = async (n: number) =>
  (await db.query('SELECT linked_did FROM prediction_wallets WHERE address = $1', [address(n)])).rows[0].linked_did;

describe.skipIf(!ADMIN_URL)('the prediction routes', () => {
  beforeAll(async () => {
    db = new pg.Client({ connectionString: ADMIN_URL });
    await db.connect();
    await db.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE; CREATE SCHEMA ${SCHEMA}; SET search_path TO ${SCHEMA}`);
    const schema = readFileSync(join(ROOT, 'src/invariants/fixtures/shared-schema.sql'), 'utf8');
    await db.query(schema.match(/CREATE TABLE prediction_wallets \([\s\S]*?\n\);/)![0]);
    await db.query(schema.match(/CREATE TABLE prediction_market_events \([\s\S]*?\n\);/)![0]);
  }, 60_000);
  afterAll(async () => {
    await db?.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await db?.end();
  });
  beforeEach(() => fill(LIVE));

  it('leaderboard: none of the test rows it served on 2026-12-25', async () => {
    expect(await board()).toEqual([]);
  });

  it('leaderboard: wallets without a DID and wallets with a proven one, ranked without gaps', async () => {
    await fill([
      ...LIVE,
      { n: 20, did: null, linkedAt: null, bets: 5, score: 30 },
      { n: 21, did: DID, linkedAt: '2026-12-20T10:00:00Z', bets: 5, score: 60 },
      { n: 22, did: null, linkedAt: null, bets: 0, score: 0 },
    ]);
    expect(await board()).toEqual([[1, address(21), DID], [2, address(20), null]]);
    expect(await board('?limit=1&offset=1')).toEqual([[2, address(20), null]]);
  });

  it.each([
    ['the last moment before', '2026-12-16T23:59:59Z', 0],
    ['the first moment of', '2026-12-17T00:00:00Z', 1],
    ['no time of binding at', null, 0],
  ])('%s the day from which every binding is proven', async (_, linkedAt, shown) => {
    await fill([{ n: 30, did: DID, linkedAt, bets: 5, score: 50 }]);
    expect(await board()).toHaveLength(shown);
    const did = shown ? DID : null;
    expect(await profile(30)).toBe(did);
    expect(await market()).toEqual({ tracked: 1, verified: shown, dids: [did] });
    expect(await link(30)).toBe(did);
    expect(await storedDid(30)).toBe(DID);
  });

  it('profile: no DID for the test rows of 2026-12-25', async () => {
    for (const { n } of LIVE) expect(await profile(n)).toBeNull();
  });

  it('market: the test rows are tracked, but none is verified or shown with a DID', async () => {
    expect(await market()).toEqual({ tracked: LIVE.length, verified: 0, dids: LIVE.map(() => null) });
  });

  it('market: counts and names the proven binding among unproven and missing ones', async () => {
    await fill([
      ...LIVE,
      { n: 20, did: null, linkedAt: null, bets: 5, score: 60 },
      { n: 21, did: DID, linkedAt: '2026-12-20T10:00:00Z', bets: 5, score: 70 },
    ]);
    expect(await market()).toEqual({ tracked: 10, verified: 1, dids: [DID, ...Array(9).fill(null)] });
  });

  it('a wallet gets its DID back with a proven binding, and not by registering it again', async () => {
    expect(await link(1)).toBeNull();
    expect(await board()).toEqual([]);
    expect(await link(1, DID)).toBe(DID);
    expect(await board()).toEqual([[1, address(1), DID]]);
    expect(await profile(1)).toBe(DID);
    expect((await market()).verified).toBe(1);
  });
});
