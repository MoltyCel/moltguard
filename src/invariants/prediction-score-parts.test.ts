// Invariant (docs/invariants/prediction-score-parts.md): every answer that
// names a prediction score takes it from the parts calculatePredictionScore has
// today, whatever is stored.
//
// The rows are those the live leaderboard served on 2026-12-24, last synced in
// October. Their score still counts a win rate taken from a fixed quota.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { calculatePredictionScore, currentScore } from '../services/prediction-scoring.js';

type Row = Record<string, any>;
const row = (n: number, stored: number, bets: number, volume: string, breakdown: Row): Row => ({
  address: `0x${String(n).repeat(40)}`, platform: 'polymarket', linked_did: `did:moltrust:wallet${n}`,
  linked_at: new Date('2026-12-20T00:00:00Z'),
  total_bets: bets, total_volume: volume, net_pnl: '0', prediction_score: stored, score_breakdown: breakdown,
  last_synced: new Date(), created_at: new Date('2026-04-01T00:00:00Z'), position: 'yes', amount_in: '1',
});
const old = (n: number, stored: number, bets: number, volume: string, [roi, vol, recency, winRate, sampleSize]: number[]) =>
  row(n, stored, bets, volume, { roi, volume: vol, recency, winRate, sampleSize });

const OLD_ROWS = [
  old(1, 50, 149, '981.452017', [33, 60, 10, 40, 100]),
  old(2, 49, 165, '527.843032', [33, 54, 10, 40, 100]),
  old(3, 44, 41, '151.105557', [33, 44, 10, 39, 82]),
  old(4, 42, 90, '0.2432', [33, 2, 10, 40, 100]),
  old(5, 28, 2, '12.148939', [33, 22, 10, 50, 4]),
];
// First by the stored scores, second by today's.
const figures = { totalBets: 100, totalVolume: 600, netPnl: 0 };
const today = calculatePredictionScore(figures);
const NEW_ROW = row(6, today.score, figures.totalBets, '600', { ...today.breakdown });

let rows: Row[] = [];

/** The value an ORDER BY expression has for a row: columns, `->>`, COALESCE and ROUND. NaN stands for NULL. */
function sqlValue(expression: string, r: Row): number {
  const js = expression
    .replace(/\(\s*(?:\w+\.)?score_breakdown\s*->>\s*'(\w+)'\s*\)::numeric/g, "part('$1')")
    .replace(/\b(?:pw\.)?prediction_score\b/g, 'stored');
  const run = new Function('part', 'stored', 'COALESCE', 'ROUND', `return ${js};`);
  return run((key: string) => Number(r.score_breakdown?.[key] ?? NaN), r.prediction_score,
    (...v: number[]) => v.find((x) => !Number.isNaN(x)) ?? NaN, Math.round);
}

vi.mock('../services/db.js', () => ({
  query: vi.fn(async (sql: string, params: any[] = []) => {
    if (!sql.includes('prediction_wallets')) return { rows: [], rowCount: 0 };
    if (/WHERE address = \$1/.test(sql)) {
      const hit = rows.filter((r) => r.address === params[0]);
      return { rows: hit, rowCount: hit.length };
    }
    const order = /ORDER BY ([\s\S]+?) DESC\s+LIMIT/.exec(sql);
    if (!order) throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
    const sorted = [...rows].sort((a, b) => sqlValue(order[1], b) - sqlValue(order[1], a));
    const [limit, offset] = sql.includes('OFFSET') ? params : [20, 0];
    // Only the columns the statement names, as Postgres would.
    const names = /SELECT ([\s\S]+?)\s+FROM/.exec(sql)![1];
    const columns = names.trim() === '*' ? null : names.split(',').map((c) => c.trim().replace(/^\w+\./, ''));
    const served = sorted.slice(offset, offset + limit)
      .map((r) => (columns ? Object.fromEntries(columns.map((c) => [c, r[c]])) : r));
    return { rows: served, rowCount: served.length };
  }),
}));
// Not what this test is about: holder-binding.test.ts covers both proofs.
vi.mock('../services/wallet-proof.js', () => ({ verifyPredictionWalletSignature: async () => ({ ok: true }) }));
vi.mock('../services/challenge.js', () => ({ requireHolderBinding: async () => ({ ok: true }) }));
const signed: any[] = [];
vi.mock('../services/credential.js', () => ({
  createJWS: async (payload: any) => { signed.push(payload); return 'header.payload.signature'; },
}));

const { default: prediction, vcPredictionRoute } = await import('../routes/prediction.js');
const { CURRENT_SCORE_SQL } = await import('../services/prediction-db.js');

const get = async (path: string) => ((await (await prediction.request(path)).json()) as any);

beforeEach(() => {
  rows = [...OLD_ROWS, NEW_ROW].map((r) => ({ ...r }));
  signed.length = 0;
});

const PARTS = Object.keys(today.breakdown).sort();
// 25 roi + 15 volume + 20 sampleSize + 10 recency, divided by 70.
const EXPECTED: Record<string, number> = { 1: 55, 2: 53, 3: 46, 4: 42, 5: 19, 6: today.score };
const expectedFor = (address: string) => EXPECTED[address[2]];

describe('a stored score that counted a win rate is served without it', () => {
  it.each(OLD_ROWS.map((r) => [r.address, r.prediction_score]))('profile of %s, stored %i', async (address) => {
    const body = await get(`/wallet/${address}`);
    expect(Object.keys(body.scoreBreakdown).sort()).toEqual(PARTS);
    expect(body.predictionScore).toBe(expectedFor(address as string));
  });

  it('leaderboard', async () => {
    const { entries } = await get('/leaderboard');
    expect(entries).toHaveLength(rows.length);
    for (const e of entries) {
      expect(Object.keys(e.scoreBreakdown).sort()).toEqual(PARTS);
      expect(e.predictionScore).toBe(expectedFor(e.address));
    }
  });

  it('market integrity: participants and average', async () => {
    const body = await get('/integrity/0xmarket');
    expect(body.topParticipants).toHaveLength(rows.length);
    for (const p of body.topParticipants) expect(p.predictionScore).toBe(expectedFor(p.address));
    const all = Object.values(EXPECTED);
    expect(body.averagePredictionScore).toBe(Math.round(all.reduce((a, b) => a + b, 0) / all.length));
  });

  it('credential', async () => {
    const r = await vcPredictionRoute.request('/issue', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: OLD_ROWS[0].address, did: 'did:moltrust:wallet1' }),
    });
    expect(r.status).toBe(200);
    expect(signed).toHaveLength(1);
    expect(Object.keys(signed[0].credentialSubject.scoreBreakdown).sort()).toEqual(PARTS);
    expect(signed[0].credentialSubject.predictionScore).toBe(55);
  });
});

describe('the leaderboard is ordered by the score it shows', () => {
  // The SQL is written out, so each weight is compared on its own.
  it.each(PARTS)('the SQL that sorts weighs %s as currentScore does', (part) => {
    const alone = { prediction_score: 7, score_breakdown: Object.fromEntries(PARTS.map((p) => [p, p === part ? 100 : 0])) };
    expect(sqlValue(CURRENT_SCORE_SQL, alone)).toBe(currentScore(alone).prediction_score);
  });

  it('also where old and new rows mix, and across pages', async () => {
    // By the stored scores this row is last; by today's it is among the first three.
    const last = old(7, 10, 200, '900', [33, 59, 10, 0, 100]);
    EXPECTED[7] = 54;
    rows.push(last);
    const all = (await get('/leaderboard')).entries;
    const scores = all.map((e: any) => e.predictionScore);
    expect(scores).toEqual([...scores].sort((a: number, b: number) => b - a));
    const paged = [...(await get('/leaderboard?limit=3')).entries, ...(await get('/leaderboard?limit=4&offset=3')).entries];
    expect(paged.map((e: any) => e.address)).toEqual(all.map((e: any) => e.address));
    delete EXPECTED[7];
  });
});

describe('a row without an old part is served as stored', () => {
  it('a wallet synced by the current code keeps its score', async () => {
    const body = await get(`/wallet/${NEW_ROW.address}`);
    expect(body.predictionScore).toBe(today.score);
    expect(body.scoreBreakdown).toEqual(today.breakdown);
  });

  it('a wallet that was never synced has score 0 and no parts', async () => {
    rows = [row(8, 0, 0, '0', {})];
    const body = await get(`/wallet/${rows[0].address}`);
    expect(body).toMatchObject({ predictionScore: 0, scoreBreakdown: {} });
  });
});

describe('the stored score is read in one place', () => {
  // `ORDER BY` or `SELECT` on prediction_score anywhere else would serve the
  // stored number again. issuance-proof.ts only asks whether it is 0.
  const ALLOWED = ['middleware/issuance-proof.ts', 'services/prediction-db.ts'];
  it('no other file under src/ names the column in SQL', () => {
    const root = join(import.meta.dirname, '..');
    const files = (readdirSync(root, { recursive: true }) as string[]).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
    expect(files.length).toBeGreaterThan(80); // the scan must not pass by finding nothing
    const hits = files.filter((f) => /\b(SELECT|ORDER BY)\b[^;]*\bprediction_score\b/.test(readFileSync(join(root, f), 'utf8')));
    expect(hits.sort()).toEqual(ALLOWED);
  });
});
