// Invariant (docs/invariants/prediction-sync.md): the wallet sync reads what
// Polymarket sends today, and a sync that brought nothing changes no record.
//
// The answers in src/services/fixtures/polymarket were recorded from
// https://data-api.polymarket.com on 2026-12-23 and are unchanged. The stub
// serves them under the path they came from: every path of v1 answers 410, as
// it does since 2026-11-02.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

const WALLET = '0x56687bf447db6ffa42ffe2204a05edaa20f55839';
const recorded = (name: string) =>
  readFileSync(join(import.meta.dirname, '..', 'services', 'fixtures', 'polymarket', name), 'utf8');
const V2: Record<string, string> = {
  '/v2/activity': recorded('v2-activity.json'),
  '/v2/user-stats': recorded('v2-user-stats.json'),
  '/v2/user-volume': recorded('v2-user-volume.json'),
};

type Row = Record<string, any>;
let wallet: Row;
let events: Row[];
let failEvents = false;

vi.mock('../services/db.js', () => ({
  query: vi.fn(async (sql: string, params: any[] = []) => {
    if (sql.includes('INSERT INTO prediction_market_events')) {
      if (failEvents) throw new Error('insert refused');
      // The statement takes one array per column, in the order of `AS t(...)`.
      const names = /AS t\(([^)]*)\)/.exec(sql)![1].split(',').map((n) => n.trim());
      const lists = params.slice(2) as unknown[][];
      for (const i of lists[0].keys()) {
        const row = Object.fromEntries(names.map((n, k) => [n, lists[k][i]]));
        const known = events.find((e) => e.market_id === row.market_id);
        if (known) Object.assign(known, row); else events.push(row);
      }
      return { rows: [], rowCount: lists[0].length };
    }
    if (sql.includes('FROM prediction_market_events')) return { rows: events, rowCount: events.length };
    if (/UPDATE prediction_wallets SET\s+total_bets/.test(sql)) {
      wallet = { ...wallet, total_bets: params[1], total_volume: params[2], net_pnl: params[3],
        prediction_score: params[4], score_breakdown: JSON.parse(params[5]), last_synced: new Date() };
      return { rows: [], rowCount: 1 };
    }
    if (sql.includes('prediction_wallets')) return { rows: [wallet], rowCount: 1 };
    throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
  }),
}));

const realFetch = globalThis.fetch;
let served: Record<string, string>;
let prediction: any;

beforeEach(async () => {
  wallet = { address: WALLET, platform: 'polymarket', linked_did: null, total_bets: 200, total_volume: '977.69871',
    net_pnl: '0', prediction_score: 50, score_breakdown: {}, last_synced: new Date('2026-10-24T00:00:00Z'),
    created_at: new Date('2026-04-01T00:00:00Z') };
  events = [];
  failEvents = false;
  served = { ...V2 };
  globalThis.fetch = (async (url: string) => {
    const { pathname } = new URL(String(url));
    return served[pathname]
      ? new Response(served[pathname], { status: 200 })
      : new Response(recorded('v1-activity-410.json'), { status: 410 });
  }) as typeof fetch;
  vi.resetModules(); // the sync keeps answers for five minutes
  prediction = (await import('../routes/prediction.js')).default;
});
afterAll(() => { globalThis.fetch = realFetch; });

const link = async () => {
  const r = await prediction.request('/wallet-link', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address: WALLET }),
  });
  return { status: r.status, body: r.headers.get('content-type')?.includes('json') ? ((await r.json()) as any) : null };
};
const read = async () => ((await (await prediction.request(`/wallet/${WALLET}`)).json()) as any);

describe('the sync reads the answers of the Polymarket data API v2', () => {
  it('takes bets, volume and result from the figures for the whole history', async () => {
    const { body } = await link();
    expect(body).toMatchObject({ synced: true, syncStatus: 'ok', totalBets: 16002, totalVolume: 20066524.35821,
      netPnl: 22053933.752321 });
  });

  it('stores one event per market, with the market question and the chosen side', async () => {
    await link();
    expect((await read()).recentEvents).toEqual([
      { marketId: '0xf404052387b0612112823ad31ca9572150cce046590c61b6c98792eb7b264ed1',
        question: 'Henry Cavill announced as next James Bond?', outcome: 'No', position: 'no',
        amountIn: 216.22986, timestamp: '2024-11-13T09:16:49.000Z' },
      { marketId: '0x265366ede72d73e137b2b9095a6cdc9be6149290caa295738a95e3d881ad0865',
        question: 'Kamala Harris wins the popular vote?', outcome: 'No', position: 'no',
        amountIn: 78599.990952, timestamp: '2024-11-05T23:56:53.000Z' },
      { marketId: '0x2010ff3939e8e664dd57369aa907bbaa6d03ae18be27fe3ab2f4cdcb95a8b2ab',
        question: 'Will a Republican win the popular vote and the Presidency?', outcome: 'Yes', position: 'yes',
        amountIn: 67.496, timestamp: '2024-11-05T21:03:41.000Z' },
    ]);
  });

  it('a second sync updates the events and adds none', async () => {
    await link();
    vi.resetModules();
    prediction = (await import('../routes/prediction.js')).default;
    await link();
    expect(events).toHaveLength(3);
  });
});

describe('a sync that brought nothing changes no record', () => {
  const unchanged = { total_bets: 200, prediction_score: 50, last_synced: new Date('2026-10-24T00:00:00Z') };

  it('Polymarket answers 410: says so and leaves the date of the last sync', async () => {
    served = {};
    const { body } = await link();
    expect(body).toMatchObject({ synced: false, syncStatus: 'source_unavailable', lastSynced: '2026-10-24T00:00:00.000Z' });
    expect(wallet).toMatchObject(unchanged);
  });

  it('no trades: another status than a source that does not answer', async () => {
    served['/v2/activity'] = '{"data":[],"pagination":{"limit":1000,"offset":0,"has_more":false,"next_cursor":null}}';
    expect((await link()).body).toMatchObject({ synced: false, syncStatus: 'no_activity' });
    expect(wallet).toMatchObject(unchanged);
  });

  it('the events cannot be stored: the figures are not stored either', async () => {
    failEvents = true;
    expect((await link()).status).toBe(500);
    expect(wallet).toMatchObject(unchanged);
  });
});
