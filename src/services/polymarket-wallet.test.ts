// How the answers of the Polymarket data API v2 become a record
// (docs/invariants/prediction-sync.md). Base is the answer recorded on
// 2026-12-23; the cases change single fields of it.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { check, findings } from '../scripts/check_prediction_sync.js';
import { clearWalletActivityCache, fetchWalletActivity } from './polymarket-wallet.js';

const WALLET = '0x56687bf447db6ffa42ffe2204a05edaa20f55839';
const recorded = (name: string) =>
  JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', 'polymarket', name), 'utf8'));

let activity: any;
let stats: any;
let volume: any;
let first: any;
let calls: string[];
const realFetch = globalThis.fetch;

beforeEach(() => {
  activity = recorded('v2-activity.json');
  stats = recorded('v2-user-stats.json');
  volume = recorded('v2-user-volume.json');
  first = recorded('v2-activity-first.json');
  calls = [];
  clearWalletActivityCache();
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  globalThis.fetch = (async (url: string) => {
    calls.push(String(url));
    const { pathname, searchParams } = new URL(String(url));
    if (searchParams.get('sort_direction') === 'ASC') return Response.json(first);
    return Response.json(pathname === '/v2/activity' ? activity : pathname === '/v2/user-stats' ? stats : volume);
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = realFetch; vi.restoreAllMocks(); });

const market = async () => {
  const result = await fetchWalletActivity(WALLET);
  if (result.status !== 'ok') throw new Error(result.status);
  return result.record.markets[0];
};
const trade = (over: object) => ({ ...recorded('v2-activity.json').data[0], ...over });
const yes = { outcome: 'Yes', outcome_index: 0 };
const no = { outcome: 'No', outcome_index: 1 };

describe('the side of a market', () => {
  it.each([
    ['bought Yes', [{ ...yes, side: 'BUY', size: 10, usdc_size: 4 }], 'yes', 'Yes', 4],
    ['bought No', [{ ...no, side: 'BUY', size: 10, usdc_size: 6 }], 'no', 'No', 6],
    ['bought Yes, sold a part', [{ ...yes, side: 'SELL', size: 3, usdc_size: 2 }, { ...yes, side: 'BUY', size: 10, usdc_size: 4 }], 'yes', 'Yes', 4],
    ['more No than Yes', [{ ...yes, side: 'BUY', size: 2, usdc_size: 1 }, { ...no, side: 'BUY', size: 10, usdc_size: 6 }], 'no', 'No', 7],
    ['sold only, the purchase lies further back', [{ ...yes, side: 'SELL', size: 10, usdc_size: 5 }], 'no', null, 0],
    ['bought and sold everything: the newest trade decides', [{ ...yes, side: 'SELL', size: 10, usdc_size: 5 }, { ...yes, side: 'BUY', size: 10, usdc_size: 4 }], 'no', null, 4],
  ] as const)('%s', async (_name, trades, position, outcome, amountIn) => {
    activity.data = trades.map(trade);
    expect(await market()).toMatchObject({ position, outcome, amountIn });
  });

  it('a market without a title has no question, not an empty one', async () => {
    activity.data = [trade({ title: '', outcome: '' })];
    expect(await market()).toMatchObject({ question: null, outcome: null });
  });

  it('a combo trade counts for the date and names no market', async () => {
    activity.data = [trade({ is_combo: true, condition_id: '0x03ab' })];
    expect(await fetchWalletActivity(WALLET)).toMatchObject({ status: 'ok', record: { markets: [], lastTradeAt: '2024-11-13T09:16:49.000Z' } });
  });
});

describe('a record belongs to the wallet that was asked for', () => {
  it('trades of another wallet of the account: no record', async () => {
    activity.data[3].proxy_wallet = '0x' + 'cd'.repeat(20);
    expect(await fetchWalletActivity(WALLET)).toEqual({ status: 'shared_account' });
  });
  it('the result counts more trades than the wallet has: no record', async () => {
    volume.data.trade_count = 15_000;
    expect(await fetchWalletActivity(WALLET)).toEqual({ status: 'shared_account' });
  });
});

describe('an answer in another shape is no answer', () => {
  it.each<[string, () => void]>([
    ['activity is a bare list, as in v1', () => { activity = activity.data; }],
    ['a trade without the condition id', () => { delete activity.data[0].condition_id; }],
    ['the time in milliseconds', () => { activity.data[0].timestamp *= 1000; }],
    ['the amount as text', () => { activity.data[0].usdc_size = '193.1517'; }],
    ['no result', () => { stats.data.all_time_pnl = null; }],
    ['unknown user', () => { stats.data = null; }],
    ['result without the figure', () => { stats.data.all_time_pnl.trade_pnl = null; }],
    ['volume without the number of trades', () => { delete volume.data.trade_count; }],
  ])('%s', async (_name, change) => {
    change();
    expect(await fetchWalletActivity(WALLET)).toMatchObject({ status: 'source_unavailable' });
  });

  it('no connection', async () => {
    globalThis.fetch = (async () => { throw new TypeError('fetch failed'); }) as typeof fetch;
    expect(await fetchWalletActivity(WALLET)).toEqual({ status: 'source_unavailable', reason: 'no answer (TypeError)' });
  });
});

describe('the live check', () => {
  it('finds nothing in the recorded answers', async () => {
    expect(await check(0)).toEqual([]);
    expect(calls).toHaveLength(4);
  });
  it('reports a first trade that is not the first', async () => {
    first = { data: [recorded('v2-activity.json').data[0]] };
    expect(await check(0)).toEqual(['the first trade is 2024-11-13T09:16:49.000Z, expected 2024-10-14T15:15:52.000Z']);
  });
  it('reports a source that has gone, after three tries', async () => {
    globalThis.fetch = (async (url: string) => { calls.push(String(url)); return new Response('{}', { status: 410 }); }) as typeof fetch;
    expect(await check(0)).toEqual(['the sync delivers nothing: source_unavailable (activity answered 410)',
      'the first trade is null, expected 2024-10-14T15:15:52.000Z']);
    expect(calls).toHaveLength(12);
  });
  it('one failed try is no finding', async () => {
    const answers = globalThis.fetch;
    let first = 3;
    globalThis.fetch = (async (url: string) => (first-- > 0 ? new Response('', { status: 503 }) : answers(url))) as typeof fetch;
    expect(await check(0)).toEqual([]);
  });
  it('reports a wallet without trades, and a field that is empty everywhere', () => {
    expect(findings({ status: 'no_activity' })).toEqual(['the sync delivers nothing: no_activity']);
    const m = { marketId: '0x', question: null, outcome: 'Yes', position: 'yes' as const, amountIn: 1, lastTradeAt: '' };
    expect(findings({ status: 'ok', record: { totalBets: 5, totalVolume: 1, netPnl: 1, lastTradeAt: '', markets: [m] } }))
      .toEqual(['totalBets is 5, expected at least 16000', 'question is empty for every market']);
  });
});
