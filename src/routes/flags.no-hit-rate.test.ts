// The flag routes show how a market settled and pass no verdict on the flag
// (ops DEFEKT-OUTCOME-TRACKER-1223). The database is a stub that answers a
// query with the columns it names, so a verdict column that is selected again
// shows up in the answer.
import { describe, expect, it, vi } from 'vitest';

const OUTCOME = {
  settlement_outcome: 'Yes', settled_at: '2026-04-11T00:28:39Z', price_at_settlement: '1.0000',
  verdict: 'CONFIRMED', price_movement_pct: '1900.00', flag_score_contribution: '1.00',
};
const query = vi.fn(async (text: string) => {
  if (/GROUP BY verdict/.test(text)) return { rows: [{ verdict: 'CONFIRMED', count: 527, avg_score: '1' }] };
  if (/AS settled FROM outcome_records/.test(text)) return { rows: [{ settled: 527 }] };
  if (/COUNT\(\*\) FROM flag_records/.test(text)) return { rows: [{ count: '1' }] };
  const named = Object.entries(OUTCOME).filter(([k]) => text.includes(`o.${k}`));
  return { rows: [{ flag_id: 'f1', ...Object.fromEntries(named) }] };
});
vi.mock('../services/db.js', () => ({
  default: { connect: async () => ({ query, release: () => {} }), query }, query,
}));

const { default: flags } = await import('./flags.js');
const get = async (path: string) => (await flags.request(path)).json() as Promise<any>;

describe('flag outcomes without a hit rate', () => {
  it('track-record gives the number of settled flags and nothing else', async () => {
    const body = await get('/api/flags/track-record');
    expect(Object.keys(body).sort()).toEqual(['computed_at', 'settled_flags']);
    expect(body.settled_flags).toBe(527);
  });

  it.each([
    ['the list', '/api/flags', (b: any) => b.flags[0]],
    ['one flag', '/api/flags/f1', (b: any) => b],
  ])('%s names the outcome and no verdict', async (_name, path, pick) => {
    const flag = pick(await get(path));
    expect(flag).toMatchObject({ settlement_outcome: 'Yes', settled_at: '2026-04-11T00:28:39Z' });
    for (const field of ['verdict', 'price_movement_pct', 'flag_score_contribution']) {
      expect(flag).not.toHaveProperty(field);
    }
  });
});
