// Invariant (docs/invariants/prediction-event-fields.md): GET
// /prediction/wallet/:address names no event field that the sync never fills.
//
// Runs the sync and the read against a small table that keeps what the INSERT
// names. Polymarket is stubbed with answers recorded on 2026-12-23, cut to one
// trade. Every value the sync understands is set in it, so a field that comes
// back empty has no source.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

const recorded = (name: string) =>
  JSON.parse(readFileSync(join(import.meta.dirname, '..', 'services', 'fixtures', 'polymarket', name), 'utf8'));
const ACTIVITY = recorded('v2-activity.json');
const TRADE = ACTIVITY.data[0];
const ADDRESS: string = TRADE.proxy_wallet;

// The columns of the table (moltrust-api app/migrations/005_prediction_wallets.sql).
const EVENT_COLUMNS = ['id', 'wallet_address', 'market_id', 'market_question', 'platform', 'outcome',
  'amount_in', 'amount_out', 'position', 'event_timestamp', 'created_at'];
type Row = Record<string, unknown>;
const inserted: Row[] = [];
const wallet: Row = {
  address: ADDRESS, platform: 'polymarket', linked_did: null, total_bets: 1, total_volume: 10, net_pnl: 0,
  prediction_score: 20, score_breakdown: {}, last_synced: '2026-12-01T10:00:00Z', created_at: '2026-12-01T10:00:00Z',
};

vi.mock('../services/db.js', () => ({
  query: vi.fn(async (sql: string, params: unknown[] = []) => {
    const insert = /INSERT INTO prediction_market_events\s*\(([^)]*)\)\s*SELECT ([\s\S]*?)\s+FROM input/.exec(sql);
    if (insert) {
      // `$n` is a parameter, `i.name` a column of `AS t(...)`, one array each from $3 on.
      const arrays = /AS t\(([^)]*)\)/.exec(sql)![1].split(',').map((n) => n.trim());
      const values = insert[2].split(',').map((v) => v.trim()).map((v) => (v.startsWith('$')
        ? params[Number(v.slice(1)) - 1]
        : (params[arrays.indexOf(v.slice(2)) + 2] as unknown[])[0]));
      inserted.push(Object.fromEntries(insert[1].split(',').map((c, i) => [c.trim(), values[i]])));
      return { rows: [], rowCount: 1 };
    }
    const select = /SELECT ([\s\S]*?) FROM prediction_market_events/.exec(sql);
    if (select) {
      const names = select[1].trim() === '*' ? EVENT_COLUMNS : select[1].split(',').map((c) => c.trim());
      return { rows: inserted.map((r) => Object.fromEntries(names.map((c) => [c, r[c] ?? null]))), rowCount: inserted.length };
    }
    if (sql.includes('prediction_wallets')) return { rows: [wallet], rowCount: 1 };
    throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
  }),
}));

const { default: prediction } = await import('../routes/prediction.js');

const realFetch = globalThis.fetch;
let events: Row[] = [];
beforeAll(async () => {
  globalThis.fetch = (async (url: string) => {
    const { pathname } = new URL(String(url));
    if (pathname === '/v2/activity') return Response.json({ ...ACTIVITY, data: [TRADE] });
    return Response.json(recorded(`${pathname.slice(1).replace('/', '-')}.json`));
  }) as typeof fetch;
  const linked = await prediction.request('/wallet-link', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address: ADDRESS }),
  });
  expect(((await linked.json()) as any).synced).toBe(true);
  events = ((await (await prediction.request(`/wallet/${ADDRESS}`)).json()) as any).recentEvents;
});
afterAll(() => { globalThis.fetch = realFetch; });

const empty = (row: Row) => Object.keys(row).filter((k) => row[k] === null || row[k] === undefined || row[k] === '');

/** `name: undefined` in an object literal, as `line name`. A condition with undefined on one side is no hit. */
function fixedUndefined(text: string): string[] {
  const src = ts.createSourceFile('x.ts', text, ts.ScriptTarget.ES2022, true);
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isPropertyAssignment(n)) {
      let value = n.initializer;
      while (ts.isAsExpression(value) || ts.isParenthesizedExpression(value)) value = value.expression;
      if (ts.isVoidExpression(value) || (ts.isIdentifier(value) && value.text === 'undefined')) {
        out.push(`${src.getLineAndCharacterOfPosition(n.getStart()).line + 1} ${n.name.getText()}`);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(src);
  return out;
}

describe('GET /prediction/wallet/:address names no event field the sync never fills', () => {
  it('every field of an event has a value after the sync of a complete trade', () => {
    expect(events).toHaveLength(1);
    expect(empty(events[0])).toEqual([]);
  });

  it('the values are those of the trade', () => {
    expect(events[0]).toEqual({ marketId: TRADE.condition_id, question: TRADE.title, outcome: TRADE.outcome,
      position: 'no', amountIn: TRADE.usdc_size, timestamp: new Date(TRADE.timestamp * 1000).toISOString() });
  });

  it('every column the sync writes gets a value', () => {
    expect(inserted).toHaveLength(1);
    expect(empty(inserted[0])).toEqual([]);
  });
});

describe('no field is set to a fixed undefined', () => {
  it.each(['f({ outcome: undefined });', 'const e = { outcome: undefined as string | undefined };', 'f({ outcome: void 0 });'])(
    'finds: %s', (code) => { expect(fixedUndefined(code)).toEqual(['1 outcome']); });
  it.each(['f({ amount: a ? parseFloat(a) : undefined });', 'const outcome = undefined;', 'f({ outcome: t.outcome });'])(
    'stays silent: %s', (code) => { expect(fixedUndefined(code)).toEqual([]); });

  it('src/ has none', () => {
    const root = join(import.meta.dirname, '..');
    const files = (readdirSync(root, { recursive: true }) as string[]).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
    expect(files.length).toBeGreaterThan(80); // the scan must not pass by finding nothing
    expect(files.flatMap((f) => fixedUndefined(readFileSync(join(root, f), 'utf8')).map((hit) => `${f}:${hit}`))).toEqual([]);
  });
});
