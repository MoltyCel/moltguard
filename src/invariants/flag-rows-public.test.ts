// Invariant (docs/invariants/flag-rows-public.md): the public flag routes show
// only rows with a Polymarket market id that were not written through the open
// POST /api/flags/record.
//
// The routes run against a real PostgreSQL 16, because the condition is SQL.
// MOLTGUARD_TEST_PG as in db-role.test.ts: skipped without it on a developer's
// machine; db-role.test.ts fails in CI when it is missing.
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { sqlInFile, sqlInSource } from './sql-statements.js';

const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;
const DATABASE = 'moltguard_flag_rows_test';

const db = vi.hoisted(() => ({ pool: null as unknown as pg.Pool }));
vi.mock('../services/db.js', () => ({ default: { connect: () => db.pool.connect() } }));
vi.mock('../middleware/auth.js', async (original) => ({
  ...(await original<typeof import('../middleware/auth.js')>()),
  authMiddleware: async (_c: unknown, next: () => Promise<void>) => next(),
}));
const { default: flags } = await import('../routes/flags.js');

const READS = /\b(?:FROM|JOIN)\s+(?:flag_records|outcome_records)\b/i;
const CONDITION = "f.market_id ~ '^[1-9][0-9]{0,11}$' AND f.flag_id LIKE 'flag-%'";
const unfiltered = (all: { where: string; sql: string }[]) =>
  all.filter(({ sql }) => READS.test(sql) && !sql.includes(CONDITION)).map(({ where }) => where);

describe('the source', () => {
  const { statements } = sqlInSource();

  it('filters every statement that reads flags or outcomes', () => {
    expect(statements.filter(({ sql }) => READS.test(sql)).length).toBeGreaterThan(3);
    expect(unfiltered(statements)).toEqual([]);
  });

  it('notices a statement without the condition, and leaves writes and other tables alone', () => {
    const { statements: found } = sqlInFile('x.ts', `
      await query('SELECT * FROM flag_records');
      await query('SELECT a.x FROM agents a JOIN outcome_records o ON o.flag_id = a.x');
      await query("SELECT * FROM flag_records f WHERE ${CONDITION}");
      await query('INSERT INTO flag_records (flag_id) VALUES ($1)');
      await query('SELECT * FROM agents');`);
    expect(unfiltered(found)).toEqual(['src/x.ts:2', 'src/x.ts:3']);
  });
});

describe.skipIf(!ADMIN_URL)('the flag routes', () => {
  const SHOWN = [
    ['flag-6921905-202611201200', '6921905', 'Will it post 320-339 tweets?'],
    // "<" in a real question is no reason to hide the row.
    ['flag-5239515-202610071200', '5239515', 'Will it post <40 tweets?'],
  ];
  // Taken from the public list of 2026-12-24.
  const HIDDEN = [
    ['flag_1775224747910_test-123', 'test-123', 'Test flag'],
    ['flag_1792712735332_pentest5711-xss', 'pentest5711-xss', '<img src=x onerror=alert(1)>'],
    ['flag_1792816699424_did:moltrust:0000000', 'did:moltrust:00000000000000ff', 'pentest23563 flag'],
    ['flag_1792712734285_a,b', '{"a","b"}', 'q'],
    // The id of a real market under a question of the caller's own.
    ['flag_1792712769717_5765055', '5765055', '<img src=x onerror=alert(document.domain)>'],
    // Not on the list: each half of the condition by itself.
    ['flag-test-123-202612240000', 'test-123', 'Test flag'],
    ['flagX5765055', '5765055', 'q'],
  ];
  const get = async (path: string) => {
    const res = await flags.request(path);
    return { status: res.status, body: await res.json() as any };
  };
  const record = (market_id: unknown) => flags.request('/api/flags/record', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ market_id, market_question: 'recorded', anomaly_score: 70 }),
  });
  const ids = (body: any) => body.flags.map((f: any) => f.flag_id).sort();
  const stored = async () => (await db.pool.query('SELECT count(*)::int AS n FROM flag_records')).rows[0].n;

  beforeAll(async () => {
    const server = new pg.Client({ connectionString: ADMIN_URL });
    await server.connect();
    await server.query(`DROP DATABASE IF EXISTS ${DATABASE}`);
    await server.query(`CREATE DATABASE ${DATABASE}`);
    await server.end();
    const url = new URL(ADMIN_URL!);
    url.pathname = `/${DATABASE}`;
    db.pool = new pg.Pool({ connectionString: url.href });

    const schema = readFileSync(join(import.meta.dirname, 'fixtures', 'shared-schema.sql'), 'utf8');
    for (const table of ['flag_records', 'outcome_records']) {
      await db.pool.query(schema.match(new RegExp(`CREATE TABLE ${table} \\([\\s\\S]*?\\n\\);`))![0]);
    }
    for (const row of [...SHOWN, ...HIDDEN]) {
      await db.pool.query(
        'INSERT INTO flag_records (flag_id, market_id, market_question, anomaly_score) VALUES ($1, $2, $3, 1)', row);
      await db.pool.query('INSERT INTO outcome_records (flag_id, settled_at) VALUES ($1, now())', [row[0]]);
    }
  }, 60_000);
  afterAll(() => db.pool?.end());

  it.each(['/api/flags', '/api/flags?status=pending'])('%s lists and counts only market flags', async (path) => {
    const { body } = await get(path);
    expect(ids(body)).toEqual(SHOWN.map(([id]) => id).sort());
    expect(body.pagination.total).toBe(SHOWN.length);
  });

  it('answers 404 for a hidden row, and the row for a shown one', async () => {
    for (const [id] of HIDDEN) {
      expect((await get(`/api/flags/${encodeURIComponent(id)}`)).status, id).toBe(404);
    }
    for (const [id, market_id] of SHOWN) {
      expect((await get(`/api/flags/${id}`)).body).toMatchObject({ flag_id: id, market_id });
    }
  });

  it('counts only the outcomes of market flags', async () => {
    expect((await get('/api/flags/track-record')).body.settled_flags).toBe(SHOWN.length);
  });

  it('records no flag that would stay hidden', async () => {
    const before = await stored();
    for (const id of ['test-123', '{{7*7}}', '05765055', '5765055\n', { $ne: null }, ['5765055'], 1.5, true]) {
      const res = await record(id);
      expect(res.status, JSON.stringify(id)).toBe(400);
      expect(await res.json()).toMatchObject({ error: 'invalid_market_id' });
    }
    expect(await stored()).toBe(before);

    for (const id of ['6921906', 6921907]) {
      const { flag_id } = await (await record(id)).json() as { flag_id: string };
      expect(ids((await get('/api/flags')).body)).toContain(flag_id);
    }
  });
});
