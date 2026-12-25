// Enforces docs/invariants/list-paging-bounds.md: `limit`, `offset` and `page`
// from the query are in bounds before a list route uses them. Static part: every
// read of them goes through src/lib/paging.ts and every such route has a row.
// Behaviour part: each row answers 200 to values out of bounds.
//
// The database is a stub that refuses what PostgreSQL refuses behind LIMIT and
// OFFSET. The radar store is a temp file.
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { readSources, units } from './verdict-revocation.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const dir = mkdtempSync(join(tmpdir(), 'paging-'));
process.env.RADAR_STORE = join(dir, 'radar_store.json');
writeFileSync(process.env.RADAR_STORE, JSON.stringify({
  generated: new Date().toISOString(), source: 't', note: 't', counts: {}, single_operator: [], markets: {},
}));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** What the last LIMIT and OFFSET of a statement with parameters were. */
let sent: { limit: number; offset: number } | null = null;

const BIGINT_MAX = 2n ** 63n - 1n;
function bound(name: string, value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || BigInt(value) > BIGINT_MAX) {
    throw new Error(`invalid input syntax for type bigint: "${value}"`);
  }
  if (value < 0) throw new Error(`${name} must not be negative`);
  return value;
}
const statement = async (sql: string, params: unknown[] = []) => {
  const m = /LIMIT \$(\d+) OFFSET \$(\d+)/.exec(sql);
  if (m) {
    sent = { limit: bound('LIMIT', params[Number(m[1]) - 1]), offset: bound('OFFSET', params[Number(m[2]) - 1]) };
  }
  return { rows: /COUNT\(\*\)/.test(sql) ? [{ count: '0' }] : [], rowCount: 0 };
};
vi.mock('../services/db.js', () => ({
  query: statement,
  default: { query: statement, connect: async () => ({ query: statement, release: () => undefined }) },
}));

const { default: flags } = await import('../routes/flags.js');
const { default: prediction } = await import('../routes/prediction.js');
const { default: radar } = await import('../routes/radar.js');
const { spec } = await import('../openapi/spec.js');

const ROOT = join(__dirname, '..', '..');
const DOC = join(ROOT, 'docs', 'invariants', 'list-paging-bounds.md');

const rows = readFileSync(DOC, 'utf8').split('\n').filter((l) => l.startsWith('| src/')).map((l) => {
  const [file, route, path, params] = l.split('|').slice(1, -1).map((s) => s.trim());
  return { file, route, path, params: params.split(',').map((p) => p.trim()).sort() };
});

// ---------------------------------------------------------------- the scan

const READER: Record<string, string> = { limit: 'pageLimit', offset: 'pageOffset', page: 'pageNumber' };

/** Every read of the three parameters: who reads which, and whether through its function. */
function reads(sources: Map<string, string>) {
  return [...sources].flatMap(([file, src]) => {
    const all = units(file, src);
    // Code in front of the first route or function belongs to nobody, but is searched too.
    const total = [...src.matchAll(/\bquer(?:y|ies)\(\s*(['"`])(?:limit|offset|page)\1/g)].length;
    const found = all.flatMap((u) => [...u.body.matchAll(/(\w+\(\s*)?(?:\w+\.)*quer(y|ies)\(\s*(['"`])(limit|offset|page)\3\s*\)?/g)]
      .map((m) => ({ file, name: u.name, param: m[4], checked: m[2] === 'y' && m[1]?.replace(/\(\s*$/, '') === READER[m[4]] })));
    return found.length === total ? found : [...found, { file, name: '(top level)', param: '?', checked: false }];
  });
}

/** Reads of the query that hide the name of the parameter. */
function unnamed(sources: Map<string, string>): string[] {
  return [...sources].flatMap(([file, src]) => [
    ...src.matchAll(/\breq\.quer(?:y|ies)\b(?!\(\s*(['"`])[^'"`$]+\1\s*\))/g),
    ...src.matchAll(/\breq\.queries\b/g),
    ...src.matchAll(/\bsearchParams\b(?!\.(?:set|has)\()/g),
    ...src.matchAll(/\{[^{}]*\bquer(?:y|ies)\b[^{}]*\}\s*=\s*\w+\.req\b/g),
  ].map((m) => `${file}: ${m[0]}`));
}

const sources = readSources(ROOT);

describe('invariant: limit, offset and page from the query are in bounds', () => {
  it('every read goes through src/lib/paging.ts', () => {
    const found = reads(sources);
    expect(found.length).toBeGreaterThan(0);
    expect(found.filter((r) => !r.checked).map((r) => `${r.file} ${r.name} ${r.param}`)).toEqual([]);
  });

  it('no source reads the query without naming the parameter', () => {
    expect(unnamed(sources)).toEqual([]);
  });

  it('every route that reads one of them has a row, and every row has a route', () => {
    const byRoute = new Map<string, Set<string>>();
    for (const r of reads(sources)) {
      const key = `${r.file} ${r.name}`;
      byRoute.set(key, (byRoute.get(key) ?? new Set()).add(r.param));
    }
    expect([...byRoute].map(([key, params]) => `${key} ${[...params].sort()}`).sort())
      .toEqual(rows.map((r) => `${r.file} ${r.route} ${r.params}`).sort());
  });

  it('the OpenAPI document names the bounds', () => {
    const bounds: Record<string, object> = {
      limit: { type: 'integer', default: 20, minimum: 1, maximum: 100 },
      offset: { type: 'integer', default: 0, minimum: 0 },
      page: { type: 'integer', default: 1, minimum: 1 },
    };
    for (const r of rows) {
      const documented = ((spec.paths as any)[r.path]?.get?.parameters ?? []) as any[];
      for (const p of r.params) {
        expect(documented.find((d) => d.name === p && d.in === 'query')?.schema, `${r.path} ${p}`).toEqual(bounds[p]);
      }
    }
  });
});

// ------------------------------------------------------------- the behaviour

type Applied = { limit?: number; offset?: number; page?: number };

/** Per row: the request, and the values the route applied. */
const RUN: Record<string, (qs: string) => Promise<{ status: number; applied: () => Promise<Applied> }>> = {
  'src/routes/flags.ts GET /api/flags': async (qs) => {
    const res = await flags.request(`/api/flags${qs}`);
    return { status: res.status, applied: async () => {
      const { pagination } = (await res.json()) as any;
      expect(sent).toEqual({ limit: pagination.limit, offset: (pagination.page - 1) * pagination.limit });
      return { limit: pagination.limit, page: pagination.page };
    } };
  },
  'src/routes/prediction.ts GET /leaderboard': async (qs) => {
    const res = await prediction.request(`/leaderboard${qs}`);
    return { status: res.status, applied: async () => sent! };
  },
  'src/routes/radar.ts GET /clusters': async (qs) => {
    const res = await radar.request(`/clusters${qs}`);
    return { status: res.status, applied: async () => ({ limit: ((await res.json()) as any).filters.limit }) };
  },
};

const MAX = Number.MAX_SAFE_INTEGER;
const HUGE = '99999999999999999999'; // beyond the range of a bigint
const CASES: Record<string, [string, number][]> = {
  limit: [['-5', 20], ['-1', 20], ['0', 20], ['abc', 20], ['', 20], ['NaN', 20], ['1', 1], ['100', 100], ['101', 100], [HUGE, 100]],
  offset: [['-5', 0], ['-1', 0], ['0', 0], ['abc', 0], ['', 0], ['3', 3], [HUGE, MAX]],
  page: [['-5', 1], ['0', 1], ['abc', 1], ['', 1], ['1', 1], ['3', 3], [HUGE, MAX]],
};

beforeEach(() => { sent = null; });

describe('a list route answers a value out of bounds', () => {
  it('every row is run', () => {
    expect(Object.keys(RUN).sort()).toEqual(rows.map((r) => `${r.file} ${r.route}`).sort());
  });

  const cases = rows.flatMap((r) => r.params.flatMap((p) =>
    CASES[p].map(([asked, want]) => [`${r.file} ${r.route}`, p, asked, want] as const)));
  it.each(cases)('%s %s=%s', async (route, param, asked, want) => {
    const { status, applied } = await RUN[route](`?${param}=${asked}`);
    expect(status).toBe(200);
    expect((await applied())[param as keyof Applied]).toBe(want);
  });

  it('the largest page with the largest limit stays in the range of a bigint', async () => {
    const { status } = await RUN['src/routes/flags.ts GET /api/flags'](`?page=${HUGE}&limit=${HUGE}`);
    expect(status).toBe(200);
  });
});

describe('the scan itself', () => {
  const file = (body: string) => new Map([['src/routes/x.ts', `const app = new Hono();\n${body}`]]);
  const unchecked = (body: string) => reads(file(body)).filter((r) => !r.checked).map((r) => `${r.name} ${r.param}`);

  it('accepts a value that goes straight into its function', () => {
    const ok = "app.get('/x', (c) => c.json([pageLimit(c.req.query('limit')), pageNumber(c.req.query(\"page\")), pageOffset(c.req.query('offset'))]));";
    expect(reads(file(ok))).toHaveLength(3);
    expect(unchecked(ok)).toEqual([]);
  });

  it.each([
    ["app.get('/x', (c) => c.json(parseInt(c.req.query('limit') || '20')));", 'GET /x limit'],
    ["app.get('/x', (c) => { const asked = c.req.query('limit'); return c.json(asked); });", 'GET /x limit'],
    ["app.get('/x', (c) => c.json(pageLimit(c.req.query('offset'))));", 'GET /x offset'],
    ["app.get('/x', (c) => c.json(Number(c.req.query(`page`))));", 'GET /x page'],
    ["app.get('/x', (c) => c.json(c.req.queries('limit')));", 'GET /x limit'],
    ["function size(c) { return +c.req.query('limit'); }", 'size limit'],
    ["const size = c.req.query('limit');", '(top level) ?'],
  ])('reports %s', (body, want) => {
    expect(unchecked(body)).toEqual([want]);
  });

  it.each([
    "app.get('/x', (c) => { const { limit } = c.req.query(); return c.json(limit); });",
    "app.get('/x', (c) => c.json(c.req.query(name)));",
    "app.get('/x', (c) => c.json(c.req.query(`${name}`)));",
    "app.get('/x', (c) => c.json(c.req.queries('limit')));",
    "app.get('/x', (c) => c.json(new URL(c.req.url).searchParams.get('limit')));",
    "app.get('/x', (c) => { const { query } = c.req; return c.json(query(name)); });",
  ])('reports a read without a name: %s', (body) => {
    expect(unnamed(file(body))).toHaveLength(1);
  });
});
