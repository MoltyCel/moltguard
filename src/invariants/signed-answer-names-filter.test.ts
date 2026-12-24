// Enforces docs/invariants/signed-answer-names-filter.md: a GET answer that is
// signed and depends on the query says in the signed payload which filter
// produced it. Static part: every handler that reads the query and signs has a
// row. Behaviour part: the signed filter of each row follows the request.
//
// Real Ed25519 signatures with a throwaway key; the radar store is a temp file.
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const market = (n: number, over: object = {}) => ({
  conditionId: '0x' + String(n).repeat(64), question: `market ${n}`, slug: `m-${n}`, endDate: '2999-01-01',
  identifiedWallets: 5 + n, distinctOperators: 1, concentration: 1, dominantOperator: 'op', dominantWallets: 5 + n,
  netDirection: 'YES', netSize: 100 - n, currentValueUsd: n === 2 ? 900 : 10 * n, flag: 'SINGLE_OPERATOR', operators: [], ...over,
});
const GENERATED = new Date().toISOString(); // old data is refused: radar-data-fresh.md
const dir = mkdtempSync(join(tmpdir(), 'radar-'));
const STORE = join(dir, 'radar_store.json');
writeFileSync(STORE, JSON.stringify({
  generated: GENERATED, source: 't', note: 't', counts: { markets: 4, single_operator: 4 }, single_operator: [],
  markets: { a: market(1), b: market(2), c: market(3), d: market(4, { endDate: '2020-01-01' }) },
}));
process.env.RADAR_STORE = STORE;
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const { default: radar } = await import('../routes/radar.js');
const { verifyJWS } = await import('../services/credential.js');

const ROOT = join(__dirname, '..', '..');
const DOC = join(ROOT, 'docs', 'invariants', 'signed-answer-names-filter.md');

type Row = { file: string; route: string; params: string[]; field: string };
const rows: Row[] = readFileSync(DOC, 'utf8')
  .split('\n')
  .filter((l) => l.startsWith('| src/'))
  .map((l) => {
    const [file, route, params, field] = l.split('|').slice(1, -1).map((s) => s.trim());
    return { file, route, params: params.split(',').map((p) => p.trim()).sort(), field };
  });

// ---------------------------------------------------------------- the scan

function sourceFiles(d: string): string[] {
  return readdirSync(d).flatMap((name) => {
    const p = join(d, name);
    if (statSync(p).isDirectory()) return sourceFiles(p);
    return p.endsWith('.ts') && !p.endsWith('.test.ts') && !p.endsWith('.d.ts') ? [p] : [];
  });
}

/** Code only, so a mention in a comment does not count. */
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
}

type Unit = { name: string; body: string };

/** The route handlers and named functions of a file, each up to the next one. */
function units(src: string): Unit[] {
  const start = /\b\w+\.(?:get|post|put|patch|delete)\(\s*(['"`])(\/[^'"`]*)\1|\bfunction\s+(\w+)\s*[(<]/g;
  const found = [...src.matchAll(start)];
  return found.map((m, i) => ({
    name: m[2] ?? m[3],
    // From behind the name, so that a definition is not taken for a call.
    body: src.slice(m.index! + m[0].length, found[i + 1]?.index ?? src.length),
  }));
}

const calls = (body: string, fn: string) => new RegExp(`\\b${fn}\\(`).test(body);

/** createJWS and every named function that reaches it. */
function signers(all: Unit[]): string[] {
  const known = new Set(['createJWS']);
  for (let before = 0; before !== known.size;) {
    before = known.size;
    for (const u of all) {
      if (!u.name.startsWith('/') && [...known].some((k) => calls(u.body, k))) known.add(u.name);
    }
  }
  return [...known];
}

/** The query parameters a body reads; `*` when it takes the query in a way the scan cannot name. */
function queryParams(body: string): string[] {
  const named = [...body.matchAll(/\breq\.query\(\s*(['"])([^'"]+)\1\s*\)/g)].map((m) => m[2]);
  const reads = [...body.matchAll(/\breq\.quer(?:y|ies)\b|\bsearchParams\b/g)].length;
  return [...new Set(reads > named.length ? [...named, '*'] : named)].sort();
}

function sites(files: Map<string, string>): string[] {
  const sign = signers([...files.values()].flatMap(units));
  return [...files].flatMap(([file, src]) => units(src)
    .filter((u) => u.name.startsWith('/') && sign.some((s) => calls(u.body, s)) && queryParams(u.body).length > 0)
    .map((u) => `${file} ${u.name} ${queryParams(u.body).join(',')}`)).sort();
}

const sources = new Map(
  sourceFiles(join(ROOT, 'src')).map((p) => [relative(ROOT, p).split('\\').join('/'), stripComments(readFileSync(p, 'utf8'))]),
);

describe('invariant: a signed answer names the filter that produced it', () => {
  it('every handler that reads the query and signs has a row with its parameters', () => {
    expect(rows.length).toBeGreaterThan(0);
    expect(sites(sources)).toEqual(rows.map((r) => `${r.file} ${r.route} ${r.params.join(',')}`).sort());
  });

  it('the behaviour below covers every row', () => {
    expect(rows.map((r) => `${r.file} ${r.route} ${r.field}`)).toEqual(['src/routes/radar.ts /clusters filters']);
  });

  it('the signed field carries every parameter of the row', async () => {
    const { signed } = await clusters('');
    expect(Object.keys(signed.filters ?? {})).toEqual(expect.arrayContaining(rows[0].params));
  });
});

// ------------------------------------------------------------- the behaviour

async function clusters(qs: string) {
  const res = await radar.request(`/clusters${qs}`);
  expect(res.status).toBe(200);
  const body = (await res.json()) as any;
  const { valid, payload } = verifyJWS(body.signature.value);
  expect(valid).toBe(true);
  return { body, signed: payload };
}

const DEFAULTS = { limit: 20, min_wallets: 5, sort: 'wallets', open_only: true };

describe('GET /radar/clusters signs the filter with the result', () => {
  it('an empty list caused by the filter says so in the signed payload', async () => {
    const { signed } = await clusters('?min_wallets=999999');
    expect(signed).toMatchObject({ count: 0, markets: [], filters: { ...DEFAULTS, min_wallets: 999999 } });
  });

  it('without parameters the defaults are signed', async () => {
    const { signed } = await clusters('');
    expect(signed).toMatchObject({ count: 3, filters: DEFAULTS });
  });

  it.each([
    ['?limit=1', { limit: 1 }, 1],
    ['?sort=value', { sort: 'value' }, 3],
    ['?sort=net', { sort: 'net' }, 3],
    ['?open_only=false', { open_only: false }, 4],
    ['?limit=2&min_wallets=7&sort=value&open_only=false', { limit: 2, min_wallets: 7, sort: 'value', open_only: false }, 2],
  ])('%s: the signed filter follows the request', async (qs, changed, count) => {
    const { signed } = await clusters(qs);
    expect(signed).toMatchObject({ count, filters: { ...DEFAULTS, ...changed } });
  });

  it.each([
    ['?limit=5000', { limit: 100 }],
    ['?limit=abc&min_wallets=abc', {}],
    ['?min_wallets=0', {}],
    ['?sort=did:web:attacker.example', {}],
    ['?sort=constructor', {}],
  ])('%s: signed is the value that was applied, not the text of the caller', async (qs, changed) => {
    const { signed } = await clusters(qs);
    expect(signed).toMatchObject({ filters: { ...DEFAULTS, ...changed } });
    expect(JSON.stringify(signed)).not.toMatch(/attacker|constructor|abc/);
  });

  // ops FIX-RADAR-LIMIT-1223: slice(0, -1) drops the last market instead of limiting the list.
  it.each([
    ['-1', 20, 4],
    ['-5', 20, 4],
    ['-5000', 20, 4],
    ['0', 20, 4],
    ['0.5', 20, 4],
    ['', 20, 4],
    ['1', 1, 1],
    ['100', 100, 4],
    ['101', 100, 4],
  ])('limit=%s: applied and signed is %i', async (asked, limit, count) => {
    const { signed } = await clusters(`?open_only=false&limit=${asked}`);
    expect(signed.filters.limit).toBe(limit);
    expect(signed.count).toBe(count);
    expect(signed.markets).toHaveLength(count);
  });

  it('the day behind open_only is signed, and only when it was applied', async () => {
    const day = () => new Date().toISOString().slice(0, 10);
    const before = day();
    const { signed } = await clusters('');
    expect([before, day()]).toContain(signed.filters?.open_on);
    expect((await clusters('?open_only=false')).signed.filters).toHaveProperty('open_on', null);
  });

  it('the plain body shows the same filter as the signed payload', async () => {
    const { body, signed } = await clusters('?min_wallets=8&limit=1');
    expect(signed.filters).toBeDefined();
    expect(body.filters).toEqual(signed.filters);
  });

  it('the fields signed before are still there', async () => {
    const { signed } = await clusters('?sort=value');
    expect(signed.generated).toBe(GENERATED);
    expect(signed.markets.map((m: any) => m.question)).toEqual(['market 2', 'market 3', 'market 1']);
  });
});

describe('the scan itself', () => {
  const file = (src: string) => new Map([['src/routes/x.ts', src]]);

  it('reports a new handler that signs a filtered answer, also through a helper', () => {
    const direct = `app.get('/x', async (c) => { const m = c.req.query('min'); return c.json(await createJWS({ m })); });`;
    const helper = `async function seal(p) { return createJWS(p); }\nasync function outer(p) { return seal(p); }\n`
      + `app.get('/y', async (c) => { const m = c.req.query("since"); return c.json(await outer({})); });`;
    expect(sites(file(direct))).toEqual(['src/routes/x.ts /x min']);
    expect(sites(file(helper))).toEqual(['src/routes/x.ts /y since']);
  });

  it('reports a handler behind a string that holds a slash and a star', () => {
    const handler = `app.get('/x', async (c) => { const m = c.req.query('min'); return c.json(await createJWS({ m })); });`;
    const scan = (src: string) => sites(file(stripComments(src)));
    expect(scan(`const accept = '*/*';\n${handler}\n/** The next route. */`)).toEqual(['src/routes/x.ts /x min']);
    expect(scan(`const accept = '*/*';\n// ${handler}\n/* ${handler} */`)).toEqual([]);
  });

  it('reports a parameter it cannot name', () => {
    const src = `app.get('/x', async (c) => { const { min } = c.req.query(); return c.json(await createJWS({ min })); });`;
    expect(sites(file(src))).toEqual(['src/routes/x.ts /x *']);
  });

  it('stays silent on a handler that reads the query without signing, or signs without reading it', () => {
    const src = `app.get('/a', async (c) => c.json({ p: c.req.query('page') }));\n`
      + `app.post('/b', async (c) => c.json(await createJWS(await c.req.json())));`;
    expect(sites(file(src))).toEqual([]);
  });
});
