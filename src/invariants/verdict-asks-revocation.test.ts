// Enforces docs/invariants/verdict-asks-revocation.md with the check in
// verdict-revocation.ts: every route says whether it judges somebody, and every
// one that does asks for the revocation before it answers. The second half
// breaks the rule on purpose, in a copy of the real sources, and expects the
// check to name the route.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  DOC, findings, missingLookup, readSources, readTables, stripComments, unreadRoutes, units,
} from './verdict-revocation.js';

const ROOT = join(__dirname, '..', '..');
const sources = readSources(ROOT);
const doc = readFileSync(join(ROOT, DOC), 'utf8');
const tables = readTables(doc);

describe('invariant: whoever judges somebody asks for the revocation', () => {
  it('holds for every route and every call', () => {
    expect(findings(sources, tables)).toEqual([]);
  });

  it('sees the whole service', () => {
    const routes = [...sources].flatMap(([file, src]) => units(file, src)).filter((u) => u.route);
    // Counted another way: each registration on a name that holds a router.
    const registered = [...sources.values()].flatMap((src) => (/\bnew Hono\b/.test(src)
      ? [...src.matchAll(/^\s*(?:app|routes|prediction|vcPredictionRoute)\.(?:get|post|put|patch|delete|all)\(/gm)] : []));
    expect(routes.length).toBe(registered.length);
    expect(routes.length).toBeGreaterThan(80);
    expect(tables.judging.length).toBeGreaterThan(10);
  });
});

/** The findings that appear when `edit` changes one file, and `rows` the document. */
function after(file: string, edit: (src: string) => string, rows: (d: string) => string = (d) => d): string[] {
  const before = sources.get(file) ?? '';
  const changed = edit(before);
  expect(changed, `${file}: the edit applies`).not.toBe(before);
  const known = findings(sources, tables);
  return findings(new Map(sources).set(file, changed), readTables(rows(doc))).filter((f) => !known.includes(f));
}

const SKILL = 'src/routes/skill.ts';
const NEW = 'src/routes/x.ts';
const newRoute = (body: string) => () => `import { getVCByHash } from '../services/skill.js';
import { revocationOf } from '../services/revocation.js';
const app = new Hono();
app.get('/x/verify/:id', async (c) => {
${body}
});`;
const READS = `const vc = await getVCByHash(c.req.param('id'));`;
const ASKS = `const gone = await revocationOf(vc.credentialSubject.id);`;
const judging = (rule = 'asks', via = 'revocationOf(') => (d: string) => d
  .replace(/(## Routes that judge\n[\s\S]*?\|---\|---\|---\|---\|---\|\n)/, `$1| ${NEW} | GET /x/verify/:id | ${rule} | ${via} | a reason that is long enough |\n`)
  .replace(/(## Calls\n[\s\S]*?\|---\|---\|---\|---\|---\|---\|\n)/, `$1| ${NEW} | GET /x/verify/:id | getVCByHash( | ${rule} | ${via} | a reason that is long enough |\n`);

describe('the check names a route that does not ask', () => {
  it('GET /skill/verify/:skillHash without its lookup', () => {
    const found = after(SKILL, (s) => s.replace('await revocationOf(vc.credentialSubject.id)', 'null'));
    expect(found).toContain(`${SKILL} GET /skill/verify/:skillHash: judges and does not ask revocationOf() before it answers`);
  });

  it('a route whose service function has lost the lookup', () => {
    const file = 'src/services/envelope-lookup.ts';
    const found = after(file, (s) => s.replace('if (await didRevoked(did))', 'if (false)'));
    expect(found).toContain('src/routes/aae.ts GET /envelope: judges and does not ask didRevoked() before it answers');
  });

  it('a new route that nobody listed', () => {
    const found = after(NEW, newRoute(`return c.json({ ok: true });`));
    expect(found).toEqual([`${NEW} GET /x/verify/:id: route without a row, say whether it judges somebody`]);
  });

  it('a new route that is listed and does not ask, asks too late, or asks', () => {
    const run = (body: string) => after(NEW, newRoute(body), judging());
    expect(run(`${READS}\nreturn c.json({ verified: true });`)).toHaveLength(2);
    expect(run(`${READS}\nreturn c.json({ verified: true });\n${ASKS}`)).toHaveLength(2);
    expect(run(`${READS}\n${ASKS}\nreturn c.json({ verified: !gone });`)).toEqual([]);
  });

  it('a new route listed as judging nobody that answers with a verdict', () => {
    const other = (d: string) => d.replace(/(## Routes that judge nobody\n[\s\S]*?\|---\|---\|---\|\n)/,
      `$1| ${NEW} | GET /x/verify/:id | a reason that is long enough |\n`);
    const run = (body: string) => after(NEW, newRoute(body), other);
    expect(run(`return c.json({ verified: true });`)).toHaveLength(1);
    expect(run(`return c.json({ count: 1 });`)).toEqual([]);
  });

  it('a new read of a statement table without a row', () => {
    const found = after('src/services/revocation.ts',
      (s) => `${s}\nexport async function peek(h: string) { return query('SELECT credential FROM skill_credentials WHERE id = $1', [h]); }`);
    expect(found).toEqual(['src/services/revocation.ts peek FROM skill_credentials: reads a statement and has no row under Calls']);
  });

  it('a registry route whose function no longer asks moltrust-api', () => {
    const found = after('src/services/moltrust.ts', (s) => s.replaceAll('/identity/verify/', '/identity/name/'));
    expect(found.filter((f) => f.includes('resolveByAgentId( asks no moltrust-api route'))).toHaveLength(4);
  });

  it('a disabled route switched on again', () => {
    const found = after('src/routes/travel.ts', (s) => s.replace('if (OFF) return disabled(', 'if (false) return disabled('));
    expect(found).toContain('src/routes/travel.ts POST /travel/verify: has lost its OFF switch');
  });

  it('a lookup that does not read the revocation', () => {
    const found = after('src/services/revocation.ts', (s) => s.replaceAll('revoked_at', 'created_at'));
    expect(found).toEqual(['revocationOf() does not read revoked_at from agents, or exists 1 times']);
  });
});

describe('the scan itself', () => {
  it('reads code behind a slash and star that open no comment', () => {
    const src = `// everything under /guard/*.\napp.use('/internal/*', x);\nconst url = 'https://a.example/*';\ncall();\n/* gone(); */\n// gone();`;
    expect(stripComments(src)).toContain('call();');
    expect(stripComments(src)).toContain(`'https://a.example/*'`);
    expect(stripComments(src)).not.toContain('gone()');
  });

  it('takes no quote inside a regular expression for a string', () => {
    const src = "const fence = /```[a-z]*/g;\n// await revocationOf(did);\nconst t = `x`;\nconst q = a / b; // gone();";
    expect(stripComments(src)).toBe('const fence = /```[a-z]*/g;\n\nconst t = `x`;\nconst q = a / b; ');
  });

  it('leaves no line comment in the sources', () => {
    const left = [...sources].flatMap(([file, src]) => src.split('\n')
      .filter((l) => /^\s*\/\/ /.test(l)).map((l) => `${file}: ${l.trim()}`));
    expect(left).toEqual([]);
  });

  it('reports a route whose path it cannot read', () => {
    expect(unreadRoutes(NEW, `const app = new Hono();\napp.get('/a', h);`)).toEqual([]);
    expect(unreadRoutes(NEW, `const app = new Hono();\napp.get(PATH, h);`)).toHaveLength(1);
    expect(unreadRoutes(NEW, `const app = new Hono();\napp.on('GET', '/a', h);`)).toHaveLength(1);
    expect(unreadRoutes(NEW, `export default new Hono().get('/a', h);`)).toHaveLength(1);
  });

  it('takes the lookup only between the call and the last answer', () => {
    const ask = 'await revocationOf(did);';
    expect(missingLookup(`f(); ${ask} return x`, 'revocationOf', 'f(')).toBeNull();
    expect(missingLookup(`${ask} f(); return x`, 'revocationOf', 'f(')).not.toBeNull();
    expect(missingLookup(`f(); return x; ${ask}`, 'revocationOf', 'f(')).not.toBeNull();
    expect(missingLookup(`f(); revocationOf(did); return x`, 'revocationOf', 'f(')).not.toBeNull();
  });
});
