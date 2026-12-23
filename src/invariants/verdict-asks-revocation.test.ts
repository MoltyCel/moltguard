// Enforces docs/invariants/verdict-asks-revocation.md: every place that checks
// the signature of a credential or reads an issued one has a row in its table,
// and every `asks` site asks the registry before it answers.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '..', '..');
const DOC = join(ROOT, 'docs', 'invariants', 'verdict-asks-revocation.md');
const CALLS = ['verifyJWS(', 'getVCByHash(', 'getVCsByAuthor('];

type Row = { file: string; where: string; call: string; rule: string; via: string; reason: string };

const rows: Row[] = readFileSync(DOC, 'utf8')
  .split('\n')
  .filter((l) => l.startsWith('| src/'))
  .map((l) => {
    const [file, where, call, rule, via, reason] = l.split('|').slice(1, -1).map((s) => s.trim());
    return { file, where, call, rule, via, reason };
  });

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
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

function callSites(file: string, src: string): string[] {
  return units(src).flatMap((u) => CALLS.filter((c) => u.body.includes(c)).map((c) => `${file} ${u.name} ${c}`));
}

/** Null when the handler asks between the call and its last answer. */
function missingLookup(body: string, call: string, lookup: string): string | null {
  const at = body.indexOf(call);
  const ask = body.indexOf(`await ${lookup}`, at);
  if (ask < 0) return `no await ${lookup} after ${call}`;
  return ask < body.lastIndexOf('return ') ? null : `await ${lookup} comes after the last answer`;
}

const sources = new Map(
  sourceFiles(join(ROOT, 'src')).map((p) => [relative(ROOT, p).split('\\').join('/'), stripComments(readFileSync(p, 'utf8'))]),
);
const unit = (file: string, name: string) => units(sources.get(file) ?? '').find((u) => u.name === name);

describe('invariant: a verdict on a credential asks for the revocation of its subject', () => {
  it('every rule is known and every row has a reason', () => {
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) {
      expect(['asks', 'disabled', 'exempt'], `${r.file} ${r.where}`).toContain(r.rule);
      expect(r.reason.length, `${r.file} ${r.where}: reason`).toBeGreaterThan(10);
    }
  });

  it('every call site has a row, and every row has a call site', () => {
    const found = [...sources].flatMap(([file, src]) => callSites(file, src));
    expect(found.sort()).toEqual(rows.map((r) => `${r.file} ${r.where} ${r.call}`).sort());
  });

  for (const r of rows.filter((x) => x.rule === 'asks')) {
    it(`${r.file} ${r.where}: asks ${r.via} before it answers`, () => {
      const own = unit(r.file, r.where)!;
      // envelope-lookup.ts reads in one function and answers in another.
      const answers = r.where === 'findSkillCredential' ? unit(r.file, 'lookupEnvelope')! : own;
      const call = answers === own ? r.call : 'await find(';
      expect(missingLookup(answers.body, call, r.via)).toBeNull();
    });
  }

  for (const r of rows.filter((x) => x.rule === 'disabled')) {
    it(`${r.via}: the OFF switch guards the route that calls ${r.where}`, () => {
      const callers = units(sources.get(r.via) ?? '').filter((u) => u.body.includes(`${r.where}(`));
      expect(callers.length).toBeGreaterThan(0);
      for (const u of callers) expect(u.body, u.name).toMatch(/^[^;]*\{\s*if \(OFF\) return disabled\(/);
    });
  }
});

describe('the scan itself', () => {
  const route = (body: string) => `app.get('/x/verify/:id', async (c) => {\n${body}\n});`;

  it('reports a new route that judges a credential', () => {
    const src = route(`const r = verifyJWS(jws);\nreturn c.json({ valid: r.valid });`);
    expect(callSites('src/routes/x.ts', src)).toEqual(['src/routes/x.ts /x/verify/:id verifyJWS(']);
  });

  it('refuses a verdict without the lookup, or with the lookup after it', () => {
    const none = route(`const r = verifyJWS(jws);\nreturn c.json({ valid: r.valid });`);
    const late = route(`const r = verifyJWS(jws);\nreturn c.json({ valid: r.valid });\nawait revocationOf(r.payload.sub);`);
    for (const src of [none, late]) expect(missingLookup(units(src)[0].body, 'verifyJWS(', 'revocationOf(')).not.toBeNull();
  });

  it('accepts the lookup between the check and the answer', () => {
    const src = route(`const r = verifyJWS(jws);\nconst gone = await revocationOf(r.payload.sub);\nreturn c.json({ valid: r.valid && !gone });`);
    expect(missingLookup(units(src)[0].body, 'verifyJWS(', 'revocationOf(')).toBeNull();
  });
});
