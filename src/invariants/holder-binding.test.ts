// Enforces docs/invariants/holder-binding-before-signing.md: every file that
// calls createJWS( has a row in its table, and every `binding` route calls
// requireHolderBinding( before its signing call.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '..', '..');
const DOC = join(ROOT, 'docs', 'invariants', 'holder-binding-before-signing.md');

type Row = { signer: string; route: string; call: string; rule: string; reason: string };

function tableRows(): Row[] {
  const rows: Row[] = [];
  for (const line of readFileSync(DOC, 'utf8').split('\n')) {
    if (!line.startsWith('| src/')) continue;
    const [signer, route, call, rule, reason] = line.split('|').slice(1, 6).map((s) => s.trim());
    rows.push({ signer, route, call, rule, reason });
  }
  return rows;
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...sourceFiles(p));
    else if (p.endsWith('.ts') && !p.endsWith('.test.ts') && !p.endsWith('.d.ts')) out.push(p);
  }
  return out;
}

/** Code only: line comments and block comments removed, so a mention in prose does not count. */
function code(path: string): string {
  return readFileSync(join(ROOT, path), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
}

const rows = tableRows();

describe('invariant: holder binding before signing', () => {
  it('the table has rows and every rule is known', () => {
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) {
      expect(['binding', 'exempt', 'disabled'], r.signer).toContain(r.rule);
      expect(r.reason.length, `${r.signer}: reason`).toBeGreaterThan(10);
    }
  });

  it('every file that calls createJWS( has a row, and every row still calls it', () => {
    const callers = sourceFiles(join(ROOT, 'src'))
      .map((p) => relative(ROOT, p).split('\\').join('/'))
      .filter((p) => /(^|[^.\w])createJWS\(/.test(code(p).replace(/export async function createJWS\(/, '')));
    expect(callers.sort()).toEqual(rows.map((r) => r.signer).sort());
  });

  for (const r of rows.filter((x) => x.rule === 'binding')) {
    it(`${r.route}: requireHolderBinding( before ${r.call} in the same handler`, () => {
      const src = code(r.route);
      const sign = src.lastIndexOf(r.call);
      expect(sign, `${r.call} not found in ${r.route}`).toBeGreaterThan(-1);
      // The handler starts at the last route registration before the signing call.
      const handler = Math.max(...['.post(', '.get(', '.put(', '.patch(', '.delete('].map((m) => src.lastIndexOf(m, sign)));
      expect(handler, `no route registration before ${r.call} in ${r.route}`).toBeGreaterThan(-1);
      const gate = src.lastIndexOf('requireHolderBinding(', sign);
      expect(gate, `no requireHolderBinding( between the handler start and ${r.call} in ${r.route}`).toBeGreaterThan(handler);
    });
  }

  for (const r of rows.filter((x) => x.rule === 'disabled')) {
    it(`${r.route}: the OFF switch guards the route`, () => {
      expect(code(r.route)).toMatch(/if \(OFF\) return disabled\(/);
    });
  }
});
