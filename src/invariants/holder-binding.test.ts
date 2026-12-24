// Enforces docs/invariants/holder-binding-before-signing.md: every file that
// calls createJWS( has a row in its table, every file that writes a table the
// trust score reads has a row in the score-writer table, and every `binding`
// route calls requireHolderBinding( before its signing call or its write.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '..', '..');
const DOC = join(ROOT, 'docs', 'invariants', 'holder-binding-before-signing.md');

/** Lines of one `## <title>` section of the doc. */
function section(title: string): string[] {
  const lines = readFileSync(DOC, 'utf8').split('\n');
  const start = lines.findIndex((l) => l.trim() === `## ${title}`);
  if (start < 0) return [];
  const end = lines.findIndex((l, i) => i > start && l.startsWith('## '));
  return lines.slice(start + 1, end < 0 ? undefined : end);
}

function cells(line: string): string[] {
  return line.split('|').slice(1, -1).map((s) => s.trim());
}

type Row = { signer: string; route: string; call: string; rule: string; reason: string };

function tableRows(): Row[] {
  return section('Table')
    .filter((l) => l.startsWith('| src/'))
    .map((l) => {
      const [signer, route, call, rule, reason] = cells(l);
      return { signer, route, call, rule, reason };
    });
}

type WriterRow = { table: string; writer: string; route: string; call: string; rule: string; reason: string };

function scoreTables(): string[] {
  return section('Score tables')
    .map((l) => /^- `([a-z_][a-z0-9_]*)`\s*$/.exec(l.trim())?.[1])
    .filter((t): t is string => !!t);
}

function writerRows(): WriterRow[] {
  return section('Score writers')
    .filter((l) => /^\| [a-z_]/.test(l) && !l.startsWith('| table '))
    .map((l) => {
      const [table, writer, route, call, rule, reason] = cells(l);
      return { table, writer, route, call, rule, reason };
    });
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
  return codeOf(readFileSync(join(ROOT, path), 'utf8'));
}

function codeOf(text: string): string {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
}

/** requireHolderBinding( between the route registration that holds `call` and `call` itself. */
function expectGateBefore(routeFile: string, call: string) {
  const src = code(routeFile);
  const at = src.lastIndexOf(call);
  expect(at, `${call} not found in ${routeFile}`).toBeGreaterThan(-1);
  // The handler starts at the last route registration before the call.
  const handler = Math.max(...['.post(', '.get(', '.put(', '.patch(', '.delete('].map((m) => src.lastIndexOf(m, at)));
  expect(handler, `no route registration before ${call} in ${routeFile}`).toBeGreaterThan(-1);
  const gate = src.lastIndexOf('requireHolderBinding(', at);
  expect(gate, `no requireHolderBinding( between the handler start and ${call} in ${routeFile}`).toBeGreaterThan(handler);
}

/** A call of createJWS(, not its definition. */
const signs = (src: string) => /(^|[^.\w])createJWS\(/.test(src.replace(/export async function createJWS\(/, ''));

const files = sourceFiles(join(ROOT, 'src')).map((p) => relative(ROOT, p).split('\\').join('/'));
const rows = tableRows();
const tables = scoreTables();
const writers = writerRows();

describe('invariant: holder binding before signing', () => {
  it('the table has rows and every rule is known', () => {
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) {
      expect(['binding', 'exempt', 'disabled'], r.signer).toContain(r.rule);
      expect(r.reason.length, `${r.signer}: reason`).toBeGreaterThan(10);
    }
  });

  it('every file that calls createJWS( has a row, and every row still calls it', () => {
    const callers = files.filter((p) => signs(code(p)));
    expect(callers.sort()).toEqual(rows.map((r) => r.signer).sort());
  });

  it('sees a signer behind a string that holds a slash and a star', () => {
    expect(signs(codeOf("const accept = '*/*';\nawait createJWS(p);\n/** The next function. */"))).toBe(true);
    expect(signs(codeOf("const accept = '*/*';\n// createJWS(p)\n/* createJWS(p) */"))).toBe(false);
  });

  for (const r of rows.filter((x) => x.rule === 'binding')) {
    it(`${r.route}: requireHolderBinding( before ${r.call} in the same handler`, () => {
      expectGateBefore(r.route, r.call);
    });
  }

  for (const r of rows.filter((x) => x.rule === 'disabled')) {
    it(`${r.route}: the OFF switch guards the route`, () => {
      expect(code(r.route)).toMatch(/if \(OFF\) return disabled\(/);
    });
  }
});

describe('invariant: a revoked DID passes no holder binding', () => {
  const readers = files.filter((p) => /SELECT public_key_hex\b[^']*FROM agents/.test(code(p)));

  it('the files that check a DID against its key on record are known', () => {
    expect(readers.sort()).toEqual(['src/middleware/issuance-proof.ts', 'src/services/challenge.ts']);
  });

  for (const p of readers) {
    it(`${p}: asks revocationOf( after each key check and before it accepts`, () => {
      const src = code(p);
      const checks = [...src.matchAll(/\bverify\(null,/g)].map((m) => m.index!);
      expect(checks.length).toBeGreaterThan(0);
      for (const at of checks) {
        const accept = src.slice(at).search(/ok: true|SET used = TRUE/);
        expect(accept, `no accepting statement after the key check in ${p}`).toBeGreaterThan(-1);
        expect(src.slice(at, at + accept)).toContain('await revocationOf(');
      }
    });
  }
});

describe('invariant: holder binding before writing a score table', () => {
  it('the score tables are listed, and every writer row is complete', () => {
    expect(tables).toContain('wallet_attestations');
    expect(writers.length).toBeGreaterThan(0);
    for (const w of writers) {
      expect(tables, `${w.writer}: ${w.table} is not a listed score table`).toContain(w.table);
      expect(['binding', 'exempt'], `${w.writer}: ${w.table}`).toContain(w.rule);
      expect(w.reason.length, `${w.writer}: ${w.table}: reason`).toBeGreaterThan(10);
    }
  });

  it('every file that writes a score table has a row, and every row still writes it', () => {
    const found: string[] = [];
    for (const t of tables) {
      const write = new RegExp(`\\b(INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)\\s+"?${t}\\b`, 'i');
      for (const p of files) if (write.test(code(p))) found.push(`${t} ${p}`);
    }
    expect(found.sort()).toEqual(writers.map((w) => `${w.table} ${w.writer}`).sort());
  });

  for (const w of writers.filter((x) => x.rule === 'binding')) {
    it(`${w.route}: requireHolderBinding( before ${w.call} in the same handler`, () => {
      expectGateBefore(w.route, w.call);
    });
  }

  for (const w of writers.filter((x) => x.rule === 'exempt')) {
    it(`${w.route}: ${w.call} is still there`, () => {
      expect(code(w.route)).toContain(w.call);
    });
  }
});
