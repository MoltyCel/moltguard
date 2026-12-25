// Invariant (docs/invariants/outbound-urls.md): a value that is put into the URL
// of an outgoing call is encoded where it is put in.
//
// Reads every source file with the TypeScript compiler. A string built from
// parts is a URL when it starts like one or is handed to fetch(). Each part must
// be fixed text (its type is a literal), configuration, or encoded: pathSegment()
// in the path, encodeURIComponent() or pathSegment() behind the `?`.
// encodeURIComponent() leaves `..` as it is, so it is not enough in a path.
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { describe, it, expect } from 'vitest';

const ROOT = join(import.meta.dirname, '..');
const CALLS = new Set(['fetch', 'fetchImpl', 'guardedGet', 'URL']);

// Reviewed. Each entry names the reason; one that matches nothing fails below.
const REVIEWED: Record<string, string> = {
  'scripts/': 'command line tools: the operator chooses the URL',
  'services/x402-authorization.ts':
    'the resource URL quoted to the buyer, not a call; the path is encoded as a whole with encodeURI',
};

const FIRES: Record<string, string> = {
  'a parameter in the path': 'export const f = (id: string) => fetch(`https://a.example/m/${id}`);',
  'a parameter in the query': 'export const f = (id: string) => fetch(`https://a.example/m?u=${id}&l=1`);',
  'behind a constant base': 'const BASE = "https://a.example"; export const f = (id: string) => fetch(`${BASE}/m/${id}`);',
  'concatenation': 'const BASE = "https://a.example/m/"; export const f = (id: string) => fetch(BASE + id);',
  'URL kept in a variable': 'export function f(id: string) { const url = `https://a.example/m/${id}`; return fetch(url); }',
  'a half-built URL': 'export function f(id: string) { const b = `https://a.example/m/${id}`; return fetch(b + "/x"); }',
  'behind configuration': 'const CONFIG = { apiUrl: String(process.env.X) }; export const f = (id: string) => fetch(`${CONFIG.apiUrl}/m/${id}`);',
  'a base nobody knows': 'export const f = (base: string) => fetch(`${base}/m`);',
  'encodeURIComponent in the path': 'export const f = (id: string) => fetch(`https://a.example/m/${encodeURIComponent(id)}`);',
  'encodeURI': 'export const f = (id: string) => fetch(`https://a.example/m/${encodeURI(id)}`);',
  'a number from outside': 'export const f = (id: number) => fetch(`https://a.example/m/${id}`);',
  'one good, one bad': 'export const f = (a: string, b: string) => fetch(`https://a.example/${pathSegment(a)}/${b}`); declare function pathSegment(s: string): string;',
  'new URL': 'export const f = (id: string) => new URL("/m/" + id, "https://a.example");',
};

const SILENT: Record<string, string> = {
  'pathSegment': 'export const f = (id: string) => fetch(`https://a.example/m/${pathSegment(id)}`); declare function pathSegment(s: string): string;',
  'encodeURIComponent in the query': 'export const f = (id: string) => fetch(`https://a.example/m?u=${encodeURIComponent(id)}`);',
  'fixed names in a loop': 'export async function f() { for (const n of ["A", "B/c"] as const) await fetch(`https://a.example/${n}`); }',
  'a fixed URL': 'export const f = () => fetch("https://a.example/m");',
  'configuration': 'const CONFIG = { apiUrl: String(process.env.X) }; export const f = () => fetch(`${CONFIG.apiUrl}/m`);',
  'text that is no URL': 'export const f = (o: string, r: string) => `not found in ${o}/${r}`;',
};

const snippet = (kind: string, i: number) => join(ROOT, `__${kind}${i}__.ts`);
const snippets = new Map<string, string>([
  ...Object.values(FIRES).map((t, i): [string, string] => [snippet('fires', i), t]),
  ...Object.values(SILENT).map((t, i): [string, string] => [snippet('silent', i), t]),
]);

const files = (readdirSync(ROOT, { recursive: true }) as string[])
  .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
  .map((f) => join(ROOT, f));

const options: ts.CompilerOptions = {
  target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext,
  strict: true, skipLibCheck: true, noEmit: true, types: ['node'],
};
const host = ts.createCompilerHost(options, true);
const { getSourceFile, fileExists, readFile } = host;
host.fileExists = (f) => snippets.has(f) || fileExists(f);
host.readFile = (f) => snippets.get(f) ?? readFile(f);
host.getSourceFile = (f, ...rest) => {
  const text = snippets.get(f);
  return text === undefined ? getSourceFile(f, ...rest) : ts.createSourceFile(f, text, ts.ScriptTarget.ES2022, true);
};
const program = ts.createProgram([...files, ...snippets.keys()], options, host);
const checker = program.getTypeChecker();

type Part = string | ts.Expression;

const isConcat = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken;

/** The fixed texts an expression can stand for, or null if it is not fixed. */
function literals(e: ts.Expression): string[] | null {
  const type = checker.getTypeAtLocation(e);
  const members = type.isUnion() ? type.types : [type];
  const out = members.map((t) => (t.isStringLiteral() || t.isNumberLiteral() ? String(t.value) : null));
  return out.every((t) => t !== null) ? out as string[] : null;
}

/** The parts a string is built from; a const that holds a built string counts as its parts. */
function parts(e: ts.Expression): Part[] {
  if (ts.isParenthesizedExpression(e)) return parts(e.expression);
  if (ts.isStringLiteralLike(e)) return [e.text];
  if (ts.isTemplateExpression(e)) {
    return [e.head.text, ...e.templateSpans.flatMap((s) => [...parts(s.expression), s.literal.text])];
  }
  if (isConcat(e)) return [...parts(e.left), ...parts(e.right)];
  if (ts.isIdentifier(e)) {
    const d = checker.getSymbolAtLocation(e)?.valueDeclaration;
    if (d && ts.isVariableDeclaration(d) && d.initializer && (ts.getCombinedNodeFlags(d) & ts.NodeFlags.Const)
        && (ts.isTemplateExpression(d.initializer) || isConcat(d.initializer))) return parts(d.initializer);
  }
  return [e];
}

const isConfig = (e: ts.Expression) => /^CONFIG\./.test(e.getText());

function startsLikeUrl(all: Part[]): boolean {
  const first = all.find((p) => p !== '');
  if (first === undefined) return false;
  if (typeof first === 'string') return /^https?:\/\//i.test(first);
  return /^CONFIG\.\w*url\b/i.test(first.getText()) || (literals(first)?.some((t) => /^https?:\/\//i.test(t)) ?? false);
}

function findings(file: string): string[] {
  const src = program.getSourceFile(file);
  if (!src) throw new Error(`not read: ${file}`);
  const out = new Set<string>();

  function check(e: ts.Expression, isCall: boolean) {
    const all = parts(e);
    if (all.length < 2 || !(isCall || startsLikeUrl(all))) return;
    let inQuery = false;
    for (const p of all) {
      const fixed = typeof p === 'string' ? [p] : literals(p);
      if (fixed) {
        inQuery ||= fixed.some((t) => t.includes('?'));
        continue;
      }
      const part = p as ts.Expression;
      if (isConfig(part)) continue;
      const by = ts.isCallExpression(part) ? part.expression.getText() : '';
      if (by === 'pathSegment' || (inQuery && by === 'encodeURIComponent')) continue;
      const line = part.getSourceFile().getLineAndCharacterOfPosition(part.getStart()).line + 1;
      out.add(`${file.slice(ROOT.length + 1)}:${line}: ${part.getText()}`);
    }
  }

  const visit = (n: ts.Node) => {
    if ((ts.isCallExpression(n) || ts.isNewExpression(n)) && CALLS.has(n.expression.getText()) && n.arguments?.[0]) {
      check(n.arguments[0], true);
    }
    // The outermost expression only: the inner ones are its parts.
    if ((ts.isTemplateExpression(n) || isConcat(n)) && !isConcat(n.parent)) check(n, false);
    ts.forEachChild(n, visit);
  };
  visit(src);
  return [...out];
}

describe('a value in the URL of an outgoing call', () => {
  const name = (f: string) => f.slice(ROOT.length + 1);
  const reviewed = (f: string) => Object.keys(REVIEWED).some((r) => name(f).startsWith(r));

  it('is encoded where it is put in', () => {
    expect(files.length).toBeGreaterThan(50);
    expect(files.filter((f) => !reviewed(f)).flatMap(findings)).toEqual([]);
  }, 60_000); // type-checks the sources on first use

  it.each(Object.keys(REVIEWED))('%s still needs its exception', (entry) => {
    expect(files.filter((f) => name(f).startsWith(entry)).flatMap(findings)).not.toEqual([]);
  });
});

describe('the check itself', () => {
  it.each(Object.keys(FIRES).map((k, i) => [k, i] as const))('fires: %s', (_name, i) => {
    expect(findings(snippet('fires', i))).toHaveLength(1);
  });

  it.each(Object.keys(SILENT).map((k, i) => [k, i] as const))('is silent: %s', (_name, i) => {
    expect(findings(snippet('silent', i))).toEqual([]);
  });
});
