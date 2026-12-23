// The check behind docs/invariants/verdict-asks-revocation.md. It reads the
// sources and the tables in that file and names every route and every call that
// breaks the rule. Used by verdict-asks-revocation.test.ts in CI and by
// src/scripts/check_verdict_revocation.ts in the daily selftest on the server.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

/** Functions that ask the registry whether a DID is revoked. */
export const LOOKUPS = ['revocationOf', 'didRevoked'];

/** Tables that hold statements somebody made about a DID or a product. */
export const STATEMENT_TABLES = ['credentials', 'skill_credentials', 'resellers', 'products'];

/** moltrust-api routes that ask for the revocation themselves. */
export const REGISTRY_ROUTES = ['/skill/trust-score/', '/identity/verify/', '/enforce/check'];

/** Keys under which an answer says that a statement holds. */
const VERDICT_KEY = /\b(?:binding_)?(?:verified|valid|authorized)\s*:/;

export const DOC = 'docs/invariants/verdict-asks-revocation.md';

export interface Unit {
  file: string;
  /** `GET /path` for a route, the function name otherwise. */
  name: string;
  route: boolean;
  body: string;
}

type Row = Record<string, string>;
export interface Tables { judging: Row[]; other: Row[]; calls: Row[] }

/**
 * Code only, so a mention in a comment does not count. Strings are matched
 * first and kept: `'/internal/*'` opens no comment, and neither does the `/*`
 * inside a line comment. Read as one, it hides the code up to the next `*` `/`.
 * Regular expressions are kept too: a quote inside one opens no string.
 */
export function stripComments(src: string): string {
  const string = /'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/;
  const regex = /(?<=(?:[=(,:!&|?{};[\n]|=>|\breturn)[ \t]*)\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\//;
  const comment = /\/\/[^\n]*|\/\*[\s\S]*?\*\//;
  return src.replace(new RegExp(`(${string.source}|${regex.source})|${comment.source}`, 'g'), (_, text) => text ?? '');
}

/** Sources of the service, by path from the root. The checks themselves serve nothing. */
export function readSources(root: string): Map<string, string> {
  const files = (dir: string): string[] => readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return files(p);
    return p.endsWith('.ts') && !p.endsWith('.test.ts') && !p.endsWith('.d.ts') ? [p] : [];
  });
  return new Map(files(join(root, 'src'))
    .map((p): [string, string] => [relative(root, p).split('\\').join('/'), stripComments(readFileSync(p, 'utf8'))])
    .filter(([file]) => !file.startsWith('src/invariants/')));
}

/** The rows under a `## heading`, keyed by the first line of its table. */
function table(doc: string, heading: string): Row[] {
  const section = doc.split(/^## /m).find((s) => s.startsWith(`${heading}\n`)) ?? '';
  const lines = section.split('\n').filter((l) => l.startsWith('|'))
    .map((l) => l.split('|').slice(1, -1).map((s) => s.trim()));
  const [head, , ...rows] = lines;
  return rows.map((cells) => Object.fromEntries(head.map((h, i) => [h, cells[i] ?? ''])));
}

export function readTables(doc: string): Tables {
  return {
    judging: table(doc, 'Routes that judge'),
    other: table(doc, 'Routes that judge nobody'),
    calls: table(doc, 'Calls'),
  };
}

const METHODS = 'get|post|put|patch|delete|all';

/** Names a file gives to its Hono instances. */
const routers = (src: string) => [...src.matchAll(/\b(\w+)\s*=\s*new Hono\b/g)].map((m) => m[1]);

/** The route handlers and named functions of a file, each up to the next one. */
export function units(file: string, src: string): Unit[] {
  const starts = [
    ...src.matchAll(/\bfunction\s+(\w+)\s*[(<]/g),
    ...src.matchAll(/^(?:export\s+)?const\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=\n]+)?=>/gm),
  ].map((m) => ({ at: m.index!, end: m.index! + m[0].length, name: m[1], route: false }));
  const names = routers(src);
  if (names.length) {
    const re = new RegExp(`\\b(?:${names.join('|')})\\.(${METHODS})\\(\\s*(['"\`])(\\/[^'"\`]*|\\*)\\2`, 'g');
    for (const m of src.matchAll(re)) {
      starts.push({ at: m.index!, end: m.index! + m[0].length, name: `${m[1].toUpperCase()} ${m[3]}`, route: true });
    }
  }
  starts.sort((a, b) => a.at - b.at);
  // From behind the name, so that a definition is not taken for a call.
  return starts.map((s, i) => ({ file, name: s.name, route: s.route, body: src.slice(s.end, starts[i + 1]?.at ?? src.length) }));
}

/** Registrations the scan cannot read: a path from a variable, `on()`, a chained router. */
export function unreadRoutes(file: string, src: string): string[] {
  const names = routers(src);
  const out: string[] = [];
  if (/\bnew Hono\b[^;\n]*\)\s*\.\s*\w+\(/.test(src)) out.push(`${file}: route on an unnamed router`);
  if (names.length) {
    const all = [...src.matchAll(new RegExp(`\\b(?:${names.join('|')})\\.(?:${METHODS}|on)\\(`, 'g'))].length;
    const read = units(file, src).filter((u) => u.route).length;
    if (all !== read) out.push(`${file}: ${all - read} route(s) without a literal path`);
  }
  return out;
}

/** Local name -> [file, exported name]; `*` stands for a namespace import. */
function imports(file: string, src: string): Map<string, [string, string]> {
  const out = new Map<string, [string, string]>();
  const target = (spec: string) => {
    const parts = file.split('/').slice(0, -1);
    for (const p of spec.replace(/\.js$/, '.ts').split('/')) {
      if (p === '..') parts.pop();
      else if (p !== '.') parts.push(p);
    }
    return parts.join('/');
  };
  for (const m of src.matchAll(/\bimport\s+(?:\w+\s*,\s*)?\{([^}]*)\}\s*from\s*['"](\.[^'"]+)['"]/g)) {
    for (const item of m[1].split(',').map((s) => s.trim().replace(/^type\s+/, '')).filter(Boolean)) {
      const [name, local] = item.split(/\s+as\s+/);
      out.set(local ?? name, [target(m[2]), name]);
    }
  }
  for (const m of src.matchAll(/\bimport\s+\*\s+as\s+(\w+)\s+from\s*['"](\.[^'"]+)['"]/g)) {
    out.set(m[1], [target(m[2]), '*']);
  }
  return out;
}

export class Program {
  readonly units: Unit[];
  private readonly byName = new Map<string, Unit>();
  private readonly imported = new Map<string, Map<string, [string, string]>>();

  constructor(sources: Map<string, string>) {
    this.units = [...sources].flatMap(([file, src]) => units(file, src));
    for (const u of this.units) this.byName.set(`${u.file} ${u.name}`, u);
    for (const [file, src] of sources) this.imported.set(file, imports(file, src));
  }

  get(file: string, name: string): Unit | undefined {
    return this.byName.get(`${file} ${name}`);
  }

  /** The functions of this service that a unit names. */
  private uses(u: Unit): Unit[] {
    const found: (Unit | undefined)[] = [];
    for (const [, object, name] of u.body.matchAll(/(?:\b(\w+)\s*\.\s*|(?<![\w.]))(\w+)\b(?!\s*:)/g)) {
      const imported = this.imported.get(u.file)!;
      if (object) {
        const ns = imported.get(object);
        if (ns?.[1] === '*') found.push(this.get(ns[0], name));
        // `object` itself may be a function of ours, as in `f.name`.
        continue;
      }
      const from = imported.get(name);
      found.push(from ? this.get(from[0], from[1]) : this.get(u.file, name));
    }
    return found.filter((x): x is Unit => !!x && !x.route);
  }

  /** A unit and everything it reaches. */
  reach(u: Unit): Set<Unit> {
    const seen = new Set<Unit>([u]);
    for (const x of seen) for (const next of this.uses(x)) seen.add(next);
    return seen;
  }
}

/**
 * Null when the body awaits `lookup` before its last answer, and behind `call`
 * when one is named.
 */
export function missingLookup(body: string, lookup: string, call?: string): string | null {
  const at = call ? body.indexOf(call) : 0;
  const ask = body.indexOf(`await ${lookup}(`, Math.max(at, 0));
  if (ask < 0) return `does not await ${lookup}()${call ? ` after ${call}` : ''}`;
  return ask < body.lastIndexOf('return ') ? null : `awaits ${lookup}() after its last answer`;
}

/** The calls and statements in a unit that need a row under `## Calls`. */
export function callSites(u: Unit, readers: string[]): string[] {
  const tables = new RegExp(`\\b(?:FROM|JOIN)\\s+(${STATEMENT_TABLES.join('|')})\\b`, 'gi');
  return [...new Set([
    ...['verifyJWS', ...readers].filter((r) => new RegExp(`(?<![\\w.])${r}\\(`).test(u.body)).map((r) => `${r}(`),
    ...[...u.body.matchAll(tables)].map((m) => `FROM ${m[1].toLowerCase()}`),
  ])];
}

const isGuarded = (u: Unit) => /^[^;]*\{\s*if \(OFF\) return disabled\(/.test(u.body);

/** Every breach of the rule, one line each. Empty when there is none. */
export function findings(sources: Map<string, string>, tables: Tables): string[] {
  const out: string[] = [];
  const program = new Program(sources);
  const routes = program.units.filter((u) => u.route);
  const id = (u: Unit) => `${u.file} ${u.name}`;
  const lookupOf = (r: Row) => r.via.replace(/\($/, '');

  for (const [file, src] of sources) out.push(...unreadRoutes(file, src));

  for (const name of LOOKUPS) {
    const own = program.units.filter((u) => !u.route && u.name === name);
    if (own.length !== 1 || !/revoked_at[\s\S]*FROM agents/.test(own[0].body)) {
      out.push(`${name}() does not read revoked_at from agents, or exists ${own.length} times`);
    }
  }

  // Calls: whoever reads a statement about somebody has a row.
  const readers = tables.calls.filter((r) => r.rule === 'reader').map((r) => r.where);
  const callKey = (r: Row) => `${r.file} ${r.where} ${r.call}`;
  const sites = program.units.flatMap((u) => callSites(u, readers).map((c) => `${id(u)} ${c}`));
  const callRows = new Set(tables.calls.map(callKey));
  for (const s of sites) if (!callRows.has(s)) out.push(`${s}: reads a statement and has no row under Calls`);
  for (const r of tables.calls) {
    const key = callKey(r);
    if (!sites.includes(key)) { out.push(`${key}: row without such a call`); continue; }
    if (r.reason.length <= 10) out.push(`${key}: no reason`);
    if (r.rule === 'asks') {
      // envelope-lookup.ts reads in one function and answers in another.
      const [answers, call] = r.where === 'findSkillCredential' || r.where === 'findCredential'
        ? [program.get(r.file, 'lookupEnvelope'), 'await find('] : [program.get(r.file, r.where), r.call];
      const missing = !LOOKUPS.includes(lookupOf(r)) ? `${r.via} is no revocation lookup`
        : answers ? missingLookup(answers.body, lookupOf(r), call) : 'the answering function is gone';
      if (missing) out.push(`${key}: ${missing}`);
    } else if (r.rule === 'disabled') {
      const callers = routes.filter((u) => u.file === r.via && program.reach(u).has(program.get(r.file, r.where)!));
      if (!callers.length) out.push(`${key}: no route in ${r.via} reaches it`);
      for (const u of callers) if (!isGuarded(u)) out.push(`${key}: ${u.name} has lost its OFF switch`);
    } else if (!['exempt', 'reader'].includes(r.rule)) {
      out.push(`${key}: unknown rule ${r.rule}`);
    }
  }

  // Routes: every one is in one of the two tables, once.
  const listed = [
    ...tables.judging.map((r) => `${r.file} ${r.route}`),
    ...tables.other.flatMap((r) => r.routes.split(',').map((p) => `${r.file} ${p.trim()}`)),
  ];
  for (const u of routes) {
    const n = listed.filter((l) => l === id(u)).length;
    if (n === 0) out.push(`${id(u)}: route without a row, say whether it judges somebody`);
    if (n > 1) out.push(`${id(u)}: ${n} rows`);
  }
  for (const l of new Set(listed)) if (!routes.some((u) => id(u) === l)) out.push(`${l}: row without a route`);

  for (const r of tables.judging) {
    const u = program.get(r.file, r.route);
    if (!u) continue;
    const key = id(u);
    const reached = [...program.reach(u)];
    if (r.reason.length <= 10) out.push(`${key}: no reason`);
    if (r.rule === 'asks') {
      const name = lookupOf(r);
      const asking = reached.filter((x) => x.body.includes(`await ${name}(`));
      if (!LOOKUPS.includes(name)) out.push(`${key}: ${r.via} is no revocation lookup`);
      else if (!asking.some((x) => missingLookup(x.body, name) === null)) {
        out.push(`${key}: judges and does not ask ${name}() before it answers`);
      }
    } else if (r.rule === 'registry') {
      const via = reached.find((x) => x.name === lookupOf(r));
      if (!via) out.push(`${key}: does not reach ${r.via}`);
      else if (!REGISTRY_ROUTES.some((p) => sources.get(via.file)!.includes(p))) {
        out.push(`${key}: ${r.via} asks no moltrust-api route that knows the revocation`);
      }
    } else if (r.rule === 'disabled') {
      if (!isGuarded(u)) out.push(`${key}: has lost its OFF switch`);
    } else if (r.rule !== 'exempt') {
      out.push(`${key}: unknown rule ${r.rule}`);
    }
  }

  // A route listed as judging nobody shows no sign of a verdict.
  const verdictSites = new Set(tables.calls.filter((r) => ['asks', 'disabled'].includes(r.rule)).map((r) => `${r.file} ${r.where}`));
  for (const r of tables.other) {
    if (r.reason.length <= 10) out.push(`${r.file} ${r.routes}: no reason`);
    for (const name of r.routes.split(',').map((s) => s.trim())) {
      const u = program.get(r.file, name);
      if (!u) continue;
      if (VERDICT_KEY.test(u.body)) out.push(`${id(u)}: answers with a verdict and is listed as judging nobody`);
      for (const x of program.reach(u)) {
        if (verdictSites.has(id(x))) out.push(`${id(u)}: reaches ${x.name}, which gives a verdict, and is listed as judging nobody`);
      }
    }
  }
  return out;
}

export function check(root: string): { findings: string[]; routes: number } {
  const sources = readSources(root);
  const tables = readTables(readFileSync(join(root, DOC), 'utf8'));
  return {
    findings: findings(sources, tables),
    routes: [...sources].flatMap(([file, src]) => units(file, src)).filter((u) => u.route).length,
  };
}
