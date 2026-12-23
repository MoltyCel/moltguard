// Class K2 (ops KLASSEN-SWEEP-1219, 19.12.2026): data written into HTML is
// escaped first. Earlier cases of the class were on moltrust.ch: the admin page
// and the SalesGuard demo, developers lookup, wallet page and event table, each
// fixed where it was found. moltrust-web carries the same rule as
// scripts/check_html_sinks.py; this is its counterpart for MoltGuard.
//
// Scanned: the inline scripts of public/*.html (served at GET /guard/), every
// template literal in src/ that carries page script (the radar embed widget),
// and every HTML response (c.html(...), and c.body(...) after a text/html
// content type). A sink is innerHTML / outerHTML / srcdoc assignment,
// insertAdjacentHTML or document.write. The value written must be built only
// from literals, numbers, escape-helper calls, `+`, `a ? b : c`, `a || b`,
// `x.map(fn).join('<literal>')` with a safe fn, `.replace(re, '<literal>')` on a
// safe value, or a variable whose every assignment is such a value. Anything
// else fails unless it is in ALLOWLIST below with a reason; an entry that
// matches nothing fails too.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '..', '..');

const ESCAPE_HELPERS = new Set(['esc', 'escHTML']);
const NUMERIC_CALLS = new Set(['Number', 'parseInt', 'parseFloat']);
const SAFE_STRING_METHODS = new Set(['toUpperCase', 'toLowerCase', 'trim', 'slice', 'substring', 'substr', 'charAt']);
const SAFE_NAMES = new Set(['true', 'false', 'null', 'undefined', 'NaN', 'Infinity']);
const SINK_WORD = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc/;

/** Reviewed sinks the rule cannot prove safe. Key: file + hash of the statement. */
const ALLOWLIST: { file: string; hash: string; reason: string }[] = [
  {
    file: 'src/routes/health.ts',
    hash: '361b8884363d',
    reason: 'landingHtml is the static file public/index.html; its inline scripts are scanned by this test',
  },
  {
    file: 'src/routes/radar.ts',
    hash: 'c62cec78c308',
    reason: 'widget frame: colours from the constant C table, title and base through esc()',
  },
];

// ------------------------------------------------------------------ tokenizer

type Kind = 'name' | 'num' | 'str' | 'tpl' | 're' | 'p';
interface Tok {
  kind: Kind;
  text: string;
  start: number;
  end: number;
  nl: boolean;
  subs?: Tok[][];
}

const PUNCTS = ['>>>=', '...', '===', '!==', '**=', '<<=', '>>=', '>>>', '&&=', '||=', '??=', '=>', '==', '!=',
  '<=', '>=', '&&', '||', '??', '?.', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '++', '--', '<<', '>>', '**'];
const REGEX_AFTER = new Set(['(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<',
  '>', '~', '^', '=>', '==', '===', '!=', '!==', '<=', '>=', '&&', '||', '??', '+=', '-=', '*=', '/=', '%=', '&=',
  '|=', '^=', '...', '**', '<<', '>>', '>>>', '&&=', '||=', '??=']);
const KEYWORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw',
  'instanceof', 'yield', 'await']);
const NAME_RE = /[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*/y;
const NUM_RE = /0[xXoObB][0-9a-fA-F_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?/y;

function regexAllowed(toks: Tok[]): boolean {
  const p = toks[toks.length - 1];
  if (!p) return true;
  if (p.kind === 'p') return REGEX_AFTER.has(p.text);
  return p.kind === 'name' && KEYWORDS.has(p.text);
}

function tokenize(src: string, from = 0, inTpl = false): [Tok[], number] {
  const toks: Tok[] = [];
  const n = src.length;
  let pos = from;
  let nl = false;
  let depth = 0;
  const push = (kind: Kind, start: number, end: number, subs?: Tok[][]) => {
    toks.push({ kind, text: src.slice(start, end), start, end, nl, subs });
    nl = false;
  };
  while (pos < n) {
    const c = src[pos];
    if (c === '\n') { nl = true; pos++; continue; }
    if (' \t\r\f\v\u00a0\ufeff\u2028\u2029'.includes(c)) { pos++; continue; }
    if (src.startsWith('//', pos) || src.startsWith('<!--', pos)
        || (src.startsWith('-->', pos) && (nl || toks.length === 0))) {
      const j = src.indexOf('\n', pos);
      pos = j < 0 ? n : j;
      continue;
    }
    if (src.startsWith('/*', pos)) {
      let j = src.indexOf('*/', pos + 2);
      j = j < 0 ? n : j + 2;
      if (src.slice(pos, j).includes('\n')) nl = true;
      pos = j;
      continue;
    }
    const start = pos;
    if (c === "'" || c === '"') {
      let j = pos + 1;
      while (j < n && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1;
      pos = Math.min(j + 1, n);
      push('str', start, pos);
    } else if (c === '`') {
      const subs: Tok[][] = [];
      let j = pos + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '`') { j++; break; }
        if (src.startsWith('${', j)) {
          const [sub, k] = tokenize(src, j + 2, true);
          subs.push(sub);
          j = k;
          continue;
        }
        j++;
      }
      pos = j;
      push('tpl', start, pos, subs);
    } else if (inTpl && c === '}' && depth === 0) {
      return [toks, pos + 1];
    } else if (c === '/' && regexAllowed(toks)) {
      let j = pos + 1;
      let cls = false;
      while (j < n && src[j] !== '\n') {
        const ch = src[j];
        if (ch === '\\') { j += 2; continue; }
        if (cls) cls = ch !== ']';
        else if (ch === '[') cls = true;
        else if (ch === '/') { j++; break; }
        j++;
      }
      while (j < n && /[\w$]/.test(src[j])) j++;
      pos = j;
      push('re', start, pos);
    } else if (/\d/.test(c) || (c === '.' && /\d/.test(src[pos + 1] ?? ''))) {
      NUM_RE.lastIndex = pos;
      const m = NUM_RE.exec(src);
      pos = m && m[0].length ? pos + m[0].length : pos + 1;
      push('num', start, pos);
    } else {
      NAME_RE.lastIndex = pos;
      const m = NAME_RE.exec(src);
      if (m) {
        pos += m[0].length;
        push('name', start, pos);
      } else {
        const p = PUNCTS.find((x) => src.startsWith(x, pos)) ?? c;
        if (inTpl) {
          if (p === '(' || p === '[' || p === '{') depth++;
          else if (p === ')' || p === ']' || p === '}') depth--;
        }
        pos += p.length;
        push('p', start, pos);
      }
    }
  }
  return [toks, pos];
}

const isP = (t: Tok | undefined, ...xs: string[]): boolean => !!t && t.kind === 'p' && xs.includes(t.text);
const isName = (t: Tok | undefined, ...xs: string[]): boolean =>
  !!t && t.kind === 'name' && (xs.length === 0 || xs.includes(t.text));

function buildMatch(toks: Tok[]): Map<number, number> {
  const match = new Map<number, number>();
  const stack: number[] = [];
  toks.forEach((t, i) => {
    if (t.kind !== 'p') return;
    if (t.text === '(' || t.text === '[' || t.text === '{') stack.push(i);
    else if ((t.text === ')' || t.text === ']' || t.text === '}') && stack.length) {
      const j = stack.pop() as number;
      match.set(j, i);
      match.set(i, j);
    }
  });
  return match;
}

function endsOperand(t: Tok): boolean {
  if (t.kind === 'num' || t.kind === 'str' || t.kind === 'tpl' || t.kind === 're') return true;
  if (t.kind === 'name') return !KEYWORDS.has(t.text);
  return [')', ']', '}', '++', '--'].includes(t.text);
}

const CONTINUES = new Set(['+', '-', '*', '/', '%', '**', '.', '?.', '?', ':', '||', '&&', '??', '==', '===', '!=',
  '!==', '<', '>', '<=', '>=', '|', '&', '^', '<<', '>>', '>>>', '=>']);

function exprEnd(toks: Tok[], i: number, match: Map<number, number>, stopComma = true): number {
  let j = i;
  while (j < toks.length) {
    const t = toks[j];
    if (j > i && t.nl) {
      const cont = (t.kind === 'p' && CONTINUES.has(t.text)) || isName(t, 'instanceof', 'in');
      if (!cont && endsOperand(toks[j - 1])) break;
    }
    if (t.kind === 'p') {
      if (t.text === '(' || t.text === '[' || t.text === '{') {
        j = (match.get(j) ?? toks.length - 1) + 1;
        continue;
      }
      if ([')', ']', '}', ';'].includes(t.text) || (t.text === ',' && stopComma)) break;
    }
    j++;
  }
  return j;
}

function depth0(toks: Tok[]): [number, Tok][] {
  const out: [number, Tok][] = [];
  let d = 0;
  toks.forEach((t, i) => {
    if (t.kind === 'p' && (t.text === ')' || t.text === ']' || t.text === '}')) d--;
    if (d === 0) out.push([i, t]);
    if (t.kind === 'p' && (t.text === '(' || t.text === '[' || t.text === '{')) d++;
  });
  return out;
}

function splitTop(toks: Tok[], ops: string[]): Tok[][] {
  const parts: Tok[][] = [];
  let last = 0;
  for (const [i, t] of depth0(toks)) {
    if (t.kind === 'p' && ops.includes(t.text)) { parts.push(toks.slice(last, i)); last = i + 1; }
  }
  parts.push(toks.slice(last));
  return parts;
}

function splitBinary(toks: Tok[], ops: string[]): Tok[][] {
  const parts: Tok[][] = [];
  let last = 0;
  for (const [i, t] of depth0(toks)) {
    if (t.kind === 'p' && ops.includes(t.text) && i > 0 && endsOperand(toks[i - 1])) {
      parts.push(toks.slice(last, i));
      last = i + 1;
    }
  }
  parts.push(toks.slice(last));
  return parts;
}

function tokenLists(toks: Tok[]): Tok[][] {
  const out: Tok[][] = [toks];
  for (const t of toks) for (const sub of t.subs ?? []) out.push(...tokenLists(sub));
  return out;
}

function iterAll(toks: Tok[]): Tok[] {
  const out: Tok[] = [];
  for (const t of toks) {
    out.push(t);
    for (const sub of t.subs ?? []) out.push(...iterAll(sub));
  }
  return out;
}

function short(toks: Tok[], limit = 70): string {
  const s = toks.map((t) => t.text).join(' ').split(/\s+/).join(' ');
  return s.length <= limit ? s : s.slice(0, limit - 3) + '...';
}

// ------------------------------------------------------------------ analysis

type Seg = { kind: 'prop' | 'call' | 'index'; name?: string; args: Tok[] };
type Reason = string | null;

class Ctx {
  readonly match: Map<number, number>;
  readonly writes = new Map<string, Tok[][]>();
  readonly untrusted = new Set<string>();
  readonly funcs = new Map<string, Tok[][]>();
  private readonly busy = new Set<string>();
  private readonly memo = new Map<string, Reason>();

  readonly toks: Tok[];

  constructor(toks: Tok[]) {
    this.toks = toks;
    this.match = buildMatch(toks);
    for (const lst of tokenLists(toks)) this.collect(lst, lst === toks ? this.match : buildMatch(lst));
  }

  private namesIn(toks: Tok[], a: number, b: number) {
    for (const t of toks.slice(a, b)) if (t.kind === 'name') this.untrusted.add(t.text);
  }

  private write(name: string, rhs: Tok[]) {
    const w = this.writes.get(name) ?? [];
    w.push(rhs);
    this.writes.set(name, w);
  }

  private collect(toks: Tok[], match: Map<number, number>) {
    const n = toks.length;
    toks.forEach((t, i) => {
      const nxt = toks[i + 1];
      const prev = toks[i - 1];
      if (t.kind === 'p' && t.text === '=>' && prev) {
        if (isP(prev, ')') && match.has(i - 1)) this.namesIn(toks, match.get(i - 1) as number, i - 1);
        else if (prev.kind === 'name') this.untrusted.add(prev.text);
        return;
      }
      if (t.kind !== 'name') return;
      if (t.text === 'var' || t.text === 'let' || t.text === 'const') {
        let j = i + 1;
        while (j < n) {
          const tj = toks[j];
          if (isP(tj, '{', '[') && match.has(j)) { this.namesIn(toks, j, match.get(j) as number); break; }
          if (tj.kind !== 'name') break;
          const name = tj.text;
          j++;
          if (j < n && isP(toks[j], '=')) {
            const e = exprEnd(toks, j + 1, match);
            this.write(name, toks.slice(j + 1, e));
            j = e;
          } else if (j < n && isName(toks[j], 'of', 'in')) {
            this.untrusted.add(name);
            break;
          }
          if (j < n && isP(toks[j], ',')) { j++; continue; }
          break;
        }
      } else if (t.text === 'function') {
        let j = i + 1;
        let fname: string | null = null;
        if (j < n && toks[j].kind === 'name') { fname = toks[j].text; this.untrusted.add(fname); j++; }
        if (j < n && isP(toks[j], '(') && match.has(j)) {
          const close = match.get(j) as number;
          this.namesIn(toks, j, close);
          const b = close + 1;
          if (fname && !isP(prev, '.') && b < n && isP(toks[b], '{') && match.has(b)) {
            const f = this.funcs.get(fname) ?? [];
            f.push(toks.slice(b + 1, match.get(b) as number));
            this.funcs.set(fname, f);
          }
        }
      } else if (t.text === 'catch' && isP(nxt, '(') && match.has(i + 1)) {
        this.namesIn(toks, i + 1, match.get(i + 1) as number);
      } else if (isP(nxt, '=', '+=', '||=', '??=', '&&=') && !isP(prev, '.', '?.') && !isName(prev, 'var', 'let', 'const')) {
        this.write(t.text, toks.slice(i + 2, exprEnd(toks, i + 2, match)));
      }
    });
  }

  safe(toks: Tok[]): Reason {
    if (toks.length === 0) return null;
    let parts = splitTop(toks, [',']);
    if (parts.length > 1) return this.safe(parts[parts.length - 1]);
    for (const [i, t] of depth0(toks)) {
      if (t.kind === 'p' && ['=', '+=', '||=', '??=', '&&='].includes(t.text)) return this.safe(toks.slice(i + 1));
    }
    const top = depth0(toks);
    const q = top.find(([, t]) => isP(t, '?'));
    if (q) {
      let nest = 0;
      for (const [i, t] of top) {
        if (i <= q[0] || t.kind !== 'p') continue;
        if (t.text === '?') nest++;
        else if (t.text === ':') {
          if (nest === 0) return this.safe(toks.slice(q[0] + 1, i)) ?? this.safe(toks.slice(i + 1));
          nest--;
        }
      }
      return `unparsed ternary ${short(toks)}`;
    }
    parts = splitTop(toks, ['||', '??']);
    if (parts.length > 1) {
      for (const p of parts) { const r = this.safe(p); if (r) return r; }
      return null;
    }
    parts = splitTop(toks, ['&&']);
    if (parts.length > 1) return this.safe(parts[parts.length - 1]);
    for (const [, t] of top) {
      if ((t.kind === 'p' && ['==', '===', '!=', '!==', '<', '>', '<=', '>=', '|', '&', '^', '<<', '>>', '>>>'].includes(t.text))
          || isName(t, 'instanceof', 'in')) return null;
    }
    parts = splitBinary(toks, ['+']);
    if (parts.length > 1) {
      for (const p of parts) { const r = this.safe(p); if (r) return r; }
      return null;
    }
    return this.term(toks);
  }

  private term(toks: Tok[]): Reason {
    const t0 = toks[0];
    const bad = () => `${short(toks)} is not a literal or an escaped value`;
    if (isP(t0, '!', '~', '-', '+', '++', '--') || isName(t0, 'typeof', 'void', 'delete')) return null;
    if (isName(t0, 'await')) return this.safe(toks.slice(1));
    if (splitBinary(toks, ['-', '*', '/', '%', '**']).length > 1) return null;
    if (isName(t0, 'new', 'function', 'async', 'class')) return bad();
    const m = buildMatch(toks);
    let i: number;
    let prim: Tok[];
    if (['str', 'tpl', 'num', 'name', 're'].includes(t0.kind)) { prim = toks.slice(0, 1); i = 1; }
    else if (isP(t0, '(', '[') && m.has(0)) { prim = toks.slice(0, (m.get(0) as number) + 1); i = prim.length; }
    else return `unparsed ${short(toks)}`;
    const segs: Seg[] = [];
    while (i < toks.length) {
      const t = toks[i];
      if (isP(t, '.', '?.')) {
        if (toks[i + 1]?.kind === 'name') { segs.push({ kind: 'prop', name: toks[i + 1].text, args: [] }); i += 2; continue; }
        i++;
        continue;
      }
      if (isP(t, '(', '[') && m.has(i)) {
        const close = m.get(i) as number;
        segs.push({ kind: t.text === '(' ? 'call' : 'index', args: toks.slice(i + 1, close) });
        i = close + 1;
        continue;
      }
      if (isP(t, '++', '--')) return null;
      if (isP(t, '=>')) return `a function value ${short(toks)}`;
      return `unparsed ${short(toks)}`;
    }
    const last = segs[segs.length - 1];
    const prev = segs[segs.length - 2];
    if (last && last.kind === 'prop' && last.name === 'length') return null;
    if (last && prev && last.kind === 'call' && prev.kind === 'prop' && ['toFixed', 'toPrecision'].includes(prev.name ?? '')) return null;
    for (let k = segs.length - 1; k >= 3; k--) {
      if (segs[k].kind === 'call' && segs[k - 1].kind === 'prop' && segs[k - 1].name === 'join'
          && segs[k - 2].kind === 'call' && segs[k - 3].kind === 'prop' && segs[k - 3].name === 'map') {
        const sep = segs[k].args;
        if (sep.length && this.safe(sep)) return `join separator ${short(sep)}`;
        const r = this.mapper(splitTop(segs[k - 2].args, [','])[0]);
        if (r) return r;
        return this.methods(segs.slice(k + 1), toks);
      }
    }
    let rest = segs;
    if (t0.kind === 'str' || t0.kind === 'num' || (t0.kind === 'name' && SAFE_NAMES.has(t0.text))) {
      // literal
    } else if (t0.kind === 'tpl') {
      for (const sub of t0.subs ?? []) { const r = this.safe(sub); if (r) return r; }
    } else if (t0.kind === 'name' && ESCAPE_HELPERS.has(t0.text) && segs[0]?.kind === 'call') {
      rest = segs.slice(1);
    } else if (t0.kind === 'name' && NUMERIC_CALLS.has(t0.text) && segs[0]?.kind === 'call') {
      return null;
    } else if (t0.kind === 'name' && t0.text === 'Math' && segs[1]?.kind === 'call') {
      return null;
    } else if (t0.kind === 'name' && segs.length === 0) {
      return this.ident(t0.text);
    } else if (t0.kind === 'name' && segs[0].kind === 'call' && (this.funcs.has(t0.text) || this.writes.has(t0.text))) {
      const r = this.returnsSafe(t0.text);
      if (r) return r;
      rest = segs.slice(1);
    } else if (isP(t0, '(')) {
      const r = this.safe(prim.slice(1, -1));
      if (r) return r;
    } else if (isP(t0, '[') && segs[0]?.kind === 'prop' && segs[0].name === 'join' && segs[1]) {
      for (const el of splitTop(prim.slice(1, -1), [','])) { const r = this.safe(el); if (r) return r; }
      if (segs[1].args.length && this.safe(segs[1].args)) return `join separator ${short(segs[1].args)}`;
      rest = segs.slice(2);
    } else {
      return bad();
    }
    return this.methods(rest, toks);
  }

  private methods(segs: Seg[], whole: Tok[]): Reason {
    let k = 0;
    while (k < segs.length) {
      const s = segs[k];
      const call = segs[k + 1];
      if (s.kind === 'prop' && call?.kind === 'call') {
        const args = splitTop(call.args, [',']);
        if (SAFE_STRING_METHODS.has(s.name ?? '')) { k += 2; continue; }
        if ((s.name === 'replace' || s.name === 'replaceAll') && args.length === 2
            && args[1].length === 1 && args[1][0].kind === 'str') { k += 2; continue; }
      }
      return `${short(whole)} is not a literal or an escaped value`;
    }
    return null;
  }

  private mapper(fnIn: Tok[]): Reason {
    let fn = fnIn;
    if (fn.length === 0) return 'map() without a callback';
    if (fn.length === 1 && fn[0].kind === 'name') return ESCAPE_HELPERS.has(fn[0].text) ? null : this.returnsSafe(fn[0].text);
    if (isName(fn[0], 'async')) fn = fn.slice(1);
    const m = buildMatch(fn);
    if (isName(fn[0], 'function')) {
      const j = 1 + (fn[1]?.kind === 'name' ? 1 : 0);
      if (isP(fn[j], '(') && m.has(j)) {
        const b = (m.get(j) as number) + 1;
        if (isP(fn[b], '{') && m.has(b)) return this.block(fn.slice(b + 1, m.get(b) as number));
      }
      return `unparsed callback ${short(fn)}`;
    }
    const arrow = depth0(fn).find(([, t]) => isP(t, '=>'));
    if (!arrow) return `map(${short(fn, 40)}): the callback is not visible here`;
    const body = fn.slice(arrow[0] + 1);
    if (isP(body[0], '{') && m.get(arrow[0] + 1) === fn.length - 1) return this.block(body.slice(1, -1));
    return this.safe(body);
  }

  private block(body: Tok[]): Reason {
    const m = buildMatch(body);
    const rets = body.map((t, i) => (isName(t, 'return') ? i : -1)).filter((i) => i >= 0);
    if (rets.length === 0) return 'the callback returns nothing visible';
    for (const i of rets) {
      const r = this.safe(body.slice(i + 1, exprEnd(body, i + 1, m)));
      if (r) return r;
    }
    return null;
  }

  private cached(key: string, compute: () => Reason): Reason {
    if (this.busy.has(key)) return null;
    if (this.memo.has(key)) return this.memo.get(key) as Reason;
    const top = this.busy.size === 0;
    this.busy.add(key);
    let res: Reason = null;
    try { res = compute(); } finally { this.busy.delete(key); }
    if (top) this.memo.set(key, res);
    return res;
  }

  private returnsSafe(name: string): Reason {
    const bodies = this.funcs.get(name) ?? [];
    const writes = this.writes.get(name) ?? [];
    const fexprs = writes.filter((w) => w.length > 0
      && (isName(w[0], 'function', 'async') || depth0(w).some(([, t]) => isP(t, '=>'))));
    if (bodies.length === 0 && fexprs.length === 0) return `${name}() is not a local function`;
    if (fexprs.length !== writes.length) return `${name} is reassigned to a value that is not a function`;
    return this.cached(`()${name}`, () => {
      for (const b of bodies) { const r = this.block(b); if (r) return `${name}(): ${r}`; }
      for (const w of fexprs) { const r = this.mapper(w); if (r) return `${name}(): ${r}`; }
      return null;
    });
  }

  private ident(name: string): Reason {
    if (this.untrusted.has(name)) return `${name} is a parameter or loop value`;
    const writes = this.writes.get(name);
    if (!writes || writes.length === 0) return `${name} is not assigned in this file`;
    return this.cached(name, () => {
      for (const w of writes) { const r = this.safe(w); if (r) return `${name} = ${r}`; }
      return null;
    });
  }
}

// ------------------------------------------------------------------ sinks

type Finding = { file: string; line: number; sink: string; stmt: string; hash: string; reason: string };

function lhsBegin(toks: Tok[], i: number, match: Map<number, number>): number {
  let j = i - 1;
  while (j >= 0) {
    const t = toks[j];
    if (isP(t, ')', ']') && match.has(j)) { j = (match.get(j) as number) - 1; continue; }
    if (['name', 'str', 'num', 'tpl'].includes(t.kind)) {
      if (j > 0 && isP(toks[j - 1], '.', '?.')) { j -= 2; continue; }
      return j;
    }
    return j + 1;
  }
  return 0;
}

/** The text with everything outside the given spans blanked; lines are kept. */
function keepSpans(text: string, spans: [number, number][]): string {
  const out: string[] = text.split('').map((ch) => (ch === '\n' ? '\n' : ' '));
  for (const [s, e] of spans) {
    for (let k = s; k < e; k++) out[k] = text[k];
    if (e < out.length) out[e] = ';';
  }
  return out.join('');
}

function inlineScripts(text: string, offset = 0): [number, number][] {
  const spans: [number, number][] = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const attrs = m[1];
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const ty = /\btype\s*=\s*["']?([^"'\s>]+)/i.exec(attrs);
    if (ty && !['text/javascript', 'application/javascript', 'module'].includes(ty[1].toLowerCase())) continue;
    const s = m.index + m[0].indexOf('>') + 1;
    spans.push([offset + s, offset + s + m[2].length]);
  }
  return spans;
}

function scanJs(file: string, src: string, extraCalls = false): Finding[] {
  const [all] = tokenize(src);
  const ctx = new Ctx(all);
  const out: Finding[] = [];
  const lineOf = (pos: number) => src.slice(0, pos).split('\n').length;
  for (const toks of tokenLists(all)) {
    const match = toks === all ? ctx.match : buildMatch(toks);
    const add = (sink: string, a: number, b: number, reason: string, at: number) => {
      const stmt = src.slice(toks[a].start, toks[b - 1].end).split(/\s+/).join(' ');
      out.push({ file, line: lineOf(toks[at].start), sink, stmt, reason,
        hash: createHash('sha1').update(stmt).digest('hex').slice(0, 12) });
    };
    toks.forEach((t, i) => {
      if (t.kind !== 'name') return;
      const prev = toks[i - 1];
      const nxt = toks[i + 1];
      if (['innerHTML', 'outerHTML', 'srcdoc'].includes(t.text) && isP(prev, '.', '?.') && isP(nxt, '=', '+=')) {
        const e = exprEnd(toks, i + 2, match);
        const r = ctx.safe(toks.slice(i + 2, e));
        if (r) add(t.text, lhsBegin(toks, i - 1, match), e, r, i);
      } else if (t.text === 'insertAdjacentHTML' && isP(prev, '.', '?.') && isP(nxt, '(') && match.has(i + 1)) {
        const close = match.get(i + 1) as number;
        const args = splitTop(toks.slice(i + 2, close), [',']);
        const r = args.length > 1 ? ctx.safe(args[1]) : 'no markup argument';
        if (r) add(t.text, lhsBegin(toks, i - 1, match), close + 1, r, i);
      } else if (['write', 'writeln'].includes(t.text) && isP(prev, '.') && isName(toks[i - 2], 'document')
          && isP(nxt, '(') && match.has(i + 1)) {
        const close = match.get(i + 1) as number;
        for (const a of splitTop(toks.slice(i + 2, close), [','])) {
          const r = ctx.safe(a);
          if (r) { add(`document.${t.text}`, i - 2, close + 1, r, i); break; }
        }
      } else if (extraCalls && ['html', 'body'].includes(t.text) && isP(prev, '.') && isName(toks[i - 2], 'c')
          && isP(nxt, '(') && match.has(i + 1)) {
        // An HTML response: c.html(...), or c.body(...) in a handler that set text/html.
        if (t.text === 'body') {
          const before = src.slice(Math.max(0, t.start - 800), t.start);
          const route = Math.max(...['.get(', '.post(', '.put(', '.all('].map((r) => before.lastIndexOf(r)));
          if (before.lastIndexOf('text/html') <= route) return;
        }
        const close = match.get(i + 1) as number;
        const r = ctx.safe(splitTop(toks.slice(i + 2, close), [','])[0]);
        if (r) add(`c.${t.text}`, i - 2, close + 1, r, i);
      } else if (ESCAPE_HELPERS.has(t.text)) {
        let body: Tok[] | null = null;
        if (isName(prev, 'function') && isP(nxt, '(') && match.has(i + 1)) {
          const b = (match.get(i + 1) as number) + 1;
          if (isP(toks[b], '{') && match.has(b)) body = toks.slice(b + 1, match.get(b) as number);
        } else if (isName(prev, 'var', 'let', 'const') && isP(nxt, '=')) {
          body = toks.slice(i + 2, exprEnd(toks, i + 2, match));
        }
        if (!body) return;
        const flat = iterAll(body);
        const ok = flat.some((x) => x.kind === 'str' && (x.text.includes('&lt;') || x.text.includes('&#60;')))
          || flat.some((x) => isName(x, 'textContent', 'createTextNode'));
        if (!ok) {
          const stmt = src.slice(t.start, body.length ? body[body.length - 1].end : t.end).split(/\s+/).join(' ');
          out.push({ file, line: lineOf(t.start), sink: 'helper', stmt,
            hash: createHash('sha1').update(stmt).digest('hex').slice(0, 12),
            reason: `${t.text}() is a recognised escape helper but does not escape` });
        }
      }
    });
  }
  return out;
}

/** Red sinks of one file of this repository (path relative to ROOT). */
function scanFile(file: string, text: string): Finding[] {
  if (file.endsWith('.html')) return scanJs(file, keepSpans(text, inlineScripts(text)));
  const out = scanJs(file, text, true);
  // Page script held in a template literal: the radar embed widget.
  const [toks] = tokenize(text);
  for (const t of toks) {
    if (t.kind !== 'tpl' || !SINK_WORD.test(t.text)) continue;
    const inner: [number, number] = [t.start + 1, t.end - 1];
    const body = text.slice(inner[0], inner[1]);
    // A page (starts with markup) contributes its inline scripts, a script all of itself.
    const spans = body.trimStart().startsWith('<') ? inlineScripts(body, inner[0]) : [inner];
    out.push(...scanJs(file, keepSpans(text, spans)));
  }
  return out;
}

function judge(found: Finding[], allow: { file: string; hash: string }[]): string[] {
  const red: string[] = [];
  const hit = new Set<string>();
  const listed = new Set(allow.map((a) => `${a.file} ${a.hash}`));
  for (const f of found) {
    const key = `${f.file} ${f.hash}`;
    if (listed.has(key)) hit.add(key);
    else red.push(`${f.file}:${f.line} ${f.sink} <- ${f.reason} [hash ${f.hash}]`);
  }
  for (const a of allow) {
    if (!hit.has(`${a.file} ${a.hash}`)) red.push(`${a.file}: allowlist entry ${a.hash} matches no unescaped sink any more (stale)`);
  }
  return red;
}

function walk(dir: string, keep: (p: string) => boolean): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p, keep));
    else if (keep(p)) out.push(p);
  }
  return out;
}

function scanTree(): Finding[] {
  const files = [
    ...walk(join(ROOT, 'src'), (p) => p.endsWith('.ts') && !p.endsWith('.test.ts') && !p.endsWith('.d.ts')),
    ...walk(join(ROOT, 'public'), (p) => p.endsWith('.html')),
  ].map((p) => relative(ROOT, p).split('\\').join('/')).sort();
  return files.flatMap((f) => scanFile(f, readFileSync(join(ROOT, f), 'utf8')));
}

const red = (code: string, file = 'case.js') => scanJs(file, code, true);

// ------------------------------------------------------------------ tests

describe('invariant: data written into HTML is escaped (K2)', () => {
  it('positive: JSON.stringify into innerHTML is red', () => {
    const got = red('tb.innerHTML = JSON.stringify(data);');
    expect(got.map((f) => f.sink)).toEqual(['innerHTML']);
  });

  it('positive: other unescaped shapes are red', () => {
    for (const code of [
      "tb.innerHTML = JSON.stringify(data,null,2).replace(/\"([^\"]+)\":/g,'<span>\"$1\"</span>:');",
      "function show(name){ el.innerHTML = '<b>' + name + '</b>'; }",
      'el.innerHTML = `<i>${d.title}</i>`;',
      "el.innerHTML = rows.map(r => '<td>' + r.name + '</td>').join('');",
      "var h = '<p>'; h += d.text; el.innerHTML = h;",
      "el.insertAdjacentHTML('beforeend', d.html);",
      'document.write(location.hash);',
      'frame.srcdoc = d.body;',
      "app.get('/x', (c) => c.html('<p>' + c.req.query('q') + '</p>'));",
      'function esc(s){ return String(s); }\nel.innerHTML = esc(d.x);',
    ]) {
      expect(red(code), code).not.toEqual([]);
    }
  });

  it('negative: literal plus escape helper, a commented-out sink and literal HTML responses are green', () => {
    for (const code of [
      "tb.innerHTML = '<b>' + escHTML(x) + '</b>';",
      '// tb.innerHTML = JSON.stringify(data);\n/* el.innerHTML = d.x; */\nvar a = 1;',
      'var s = "el.innerHTML = d.x";',
      "s.innerHTML = d.outside ? 'Outside' : 'Within';",
      "el.innerHTML = (d.rows || []).map(r => `<tr><td>${esc(r.name)}</td></tr>`).join('');",
      "tb.innerHTML = escHTML(JSON.stringify(data,null,2)).replace(/\"([^\"]+)\":/g,'<span class=\"k\">\"$1\"</span>:');",
      "el.innerHTML = '<b>' + Number(d.n) + '</b> ' + (d.r || 0).toFixed(2) + ' ' + Math.abs(d.s);",
      "app.get('/w', (c) => { c.header('Content-Type', 'text/html'); return c.body('<p>' + 'x' + '</p>'); });",
      "function esc(s){ return String(s).replace(/</g,'&lt;'); }\nel.innerHTML = esc(d.x);",
    ]) {
      expect(red(code), code).toEqual([]);
    }
  });

  it('a stale allowlist entry is red, a listed one is not', () => {
    const found = red('tb.innerHTML = JSON.stringify(data);');
    expect(judge(found, [{ file: 'case.js', hash: found[0].hash }])).toEqual([]);
    expect(judge([], [{ file: 'case.js', hash: found[0].hash }])).toHaveLength(1);
  });

  it('every allowlist entry has a reason', () => {
    for (const a of ALLOWLIST) expect(a.reason.length, `${a.file} ${a.hash}`).toBeGreaterThan(10);
  });

  it('the tree is green with the allowlist (silence probe)', () => {
    expect(judge(scanTree(), ALLOWLIST)).toEqual([]);
  });

  it('the scan sees the radar widget and the landing page', () => {
    const files = new Set(scanTree().map((f) => f.file));
    expect(files).toContain('src/routes/radar.ts');
    expect(files).toContain('src/routes/health.ts');
  });

  it('K2-07: the radar widget grid escapes every feed field', () => {
    const old = "function esc(x){return String(x||'').replace(/[&<>]/g,function(c){return '&lt;';});}\n"
      + "G.innerHTML=d.markets.map(function(m){var y=m.netDirection==='YES';return '<div><b>'+m.identifiedWallets"
      + "+'</b><span>'+m.netDirection+'</span><span>'+(m.endDate||'-')+'</span></div>';}).join('');";
    expect(red(old)).not.toEqual([]);
    const now = scanFile('src/routes/radar.ts', readFileSync(join(ROOT, 'src', 'routes', 'radar.ts'), 'utf8'));
    expect(now.filter((f) => f.stmt.startsWith('G.innerHTML'))).toEqual([]);
  });

  it('K2-12: the landing page escapes the sample answer before colouring it', () => {
    const old = "fetch(u).then(r=>r.json()).then(d=>{ const s=JSON.stringify(d,null,2)"
      + ".replace(/\"([^\"]+)\":/g,'<span class=\"key\">\"$1\"</span>:'); document.getElementById('sample').innerHTML=s; });";
    expect(red(old)).not.toEqual([]);
    const page = readFileSync(join(ROOT, 'public', 'index.html'), 'utf8');
    expect(scanFile('public/index.html', page)).toEqual([]);
    expect(page).toContain('escHTML(JSON.stringify(d,null,2))');
  });
});
