// Enforces docs/invariants/guards-read-all-code.md: a guard that searches the
// sources removes comments with stripComments(), and stripComments() removes
// nothing but comments. The measure is the TypeScript parser.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { stripComments } from './verdict-revocation.js';

const ROOT = join(__dirname, '..', '..');

/** Files with a pattern of their own. An entry whose file has none any more fails the test. */
const OWN_PATTERN = [
  'src/invariants/verdict-revocation.ts', // stripComments() itself, which matches strings first
  'src/schemas/claim-fields.test.ts', // open: ops FIX-FELDWAECHTER-KOMMENTAR-1224
];

/** A regular expression for a whole block comment: its start, a class, a dot or a group, its end on the same line. */
const BLOCK_PATTERN = /\\\/\\\*[[.(].*\\\*\\\//;

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return files(p);
    return p.endsWith('.ts') && !p.endsWith('.d.ts') ? [p] : [];
  });
}

const all = new Map(files(join(ROOT, 'src'))
  .map((p): [string, string] => [relative(ROOT, p).split('\\').join('/'), readFileSync(p, 'utf8')]));

/** The text without the comments the parser finds. */
function parsed(text: string): string {
  const file = ts.createSourceFile('x.ts', text, ts.ScriptTarget.Latest, true);
  const comments = new Map<number, number>();
  const visit = (node: ts.Node): void => {
    if (ts.isJSDoc(node)) return; // a comment itself, found in front of its node
    for (const r of ts.getLeadingCommentRanges(text, node.getFullStart()) ?? []) {
      if (r.end <= node.getStart(file)) comments.set(r.pos, r.end);
    }
    for (const r of ts.getTrailingCommentRanges(text, node.getEnd()) ?? []) comments.set(r.pos, r.end);
    node.getChildren(file).forEach(visit);
  };
  visit(file);
  let out = '';
  let at = 0;
  for (const [pos, end] of [...comments].sort((a, b) => a[0] - b[0])) {
    if (pos < at) continue;
    out += text.slice(at, pos);
    at = end;
  }
  return out + text.slice(at);
}

/** The first line in which stripComments() and the parser differ; null when they agree. */
function difference(text: string): string | null {
  const lines = (s: string) => s.split('\n').map((l) => l.trim()).filter(Boolean);
  const want = lines(parsed(text));
  const got = lines(stripComments(text));
  for (let i = 0; i < Math.max(want.length, got.length); i++) {
    if (want[i] !== got[i]) return `parser: ${want[i]} | stripComments: ${got[i]}`;
  }
  return null;
}

describe('invariant: a guard reads all of the code', () => {
  it('no file has its own pattern for block comments', () => {
    const own = [...all].filter(([, text]) => BLOCK_PATTERN.test(text)).map(([file]) => file);
    expect(own.sort()).toEqual(OWN_PATTERN);
  });

  it('stripComments() removes the comments of every source and nothing else', () => {
    const sources = [...all].filter(([file]) => !file.endsWith('.test.ts'));
    expect(sources.length).toBeGreaterThan(80);
    const wrong = sources.map(([file, text]) => [file, difference(text)]).filter(([, d]) => d !== null);
    expect(wrong).toEqual([]);
  });
});

describe('the check itself', () => {
  it('knows the usual ways to write the pattern', () => {
    const open = '\\/' + '\\*';
    for (const rest of ['[\\s\\S]*?\\*\\/', '[^]*?\\*\\/', '.*?\\*\\/', '(?:.|\\n)*?\\*\\/']) {
      expect(BLOCK_PATTERN.test(`text.replace(/${open}${rest}/g, '')`), rest).toBe(true);
    }
    // The path '/internal/*', and a look at the start of a line. Neither removes anything.
    expect(BLOCK_PATTERN.test(`/app\\.use\\(\\s*['"]\\/internal${open}['"]\\s*,/`)).toBe(false);
    expect(BLOCK_PATTERN.test(`/^\\s*(\\/\\/|\\*|${open})/.test(line)`)).toBe(false);
  });

  it('the parser keeps a string and removes a comment', () => {
    expect(parsed("const a = '*/*'; // x\nf(); /* y */\nconst u = 'https://a.example/*';\n/** z */"))
      .toBe("const a = '*/*'; \nf(); \nconst u = 'https://a.example/*';\n");
  });
});
