// Enforces docs/invariants/agent-key-one-writer.md: nothing in this repository
// writes agents.public_key_hex. Every SQL statement that names the column has
// to be a plain SELECT.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..', '..');
const COLUMN = /\bpublic_key_hex\b/i;
const WRITE = /\b(INSERT|UPDATE|MERGE|COPY|DELETE|ALTER)\b/i;
// A write to `agents` whose column names are put in at run time.
const OPEN_WRITE = /\b(UPDATE|INSERT\s+INTO|MERGE\s+INTO)\s+(public\.)?"?agents"?[^;]*\$\{/i;

/** The text of a string expression; `${}` stands for each part that is not a literal. */
function textOf(node: ts.Node): string | null {
  if (ts.isStringLiteralLike(node)) return node.text;
  if (ts.isTemplateExpression(node)) {
    return node.head.text + node.templateSpans.map((s) => (textOf(s.expression) ?? '${}') + s.literal.text).join('');
  }
  if (ts.isParenthesizedExpression(node)) return textOf(node.expression);
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = textOf(node.left);
    const right = textOf(node.right);
    return left === null && right === null ? null : (left ?? '${}') + (right ?? '${}');
  }
  return null;
}

function writesKey(sql: string): boolean {
  return (COLUMN.test(sql) && WRITE.test(sql)) || OPEN_WRITE.test(sql);
}

function findingsInTs(file: string, source: string): string[] {
  // Parsing is the slow part. A finding needs the column or the table by name.
  if (!COLUMN.test(source) && !/\bagents\b/i.test(source)) return [];
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const out: string[] = [];
  const visit = (node: ts.Node): void => {
    const text = textOf(node);
    if (text !== null) {
      if (writesKey(text)) out.push(`${file}:${tree.getLineAndCharacterOfPosition(node.getStart()).line + 1}`);
      return; // the parts of a string are not statements of their own
    }
    ts.forEachChild(node, visit);
  };
  visit(tree);
  return out;
}

function findingsInSql(file: string, source: string): string[] {
  return source
    .replace(/--.*$/gm, '')
    .split(';')
    .filter(writesKey)
    .map((s) => `${file}: ${s.trim().split('\n')[0]}`);
}

function filesUnder(dir: string, keep: (f: string) => boolean): string[] {
  if (!existsSync(join(ROOT, dir))) return [];
  return (readdirSync(join(ROOT, dir), { recursive: true }) as string[])
    .map((f) => `${dir}/${f.split('\\').join('/')}`)
    .filter(keep);
}

const read = (f: string) => readFileSync(join(ROOT, f), 'utf8');
const tsFiles = filesUnder('src', (f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && !f.endsWith('.d.ts'));
const sqlFiles = filesUnder('migrations', (f) => f.endsWith('.sql'));

describe('invariant: agents.public_key_hex has no writer here', () => {
  it('no statement under src/ or migrations/ writes it', () => {
    expect([
      ...tsFiles.flatMap((f) => findingsInTs(f, read(f))),
      ...sqlFiles.flatMap((f) => findingsInSql(f, read(f))),
    ]).toEqual([]);
  });

  it('the files that read it are seen, so an empty result is not an empty scan', () => {
    const readers = tsFiles.filter((f) => /SELECT public_key_hex\b/.test(read(f)));
    expect(readers.sort()).toEqual(['src/middleware/issuance-proof.ts', 'src/services/challenge.ts']);
    expect(sqlFiles.length).toBeGreaterThan(0);
  });
});

describe('the check itself', () => {
  const found = (source: string) => findingsInTs('x.ts', source).length;

  it('reports a second writer in every spelling', () => {
    expect(found("query('UPDATE agents SET public_key_hex = $1 WHERE did = $2', [k, d]);")).toBe(1);
    expect(found("query('UPDATE agents SET ' + 'public_key_hex = $1 WHERE did = $2');")).toBe(1);
    expect(found('query(`\n  update agents\n  set public_key_hex = $1\n  where public_key_hex is null`);')).toBe(1);
    expect(found('query(`UPDATE ${table} SET public_key_hex = $1`);')).toBe(1);
    expect(found("query('UPDATE agents SET ' + column + ' = $1');")).toBe(1);
    expect(found('query(`UPDATE agents SET ${column} = $1`);')).toBe(1);
    expect(found("query('INSERT INTO agents (did, public_key_hex) VALUES ($1, $2)');")).toBe(1);
    expect(found("query('WITH a AS (UPDATE agents SET public_key_hex = $1 RETURNING did) SELECT did FROM a');")).toBe(1);
    expect(findingsInSql('m.sql', '-- note\nUPDATE agents\nSET public_key_hex = NULL;')).toHaveLength(1);
  });

  it('stays silent on reads, comments and other columns', () => {
    expect(found("query('SELECT public_key_hex FROM agents WHERE did = $1', [d]);")).toBe(0);
    expect(found('// UPDATE agents SET public_key_hex = $1\nconst k = row.public_key_hex;')).toBe(0);
    expect(found("query('UPDATE vc_challenges SET used = TRUE WHERE nonce = $1');")).toBe(0);
    expect(findingsInSql('m.sql', '-- UPDATE agents SET public_key_hex = NULL;\nSELECT 1;')).toEqual([]);
  });
});
