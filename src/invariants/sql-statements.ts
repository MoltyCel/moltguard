// Every SQL statement in src/, read from the source with the TypeScript parser.
// Used by db-role.test.ts to ask PostgreSQL whether MoltGuard's role may run it.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';

export interface Statement { where: string; sql: string }

const SRC = join(import.meta.dirname, '..');
const DML = /^\s*(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH)\s/;
const DDL = /\b(CREATE|ALTER|DROP|TRUNCATE|GRANT|REVOKE)\s+(UNIQUE\s+)?(TABLE|INDEX|VIEW|SEQUENCE|SCHEMA|ROLE|FUNCTION|TRIGGER|MATERIALIZED)\b/;
const TRANSACTION = /^\s*(BEGIN|COMMIT|ROLLBACK)\s*$/;

/** What `name` stands for where `from` uses it: the value of a constant, or the type of a parameter. */
function declaration(from: ts.Node, name: string): ts.Node | null {
  for (let scope: ts.Node | undefined = from.parent; scope; scope = scope.parent) {
    if (ts.isFunctionLike(scope)) {
      const p = scope.parameters.find((q) => ts.isIdentifier(q.name) && q.name.text === name);
      if (p) return p.type ?? null;
    }
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue;
    for (const s of scope.statements) {
      if (!ts.isVariableStatement(s) || !(s.declarationList.flags & ts.NodeFlags.Const)) continue;
      const d = s.declarationList.declarations.find((q) => ts.isIdentifier(q.name) && q.name.text === name);
      if (d) return d.initializer ?? null;
    }
  }
  return null;
}

const join2 = (a: string[], b: string[] | null) => b && a.flatMap((x) => b.map((y) => x + y));

/**
 * Every text an expression can have: a condition gives two, a parameter of type
 * 'a' | 'b' gives two. Null when a part is only known at run time.
 */
function texts(node: ts.Node): string[] | null {
  if (ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) return [node.text];
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node)) return texts(node.expression);
  if (ts.isLiteralTypeNode(node)) return texts(node.literal);
  if (ts.isUnionTypeNode(node)) {
    const all = node.types.map(texts);
    return all.includes(null) ? null : (all as string[][]).flat();
  }
  if (ts.isConditionalExpression(node)) {
    const [a, b] = [texts(node.whenTrue), texts(node.whenFalse)];
    return a && b && [...a, ...b];
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const a = texts(node.left);
    return a && join2(a, texts(node.right));
  }
  if (ts.isTemplateExpression(node)) {
    let out: string[] | null = [node.head.text];
    for (const span of node.templateSpans) {
      out = out && join2(out, texts(span.expression));
      out = out && out.map((t) => t + span.literal.text);
    }
    return out;
  }
  if (ts.isIdentifier(node)) {
    const d = declaration(node, node.text);
    return d && texts(d);
  }
  if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression)) {
    let d = declaration(node, node.expression.text);
    if (d && ts.isAsExpression(d)) d = d.expression;
    if (!d || !ts.isObjectLiteralExpression(d)) return null;
    const p = d.properties.find((q) => ts.isPropertyAssignment(q) && q.name.getText() === node.name.text);
    return p && ts.isPropertyAssignment(p) ? texts(p.initializer) : null;
  }
  return null;
}

/** `query(…)` or `client.query(…)`, but not Hono's `c.req.query('name')`. */
function isDatabaseCall(node: ts.Node): node is ts.CallExpression {
  if (!ts.isCallExpression(node)) return false;
  const callee = node.expression;
  if (ts.isIdentifier(callee)) return callee.text === 'query';
  return ts.isPropertyAccessExpression(callee) && callee.name.text === 'query' && !/\breq$/.test(callee.expression.getText());
}

/**
 * `statements`: every statement a database call can send. `ddl`: strings that
 * change the schema. `unread`: calls whose text this reader cannot work out, so
 * nothing is left out in silence.
 */
export function sqlInFile(name: string, source: string): { statements: Statement[]; ddl: string[]; unread: string[] } {
  const statements: Statement[] = [];
  const ddl: string[] = [];
  const unread: string[] = [];
  const file = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true);
  const at = (node: ts.Node) => `src/${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
  const visit = (node: ts.Node): void => {
    if ((ts.isStringLiteralLike(node) || ts.isTemplateExpression(node)) && DDL.test(node.getText())) ddl.push(at(node));
    if (isDatabaseCall(node)) {
      const arg = node.arguments[0];
      const all = arg ? texts(arg) : null;
      if (!all) unread.push(at(node));
      else {
        for (const sql of all) {
          if (DML.test(sql)) statements.push({ where: at(arg), sql });
          else if (!TRANSACTION.test(sql) && !DDL.test(sql)) unread.push(at(node));
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return { statements, ddl, unread };
}

/** The same for every file of src/ except tests and services/db.ts, which passes statements on. */
export function sqlInSource() {
  const all = readdirSync(SRC, { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && !f.startsWith('invariants') && f !== join('services', 'db.ts'))
    .sort()
    .map((f) => sqlInFile(f, readFileSync(join(SRC, f), 'utf8')));
  return {
    statements: all.flatMap((r) => r.statements),
    ddl: all.flatMap((r) => r.ddl),
    unread: all.flatMap((r) => r.unread),
  };
}
