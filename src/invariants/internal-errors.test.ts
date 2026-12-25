// Invariant (docs/invariants/internal-errors.md): the text of an error nobody
// anticipated leaves the process through the log only.
//
// Reads every source file with the TypeScript parser. In a catch block, in a
// `.catch(...)` callback and in `onError`, the caught error may be logged, may
// be asked for its class or a short code, and may be thrown on. Any other use
// is a finding: that is how `err.message` reached an answer in nineteen places.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { describe, it, expect } from 'vitest';

const ROOT = join(import.meta.dirname, '..');

// These take the error and put its text into the log only. `complain` is the
// throttled console.warn of services/gateLog.ts.
const LOGS = /^(console\.(error|warn|log|info)|logInternal|internalError|complain)$/;
// A class name or a short code. `message`, `stack`, `shortMessage`, `details` are text.
const CODES = new Set(['name', 'code', 'status', 'field']);

// Reviewed. Each entry names the reason; one that matches nothing fails below.
const REVIEWED: Record<string, string> = {
  'scripts/': 'command line tools: the text goes to the terminal of the operator',
  'middleware/moltrust-gate.ts':
    'vendored from @moltrust/x402; every text describes the token or the proof the caller sent, checked without network or database',
};

function ownErrorClasses(sources: [string, string][]): Set<string> {
  const names = new Set<string>();
  for (const [, text] of sources) {
    for (const m of text.matchAll(/\bclass\s+(\w+)\s+extends\s+\w*Error\b/g)) names.add(m[1]);
  }
  return names;
}

function findings(file: string, text: string, own: Set<string>): string[] {
  const src = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true);
  const out: string[] = [];

  // `if (e instanceof OwnError) { ... }`: that text was written for the caller.
  const isOwn = (cond: ts.Expression, v: string): boolean =>
    ts.isBinaryExpression(cond) && cond.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword
    && ts.isIdentifier(cond.left) && cond.left.text === v
    && ts.isIdentifier(cond.right) && own.has(cond.right.text);

  function allowed(id: ts.Identifier, scope: ts.Node): boolean {
    let child: ts.Node = id;
    let node: ts.Node = id.parent;
    while (ts.isAsExpression(node) || ts.isParenthesizedExpression(node) || ts.isNonNullExpression(node)) {
      child = node;
      node = node.parent;
    }
    if (ts.isPropertyAccessExpression(node) && node.expression === child && CODES.has(node.name.text)) return true;
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword) return true;
    if (ts.isThrowStatement(node)) return true;
    for (let at: ts.Node = id; at !== scope; at = at.parent) {
      const up = at.parent;
      if (ts.isCallExpression(up) && up.expression !== at && LOGS.test(up.expression.getText(src))) return true;
      if (ts.isIfStatement(up) && up.thenStatement === at && isOwn(up.expression, id.text)) return true;
    }
    return false;
  }

  function check(v: string, scope: ts.Node) {
    const walk = (n: ts.Node) => {
      if (ts.isIdentifier(n) && n.text === v
          && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n)
          && !(ts.isPropertyAssignment(n.parent) && n.parent.name === n)
          && !ts.isParameter(n.parent)
          && !allowed(n, scope)) {
        const line = src.getLineAndCharacterOfPosition(n.getStart(src)).line;
        out.push(`${file}:${line + 1}: ${text.split('\n')[line].trim()}`);
      }
      ts.forEachChild(n, walk);
    };
    walk(scope);
  }

  const visit = (n: ts.Node) => {
    if (ts.isCatchClause(n) && n.variableDeclaration && ts.isIdentifier(n.variableDeclaration.name)) {
      check(n.variableDeclaration.name.text, n.block);
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)
        && ['catch', 'onError'].includes(n.expression.name.text)) {
      const f = n.arguments[0];
      if (f && (ts.isArrowFunction(f) || ts.isFunctionExpression(f)) && f.parameters.length
          && ts.isIdentifier(f.parameters[0].name)) {
        // Walked from the callback, so that a body that is one expression counts too.
        check(f.parameters[0].name.text, f);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(src);
  return [...new Set(out)];
}

const sources = (readdirSync(ROOT, { recursive: true }) as string[])
  .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
  .map((f): [string, string] => [f, readFileSync(join(ROOT, f), 'utf8')]);
const own = ownErrorClasses(sources);

describe('the text of a caught error', () => {
  const reviewed = (f: string) => Object.keys(REVIEWED).find((r) => f.startsWith(r));

  it('goes to the log and nowhere else', () => {
    expect(sources.length).toBeGreaterThan(50);
    const found = sources.filter(([f]) => !reviewed(f)).flatMap(([f, t]) => findings(f, t, own));
    expect(found).toEqual([]);
  });

  it.each(Object.keys(REVIEWED))('%s still needs its exception', (entry) => {
    expect(sources.filter(([f]) => f.startsWith(entry)).flatMap(([f, t]) => findings(f, t, own))).not.toEqual([]);
  });
});

describe('the check itself', () => {
  const found = (body: string) => findings('x.ts', body, new Set(['OwnError']));

  it.each([
    ['message in an answer', 'try { f() } catch (e: any) { return c.json({ error: e.message }, 500) }'],
    ['optional chaining', 'try { f() } catch (e: any) { return c.json({ m: e?.message ?? "x" }, 500) }'],
    ['cast', 'try { f() } catch (e) { return { detail: (e as Error).message } }'],
    ['template', 'try { f() } catch (e) { return { detail: `failed: ${e}` } }'],
    ['String()', 'try { f() } catch (e) { last = String(e) }'],
    ['stack', 'try { f() } catch (e: any) { return c.text(e.stack) }'],
    ['the object', 'try { f() } catch (e) { return c.json(e) }'],
    ['a new error', 'try { f() } catch (e: any) { throw new Error(e.message) }'],
    ['a helper', 'try { f() } catch (e) { return reason(e) }'],
    ['logged and answered', 'try { f() } catch (e: any) { console.error(e); return c.json({ m: e.message }, 500) }'],
    ['a class that is not ours', 'try { f() } catch (e) { if (e instanceof TypeError) return c.json({ m: e.message }) }'],
    ['the else branch', 'try { f() } catch (e: any) { if (e instanceof OwnError) { g() } else { return e.message } }'],
    ['.catch callback', 'p.catch((e) => c.json({ m: e.message }))'],
    ['onError', 'app.onError((err, c) => c.json({ m: err.message }, 500))'],
  ])('fires: %s', (_name, body) => {
    expect(found(body)).toHaveLength(1);
  });

  it.each([
    ['internalError', "try { f() } catch (e) { return internalError(c, 'x', e) }"],
    ['id only', "try { f() } catch (e) { return { detail: `failed. Reference: ${logInternal('x', e)}` } }"],
    ['console', 'try { f() } catch (e: any) { console.error("x", e.message); return c.json({ error: "x" }, 500) }'],
    ['code and class', 'try { f() } catch (e: any) { if (e.code === "23505" || e?.name === "AbortError") return c.json({}, 409) }'],
    ['our own class', 'try { f() } catch (e: any) { if (e instanceof OwnError) { return c.json({ m: e.message }, e.status) } throw e }'],
    ['no variable', 'try { f() } catch { return c.json({ message: "bad" }, 400) }'],
    ['a message field of something else', 'try { f() } catch (e) { return c.json({ e: 1, message: body.message }) }'],
    ['.catch that logs', 'p.catch((e) => console.warn(e?.message))'],
  ])('is silent: %s', (_name, body) => {
    expect(found(body)).toEqual([]);
  });
});
