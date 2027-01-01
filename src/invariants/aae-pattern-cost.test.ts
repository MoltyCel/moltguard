// Enforces docs/invariants/aae-pattern-cost.md. Local only: db mocked, no network.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { defaultAAE, evaluate } from '@moltrust/aae';

vi.mock('../services/db.js', () => ({ query: vi.fn(async () => ({ rows: [] })), default: { connect: vi.fn() } }));

const routes = (await import('../routes/aae.js')).default;
const lib: any = await import('../lib/aae.js');

const SRC = join(__dirname, '..');

function envelope(change: (aae: any) => void = () => {}): any {
  const aae = JSON.parse(JSON.stringify(
    defaultAAE('did:web:moltrust.ch', 'did:moltrust:pattern0001', 'https://example.invalid/rev')));
  change(aae);
  return aae;
}

async function post(authorizationEnvelope: unknown, action: string, resource?: string) {
  const started = performance.now();
  const res = await routes.request('/evaluate', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ authorizationEnvelope, action, resource }),
  });
  return { status: res.status, body: await res.json() as any, ms: performance.now() - started };
}

describe('rule 1: one way to a verdict', () => {
  it('only lib/aae.ts takes evaluate from @moltrust/aae', () => {
    const files = (readdirSync(SRC, { recursive: true }) as string[])
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
    const from = /(?:import|export)\s+(?!type\b)([^;'"]*?)\s+from\s+['"]@moltrust\/aae['"]|(?:import|require)\(\s*['"]@moltrust\/aae['"]/g;
    const takes = files.filter((f) => [...readFileSync(join(SRC, f), 'utf8').matchAll(from)]
      .some((m) => m[1] === undefined || /\bevaluate\b|\*/.test(m[1])));
    expect(takes).toEqual([join('lib', 'aae.ts')]);
  });
});

describe('rule 2: cost', () => {
  const pattern = '**a'.repeat(4) + 'b';
  const value = 'a'.repeat(200);
  const LISTS: [string, (aae: any) => void, string][] = [
    ['allowedActions', (a) => { a.mandate.allowedActions = [pattern]; }, 'action_not_in_allowedActions'],
    ['deniedActions', (a) => { a.mandate.deniedActions = [pattern]; }, 'permitted'],
    ['resources', (a) => { a.mandate.resources = [pattern]; }, 'resource_not_in_scope'],
    ['toolAllowlist', (a) => { a.constraints.obligations = { toolAllowlist: [pattern] }; }, 'tool_not_in_allowlist'],
  ];
  it.each(LISTS)('%s with several wildcards', async (_name, change, reason) => {
    const r = await post(envelope(change), value, value);
    expect(r.status).toBe(200);
    expect(r.body.reason).toBe(reason);
    expect(r.ms).toBeLessThan(500);
  }, 60_000);

  it('the largest input that is accepted', async () => {
    const r = await post(envelope((a) => { a.mandate.allowedActions = ['**a'.repeat(5461)]; }), 'a'.repeat(2047) + 'b');
    expect(r.status).toBe(200);
    expect(r.ms).toBeLessThan(2000);
  }, 60_000);

  it.each([
    ['a long action', () => post(envelope(), 'a'.repeat(2049))],
    ['a long resource', () => post(envelope(), 'a', 'a'.repeat(2049))],
    ['long patterns', () => post(envelope((a) => { a.mandate.allowedActions = Array(20).fill('a'.repeat(1000)); }), 'a')],
    ['a list that is a string', () => post(envelope((a) => { a.mandate.allowedActions = 'a'; }), 'a')],
    ['a list with a number', () => post(envelope((a) => { a.mandate.deniedActions = [1]; }), 'a')],
  ])('%s is a 400', async (_name, ask) => {
    expect(await ask()).toMatchObject({ status: 400, body: { error: 'invalid_field' } });
  });
});

describe('rule 3: the same verdict as the library', () => {
  it('over generated patterns and values', () => {
    let seed = 20270101;
    const next = (n: number) => {
      seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
      return (seed >> 8) % n;
    };
    const word = (parts: string[], n: number) => Array.from({ length: next(n + 1) }, () => parts[next(parts.length)]).join('');
    const pattern = () => word(['a', 'b', '/', '*', '**', '.', '{'], 5);
    const value = () => word(['a', 'b', '/', '.', '{'], 5) || 'a';
    const list = () => Array.from({ length: next(3) }, pattern);
    const seen: Record<string, number> = {};
    for (let i = 0; i < 20_000; i++) {
      const aae = envelope((a) => {
        a.mandate.allowedActions = next(3) ? ['**'] : [...list(), pattern()];
        if (next(2)) a.mandate.deniedActions = list();
        if (next(2)) a.mandate.resources = list();
        if (next(2)) a.constraints.obligations = { toolAllowlist: list() };
      });
      const ctx = { action: value(), resource: next(2) ? value() : undefined, amount: next(2) ? 500 : undefined };
      const want = evaluate(aae, ctx);
      seen[want.reason] = (seen[want.reason] ?? 0) + 1;
      expect({ aae, ctx, got: lib.evaluateAAE(aae, ctx) }).toEqual({ aae, ctx, got: want });
    }
    for (const reason of ['permitted', 'allowed_with_step_up', 'action_not_in_allowedActions',
      'action_in_deniedActions', 'resource_not_in_scope', 'tool_not_in_allowlist']) {
      expect(seen[reason], reason).toBeGreaterThan(100);
    }
  }, 60_000);
});
