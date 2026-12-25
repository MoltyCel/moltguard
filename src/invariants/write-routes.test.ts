// Every write route mounted in src/index.ts is classified in
// src/invariants/write-routes.ts, no entry is stale, and every A/D entry names
// a recognised auth helper that the handler actually calls.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  WRITE_ROUTES, PENDING, checkWriteRoutes, scanWriteRoutes, type WriteEntry,
} from './write-routes.js';
import { stripComments } from './verdict-revocation.js';

const SRC = join(__dirname, '..');
const real = () => scanWriteRoutes(
  readFileSync(join(SRC, 'index.ts'), 'utf8'),
  (name) => readFileSync(join(SRC, 'routes', `${name}.ts`), 'utf8'),
);

describe('invariant: write routes are inventoried', () => {
  it('the scanner finds the mounted write routes', () => {
    const keys = real().map((r) => r.key);
    expect(keys.length).toBeGreaterThan(20);
    expect(keys).toContain('POST /vc/register-key');           // mounted under /vc
    expect(keys).toContain('POST /vc/prediction/issue');       // named export
    expect(keys).toContain('ALL /mcp');
  });

  it('src/index.ts matches the inventory', () => {
    expect(checkWriteRoutes(real(), WRITE_ROUTES)).toEqual([]);
  });

  it('pending entries carry only the neutral reason', () => {
    for (const [k, e] of Object.entries(WRITE_ROUTES)) {
      if (e.reason?.startsWith('pending')) expect(e.reason, k).toBe(PENDING);
    }
  });
});

// ── Synthetic fixtures: the check turns red and green for the right reasons ──

const INDEX = `
import a from './routes/a.js';
import b, { named } from './routes/b.js';
import { authMiddleware } from './middleware/auth.js';
const app = new Hono();
app.route('/', a);
app.route('/n', named);
app.use('/internal/*', authMiddleware);
app.route('/', b);
`;
const FILES: Record<string, string> = {
  a: `
const app = new Hono();
app.get('/read', (c) => c.json({}));
app.post('/owned', async (c) => { const pop = await requireHolderBinding(did, proof); });
app.post('/open', async (c) => c.json({}));
// app.post('/commented', async (c) => {});
export default app;
`,
  b: `
const app = new Hono();
export const named = new Hono();
app.post('/internal/job', async (c) => c.json({}));
app.post('/api/admin', authMiddleware, async (c) => c.json({}));
named.post('/issue', async (c) => { /* requireHolderBinding(did, proof) */ return c.json({}); });
export default app;
`,
};
const scan = (index = INDEX, files = FILES) => scanWriteRoutes(index, (n) => files[n]);
const GOOD: Record<string, WriteEntry> = {
  'POST /owned': { class: 'A', auth: ['requireHolderBinding'] },
  'POST /open': { class: 'C-public', reason: 'open by intent for the fixture' },
  'POST /internal/job': { class: 'D', auth: ['internal-jwt'] },
  'POST /api/admin': { class: 'D', auth: ['authMiddleware'] },
  'POST /n/issue': { class: 'R', reason: 'returns a value, stores nothing' },
};
const with_ = (k: string, e?: WriteEntry) => {
  const inv = { ...GOOD };
  if (e) inv[k] = e; else delete inv[k];
  return inv;
};

describe('write-route check: green cases', () => {
  it('a complete inventory is green; GET and commented-out routes are ignored', () => {
    expect(scan().map((r) => r.key).sort()).toEqual(Object.keys(GOOD).sort());
    expect(checkWriteRoutes(scan(), GOOD)).toEqual([]);
  });

  it('comment stripping keeps /internal/* and URLs in strings', () => {
    expect(stripComments(`app.use('/internal/*', m); x('https://a.example/b'); // gone`))
      .toBe(`app.use('/internal/*', m); x('https://a.example/b'); `);
  });
});

describe('write-route check: red cases', () => {
  it('a write route missing from the inventory', () => {
    expect(checkWriteRoutes(scan(), with_('POST /open')).join('\n')).toMatch(/POST \/open .*without classification/);
  });

  it('every write method counts', () => {
    for (const m of ['put', 'patch', 'delete', 'all']) {
      const files = { ...FILES, a: FILES.a.replace("app.get('/read'", `app.${m}('/read'`) };
      expect(checkWriteRoutes(scan(INDEX, files), GOOD).join('\n')).toContain(`${m.toUpperCase()} /read`);
    }
  });

  it('a stale entry', () => {
    const p = checkWriteRoutes(scan(), with_('POST /gone', { class: 'R', reason: 'no longer mounted anywhere' }));
    expect(p.join('\n')).toMatch(/POST \/gone: stale entry/);
  });

  it('an A entry without auth helpers', () => {
    expect(checkWriteRoutes(scan(), with_('POST /owned', { class: 'A' })).join('\n')).toMatch(/names no auth helper/);
  });

  it('an A entry whose helper the handler does not call', () => {
    const p = checkWriteRoutes(scan(), with_('POST /open', { class: 'A', auth: ['requireHolderBinding'] }));
    expect(p.join('\n')).toMatch(/POST \/open: requireHolderBinding is not called/);
  });

  it('a helper that only appears in a comment does not count', () => {
    const p = checkWriteRoutes(scan(), with_('POST /n/issue', { class: 'A', auth: ['requireHolderBinding'] }));
    expect(p.join('\n')).toMatch(/POST \/n\/issue: requireHolderBinding is not called/);
  });

  it('an unknown helper name', () => {
    const p = checkWriteRoutes(scan(), with_('POST /owned', { class: 'A', auth: ['looksSafe'] }));
    expect(p.join('\n')).toMatch(/looksSafe is not a recognised class A helper/);
  });

  it('an owner helper on a D entry', () => {
    const p = checkWriteRoutes(scan(), with_('POST /owned', { class: 'D', auth: ['requireHolderBinding'] }));
    expect(p.join('\n')).toMatch(/not a recognised class D helper/);
  });

  it('internal-jwt on a route mounted before the /internal/* middleware', () => {
    const index = INDEX.replace("app.use('/internal/*', authMiddleware);\n", '') + "app.use('/internal/*', authMiddleware);\n";
    expect(checkWriteRoutes(scan(index), GOOD).join('\n')).toMatch(/POST \/internal\/job: internal-jwt/);
  });

  it('C-public and R entries need a reason', () => {
    expect(checkWriteRoutes(scan(), with_('POST /open', { class: 'C-public' })).join('\n')).toMatch(/needs a reason/);
    expect(checkWriteRoutes(scan(), with_('POST /n/issue', { class: 'R' })).join('\n')).toMatch(/needs a reason/);
  });

  it('evidence that is not in the handler', () => {
    const p = checkWriteRoutes(scan(), with_('POST /open', { class: 'C-public', reason: 'open by intent here', evidence: ['rateLimit'] }));
    expect(p.join('\n')).toMatch(/evidence rateLimit is not in the handler/);
  });

  it('an unknown class', () => {
    const p = checkWriteRoutes(scan(), with_('POST /open', { class: 'B' as never, reason: 'x'.repeat(12) }));
    expect(p.join('\n')).toMatch(/unknown class B/);
  });
});
