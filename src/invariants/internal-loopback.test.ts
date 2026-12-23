// Invariant (docs/invariants/internal-loopback.md): MoltGuard listens on
// 127.0.0.1 only, and what it sends to moltrust-api in plain HTTP stays on
// 127.0.0.1.
//
// The real entry point runs and binds a real socket. For the outgoing calls the
// real modules run; only fetch is replaced, and it records where a call went.
import { describe, it, expect, beforeEach, afterEach, afterAll, vi } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';

const servers: Server[] = [];
vi.mock('@hono/node-server', async (original) => {
  const real = await original<typeof import('@hono/node-server')>();
  return {
    ...real,
    serve: (...args: Parameters<typeof real.serve>) => {
      const server = real.serve(...args);
      servers.push(server as Server);
      return server;
    },
  };
});

const TOKEN = 'q'.repeat(48);
const OPERATOR = 'did:moltrust:0123456789abcdef';
const VERDICT = { verdict: 'ALLOW', record: { core_digest: 'sha256:' + '0'.repeat(64) } };

type Call = { url: URL; headers: Record<string, string> };
const calls: Call[] = [];
const recorder = (async (url: string | URL, init?: RequestInit) => {
  calls.push({ url: new URL(url), headers: { ...(init?.headers as Record<string, string>) } });
  return new Response(JSON.stringify({ ...VERDICT, covered: true, trust_score: 50 }), { status: 200 });
}) as typeof fetch;

beforeEach(() => {
  calls.length = 0;
  vi.resetModules();
  vi.stubEnv('MOLTRUST_INTERNAL_QUOTA_TOKEN', TOKEN);
  vi.stubEnv('MOLTRUST_GATE_OPERATOR_DID', OPERATOR);
  vi.stubGlobal('fetch', recorder);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});
afterAll(() => {
  for (const s of servers) s.close();
});

describe('the listener', () => {
  it('is bound to 127.0.0.1 and nothing else', async () => {
    vi.stubEnv('PORT', '0');
    vi.stubEnv('JWT_SECRET', 'test-secret-value-32-bytes-or-more');
    vi.stubEnv('HARNESS_PASSWORD_HASH', 'unused-here');
    // A HOST in the environment must not widen the bind.
    vi.stubEnv('HOST', '0.0.0.0');
    await import('../index.js');
    expect(servers).toHaveLength(1);
    const [server] = servers;
    if (!server.listening) await new Promise((r) => server.once('listening', r));
    expect((server.address() as AddressInfo).address).toBe('127.0.0.1');
  }, 60_000);
});

describe('calls to moltrust-api', () => {
  it('name 127.0.0.1, not localhost, which may resolve to ::1', async () => {
    const { fetchTrustScore } = await import('../routes/governance.js');
    const { getEcosystemTrustScore } = await import('../services/skill.js');
    await fetchTrustScore(OPERATOR);
    await getEcosystemTrustScore(OPERATOR);
    expect(calls.map((c) => c.url.host)).toEqual(['127.0.0.1:8000', '127.0.0.1:8000']);
  }, 60_000);

  it('carry the internal token and the API key to 127.0.0.1 by default', async () => {
    const { runMolCheck } = await import('../services/molcheck.js');
    const { chargeFromQuota } = await import('../services/evidence-quota.js');
    await runMolCheck('{}', recorder);
    await chargeFromQuota('mt_test', 'POST /api/molcheck/check', '{}', recorder);
    expect(calls.map((c) => c.url.href)).toEqual([
      'http://127.0.0.1:8000/enforce/check', 'http://127.0.0.1:8000/evidence/charge',
    ]);
    expect(calls[0].headers['X-MolTrust-Quota-Prepaid']).toBe(TOKEN);
    expect(calls[1].headers['X-API-Key']).toBe('mt_test');
  });
});

// The two addresses can be set in the environment.
const OVERRIDES = [
  ['MOLCHECK_UPSTREAM_URL', '/enforce/check', async () => {
    const { runMolCheck } = await import('../services/molcheck.js');
    await runMolCheck('{}', recorder);
  }],
  ['EVIDENCE_CHARGE_URL', '/evidence/charge', async () => {
    const { chargeFromQuota } = await import('../services/evidence-quota.js');
    await chargeFromQuota('mt_test', 'POST /api/molcheck/check', '{}', recorder);
  }],
] as const;

describe.each(OVERRIDES)('%s', (name, path, call) => {
  it.each([
    `http://10.0.0.5:8000${path}`,
    `http://api.moltrust.ch${path}`,
    `http://127.0.0.1.example.com${path}`,
    `http://127.0.0.1@example.com${path}`,
    `ftp://127.0.0.1${path}`,
    'not a url',
  ])('set to %s stops the start, and nothing is sent', async (value) => {
    vi.stubEnv(name, value);
    await expect(call()).rejects.toThrow(name);
    expect(calls).toEqual([]);
  });

  it.each([
    [`http://127.0.0.1:8123${path}`, `http://127.0.0.1:8123${path}`],
    [`http://localhost:8123${path}`, `http://127.0.0.1:8123${path}`],
    [`https://api.moltrust.ch${path}`, `https://api.moltrust.ch${path}`],
  ])('set to %s is used as %s', async (value, used) => {
    vi.stubEnv(name, value);
    await call();
    expect(calls.map((c) => c.url.href)).toEqual([used]);
  });
});

describe('the source', () => {
  const root = join(import.meta.dirname, '..');
  const files = (readdirSync(root, { recursive: true }) as string[])
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
    .map((f) => [f, readFileSync(join(root, f), 'utf8')] as const);
  const having = (re: RegExp) => files.filter(([, text]) => re.test(text)).map(([f]) => f).sort();

  it('writes the address of moltrust-api in one file', () => {
    expect(having(/['"`]https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/)).toEqual(['lib/internal-api.ts']);
  });

  it('attaches the internal token in one file', () => {
    expect(having(/\bprepaidHeaders\(\)[,\s}]/)).toEqual(['services/molcheck.ts']);
  });

  it('opens one listener', () => {
    expect(having(/\bserve\(|\.listen\(/)).toEqual(['index.ts']);
  });
});
