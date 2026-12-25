// Invariant (docs/invariants/harness-login.md): the harness password cannot be
// guessed without limit, and no internal token is valid forever.
//
// The real handler, middleware, bcrypt check and client address rule run. Only
// the socket address and the clock are set by the test.
import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';
import { Hono } from 'hono';

import { authMiddleware, loginHandler, signJWT } from '../middleware/auth.js';

// Up to 100 bcrypt checks per test; the 5 s default is short on a busy machine.
vi.setConfig({ testTimeout: 60_000 });

const PASSWORD ='correct horse battery staple';
const MINUTE = 60_000;
const saved = { jwt: process.env.JWT_SECRET, hash: process.env.HARNESS_PASSWORD_HASH };

// Mounted as in src/index.ts and src/routes/harness.ts (checked below).
const app = new Hono();
app.use('/internal/*', authMiddleware);
app.post('/internal/auth/login', loginHandler);
app.get('/internal/harness/verticals', (c) => c.json({ ok: true }));

let clock = Date.now();

beforeAll(() => {
  process.env.JWT_SECRET = 'test-secret-value-32-bytes-or-more';
  process.env.HARNESS_PASSWORD_HASH = bcrypt.hashSync(PASSWORD, 4);
  vi.useFakeTimers({ toFake: ['Date'] });
});

afterAll(() => {
  vi.useRealTimers();
  if (saved.jwt === undefined) delete process.env.JWT_SECRET;
  else process.env.JWT_SECRET = saved.jwt;
  if (saved.hash === undefined) delete process.env.HARNESS_PASSWORD_HASH;
  else process.env.HARNESS_PASSWORD_HASH = saved.hash;
});

// An hour between tests: every lock of the previous test has run out.
beforeEach(() => {
  clock += 60 * MINUTE;
  vi.setSystemTime(clock);
});

type Sender = { peer?: string; headers?: Record<string, string> };

async function send(body: string, { peer = '127.0.0.1', headers = {} }: Sender): Promise<Response> {
  return app.request(
    '/internal/auth/login',
    { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body },
    { incoming: { socket: { remoteAddress: peer, remotePort: 40000, remoteFamily: 'IPv4' } } },
  );
}
const login = (password: unknown, sender: Sender) => send(JSON.stringify({ password }), sender);
/** A client behind the local reverse proxy. */
const client = (address: string): Sender => ({ headers: { 'X-Real-IP': address } });

async function statuses(count: number, sender: (i: number) => Sender): Promise<number[]> {
  const out: number[] = [];
  for (let i = 0; i < count; i++) out.push((await login(`guess-${i}`, sender(i))).status);
  return out;
}

describe('POST /internal/auth/login limits guessing', () => {
  it('answers the sixth wrong password from one address with 429 for 15 minutes', async () => {
    const from = client('198.51.100.1');
    expect(await statuses(6, () => from)).toEqual([401, 401, 401, 401, 401, 429]);

    const refused = await login('guess', from);
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get('Retry-After'))).toBe(15 * 60);

    // The right password does not lift the lock, otherwise it would confirm a guess.
    expect((await login(PASSWORD, from)).status).toBe(429);
    vi.setSystemTime(clock + 15 * MINUTE - 1000);
    expect((await login(PASSWORD, from)).status).toBe(429);
    vi.setSystemTime(clock + 15 * MINUTE);
    expect((await login(PASSWORD, from)).status).toBe(200);
  });

  it('leaves another address alone', async () => {
    await statuses(6, () => client('198.51.100.2'));
    expect((await login(PASSWORD, client('198.51.100.3'))).status).toBe(200);
  });

  it('counts requests sent at the same time', async () => {
    const all = await Promise.all(
      Array.from({ length: 20 }, (_, i) => login(`guess-${i}`, client('198.51.100.4'))),
    );
    expect(all.filter((r) => r.status === 401)).toHaveLength(5);
    expect(all.filter((r) => r.status === 429)).toHaveLength(15);
  });

  it('starts again at zero after a successful login', async () => {
    const from = client('198.51.100.5');
    await statuses(4, () => from);
    expect((await login(PASSWORD, from)).status).toBe(200);
    expect(await statuses(5, () => from)).toEqual([401, 401, 401, 401, 401]);
  });

  it('ignores forwarding headers from a peer that is not a trusted proxy', async () => {
    const rotating = (i: number): Sender => ({
      peer: '203.0.113.50',
      headers: { 'X-Real-IP': `198.51.100.${100 + i}`, 'X-Forwarded-For': `198.51.100.${100 + i}` },
    });
    expect((await statuses(6, rotating))[5]).toBe(429);
  });

  it('treats the addresses of one IPv6 /64 as one client', async () => {
    expect((await statuses(6, (i) => client(`2001:db8:1:2::${i + 1}`)))[5]).toBe(429);
    expect((await login(PASSWORD, client('2001:db8:1:3::1'))).status).toBe(200);
  });

  it('stops after 100 wrong passwords from any number of addresses', async () => {
    const seen = await statuses(101, (i) => client(`192.0.2.${i + 1}`));
    expect(seen.slice(0, 100).every((s) => s === 401)).toBe(true);
    expect(seen[100]).toBe(429);
    vi.setSystemTime(clock + 15 * MINUTE);
    expect((await login(PASSWORD, client('192.0.2.200'))).status).toBe(200);
  });

  it.each([
    ['no JSON', '{'],
    ['null', 'null'],
    ['a number', '{"password":12345}'],
    ['an empty password', '{"password":""}'],
  ])('refuses a body with %s and counts it', async (name, body) => {
    const from = client(`198.51.100.${200 + name.length}`);
    const seen: number[] = [];
    for (let i = 0; i < 6; i++) seen.push((await send(body, from)).status);
    expect(seen).toEqual([401, 401, 401, 401, 401, 429]);
  });
});

describe('internal tokens expire', () => {
  const call = (token: string) =>
    app.request('/internal/harness/verticals', { headers: { Authorization: `Bearer ${token}` } });
  const now = () => Math.floor(Date.now() / 1000);

  it('accepts the token of a login for 24 hours', async () => {
    const { token } = (await (await login(PASSWORD, client('198.51.100.6'))).json()) as { token: string };
    expect((await call(token)).status).toBe(200);
    vi.setSystemTime(clock + 24 * 60 * MINUTE + 1000);
    expect((await call(token)).status).toBe(401);
  });

  it.each([
    ['no exp', {}],
    ['exp null', { exp: null }],
    ['exp 0', { exp: 0 }],
    ['exp as text', { exp: '99999999999' }],
  ])('refuses a correctly signed token with %s', async (_name, claims) => {
    expect((await call(signJWT({ sub: 'harness-operator', iat: now(), ...claims }))).status).toBe(401);
  });
});

// --- the parts above are the parts that run --------------------------------

describe('source', () => {
  const src = fileURLToPath(new URL('..', import.meta.url));
  const files = readdirSync(src, { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
    .map((f) => ({ path: relative(src, join(src, f)), text: readFileSync(join(src, f), 'utf8') }));
  const using = (pattern: RegExp) => files.filter((f) => pattern.test(f.text)).map((f) => f.path);
  const read = (path: string) => files.find((f) => f.path === path)!.text;

  it('checks a password in one place, the throttled handler', () => {
    expect(using(/bcrypt\w*\.compare/)).toEqual(['middleware/auth.ts']);
    expect(read('middleware/auth.ts').match(/bcrypt\w*\.compare/g)).toHaveLength(1);
    // invariants/write-routes.ts names the handler as evidence and mounts nothing.
    expect(using(/\bloginHandler\b/).sort()).toEqual(['invariants/write-routes.ts', 'middleware/auth.ts', 'routes/harness.ts']);
  });

  it('signs internal tokens in one place, with exp', () => {
    expect(using(/\bsignJWT\(/)).toEqual(['middleware/auth.ts']);
    const calls = [...read('middleware/auth.ts').matchAll(/(?<!function )\bsignJWT\((.*)\)/g)];
    expect(calls).toHaveLength(1);
    expect(calls[0][1]).toMatch(/\bexp:/);
  });

  it('puts the token check in front of the harness routes', () => {
    const index = read('index.ts');
    const guard = index.indexOf("app.use('/internal/*', authMiddleware)");
    expect(guard).toBeGreaterThan(-1);
    expect(index.indexOf("app.route('/', harnessRoutes)")).toBeGreaterThan(guard);
  });
});
