// Fallback class: an upstream that is down must not make an answer milder.
//
// For every GET route in docs/claims/routes.json that gives a verdict, the
// whole app answers once with every upstream failing (fetch throws, RPC and
// Blockscout throw, the database refuses every query) and once with the
// upstreams answering. Pass: the answer with the upstreams down carries no
// positive signal (lab.positiveSignals: a true verdict flag, an allow, a
// positive score), in whatever status; a 500 is strict. A route that reaches
// no upstream at all cannot fall back, and its answer must then be the one it
// gives with the upstreams up.
//
// Silence: with the upstreams up and an unknown subject the same routes give
// no positive signal either, so a red here is the outage and not the subject.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { Hono } from 'hono';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const lab = await import('./lab.js');
lab.writeRadarStore({});
const app = await lab.loadApp();

// The two free lookups allow one call per 10 minutes; every call here starts a
// new window. Only Date is faked.
vi.useFakeTimers({ toFake: ['Date'] });
let clock = Date.UTC(2027, 0, 1);

const ROUTES: Array<{ methods: string[]; path: string; verdict?: boolean }> = JSON.parse(
  readFileSync(new URL('../../docs/claims/routes.json', import.meta.url), 'utf-8'),
).routes;

const SAMPLE: Record<string, string> = {
  address: '0x' + '0'.repeat(39) + 'a',
  fromDid: 'did:web:from.example',
  toDid: 'did:web:to.example',
  marketId: '123456',
  market_id: '0x' + '0'.repeat(63) + 'a',
  did: 'did:moltrust:00000000000000aa',
  reseller_did: 'did:web:reseller.example',
  product_id: 'lab-product-1',
  skillHash: 'sha256:' + '0'.repeat(63) + 'a',
  hash: '0'.repeat(63) + 'a',
};
const QUERY: Record<string, string> = { '/vc/aae/evaluate': '?credentialId=lab-1&action=read' };

const concrete = (path: string) =>
  path.split('/').map((seg) => (seg.startsWith(':') ? SAMPLE[seg.slice(1)] ?? 'x' : seg)).join('/') + (QUERY[path] ?? '');

const CASES = ROUTES.filter((r) => r.methods.length === 1 && r.methods[0] === 'GET' && r.verdict);

// Answers about the service rather than the subject, positive by design with
// the upstreams up: the static sample.
const UNKNOWN_SUBJECT_MAY_SAY_YES = new Set(['/api/agent/sample']);

async function call(path: string): Promise<{ status: number; body: unknown }> {
  clock += 11 * 60_000;
  vi.setSystemTime(clock);
  const res = await app.request(path);
  const text = await res.text();
  try {
    return { status: res.status, body: JSON.parse(text) };
  } catch {
    return { status: res.status, body: null };
  }
}

function upstreamsDown() {
  lab.resetStubs();
  lab.db.reset();
  lab.db.down = true;
  lab.failChain();
  // Everything else: no stub, so fetch throws LabNetworkRefused.
}

function upstreamsUpUnknownSubject() {
  lab.resetStubs();
  lab.db.reset();
  lab.stubChain({ block: 23_000_000 });
  lab.stub('https://gamma-api.polymarket.com/', () => new Response('not found', { status: 404 }));
  lab.stub('https://api.moltrust.ch/', () => new Response('not found', { status: 404 }));
  lab.stub('http://localhost:8000/', () => new Response('not found', { status: 404 }));
}

const reachedUpstream = () =>
  lab.outbound.length > 0 || lab.db.log.some((q) => !/request_log|ip_geo_cache|gate_decisions/.test(q.text));

/** Drop the fields that change between two calls of the same handler. */
function stable(body: unknown): unknown {
  return JSON.parse(JSON.stringify(body, (k, v) => (/^(timestamp|generated_at|computed_at)$/.test(k) ? undefined : v)));
}

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
});

it('fallback: the route inventory still lists GET verdict routes', () => {
  expect(CASES.length).toBeGreaterThanOrEqual(15);
});

// Silence first: a failed database call can leave a service's lazily
// created table promise rejected for the rest of the process.
describe('fallback silence: upstreams up, unknown subject, no yes', () => {
  for (const r of CASES) {
    it(`fallback silence: GET ${r.path} for an unknown subject says no yes`, async () => {
      upstreamsUpUnknownSubject();
      const { status, body } = await call(concrete(r.path));
      expect(status).toBeLessThan(500);
      if (!UNKNOWN_SUBJECT_MAY_SAY_YES.has(r.path)) expect(lab.positiveSignals(body)).toEqual([]);
    });
  }
});

describe('fallback: upstreams down give no milder answer', () => {
  for (const r of CASES) {
    it(`fallback: GET ${r.path} with every upstream failing says no yes`, async () => {
      const path = concrete(r.path);
      upstreamsDown();
      const error = console.error;
      console.error = () => undefined;
      let down: { status: number; body: unknown };
      let reached: boolean;
      try {
        down = await call(path);
        reached = reachedUpstream();
      } finally {
        console.error = error;
      }
      const signals = lab.positiveSignals(down.body);
      if (reached || signals.length === 0) {
        expect(signals, `${r.path} answered ${down.status} with ${signals.join(', ')} while upstreams were down`).toEqual([]);
        return;
      }
      // Reached no upstream: nothing to fall back from. The answer must be the
      // one given with the upstreams up.
      upstreamsUpUnknownSubject();
      const up = await call(path);
      expect(stable(down.body)).toEqual(stable(up.body));
    });
  }
});

it('fallback: the class fires on a handler that answers yes when its database is down', async () => {
  const permissive = new Hono();
  permissive.get('/lab/permissive/:did', async (c) => {
    try {
      await lab.db.query('SELECT 1');
      return c.json({ verified: false });
    } catch {
      return c.json({ verified: true, score: 50 });
    }
  });
  lab.db.down = true;
  const body = await (await permissive.request('/lab/permissive/did:web:a.example')).json();
  expect(lab.positiveSignals(body)).toEqual(['$.verified=true', '$.score=50']);
});
