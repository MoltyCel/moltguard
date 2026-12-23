// Class K6, finding K6-10 (ops KLASSEN-SWEEP-1219, 2026-12-19): the aeoess
// webhook checked the Ed25519 signature and nothing else. `timestamp` is in
// the signed payload but was never read, and no store remembered an event, so
// a signed tier-4 `grade_change` captured once could be posted again after a
// downgrade and lift the endorsement weight back to 0.9.
//
// The rule: a signed webhook is applied once, and only while it is fresh.
// Missing or unreadable timestamp -> 400; older or newer than five minutes ->
// 401; the same signed payload a second time -> 409, with nothing written.
// A failed write must not burn the event: the sender's retry still lands.
//
// The real route runs. The signature check and the database are stand-ins,
// so this test says nothing about the cryptography (aeoess-verify.ts does that).
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';

let sigValid = true;
vi.mock('../services/aeoess-verify.js', () => ({
  verifyAeoessSignature: async () => sigValid,
}));

type Call = { text: string; params: unknown[] };
let calls: Call[] = [];
let seen = new Set<string>();
let pendingSeen: string[] = [];
let failUpdate = false;

function run(text: string, params: unknown[] = []) {
  calls.push({ text, params });
  const t = text.trim();
  if (t === 'BEGIN') { pendingSeen = []; return { rows: [] }; }
  if (t === 'COMMIT') { pendingSeen = []; return { rows: [] }; }
  if (t === 'ROLLBACK') { for (const k of pendingSeen) seen.delete(k); pendingSeen = []; return { rows: [] }; }
  if (text.includes('CREATE TABLE IF NOT EXISTS')) return { rows: [] };
  if (text.includes('INSERT INTO aeoess_webhook_seen')) {
    const key = String(params[0]);
    if (seen.has(key)) return { rows: [], rowCount: 0 };
    seen.add(key);
    pendingSeen.push(key);
    return { rows: [{ ok: 1 }], rowCount: 1 };
  }
  if (text.includes('FROM did_bridges')) return { rows: [{ moltrust_did: 'did:moltrust:0000000000000001' }] };
  if (text.includes('UPDATE endorsements')) {
    if (failUpdate) throw new Error('deadlock detected');
    return { rows: [], rowCount: 1 };
  }
  return { rows: [], rowCount: 0 };
}

vi.mock('../services/db.js', () => ({
  query: async (text: string, params?: unknown[]) => run(text, params),
  default: {
    connect: async () => ({
      query: async (text: string, params?: unknown[]) => run(text, params),
      release: () => undefined,
    }),
  },
}));

const { default: webhooks } = await import('../routes/webhooks.js');
const app = new Hono();
app.route('/', webhooks);

function gradeChange(timestamp: unknown, level = 4) {
  const body: Record<string, unknown> = {
    event: 'grade_change',
    agent_id: 'aeoess-agent-1',
    new_tier: { level },
    signature: 'ab'.repeat(64),
  };
  if (timestamp !== undefined) body.timestamp = timestamp;
  return body;
}

async function post(body: unknown) {
  return app.request('/api/webhooks/aeoess', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

const updates = () => calls.filter((c) => c.text.includes('UPDATE endorsements')).length;
const isoAgo = (s: number) => new Date(Date.now() - s * 1000).toISOString();

beforeEach(() => {
  calls = [];
  seen = new Set();
  pendingSeen = [];
  sigValid = true;
  failUpdate = false;
});

describe('aeoess webhook: a signed event is applied once and only while fresh (K6-10)', () => {
  it('a fresh event is applied', async () => {
    const res = await post(gradeChange(isoAgo(5)));
    expect(res.status).toBe(200);
    expect(updates()).toBe(1);
  });

  it('the same signed event a second time is refused and writes nothing', async () => {
    const body = gradeChange(isoAgo(5));
    expect((await post(body)).status).toBe(200);
    const before = calls.length;
    const res = await post(body);
    expect(res.status).toBe(409);
    expect(updates()).toBe(1);
    expect(calls.slice(before).some((c) => c.text.includes('INSERT INTO webhook_events'))).toBe(false);
  });

  it('an event older than five minutes is refused', async () => {
    const res = await post(gradeChange(isoAgo(301)));
    expect(res.status).toBe(401);
    expect(updates()).toBe(0);
  });

  it('an event dated more than five minutes ahead is refused', async () => {
    const res = await post(gradeChange(isoAgo(-301)));
    expect(res.status).toBe(401);
    expect(updates()).toBe(0);
  });

  it('an event without a timestamp is refused', async () => {
    const res = await post(gradeChange(undefined));
    expect(res.status).toBe(400);
    expect(updates()).toBe(0);
  });

  it('an unreadable timestamp is refused', async () => {
    for (const ts of ['yesterday', '', null, true, {}, [1]]) {
      calls = [];
      const res = await post(gradeChange(ts));
      expect(res.status).toBe(400);
      expect(updates()).toBe(0);
    }
  });

  it('epoch seconds and epoch milliseconds are read as the same instant', async () => {
    const now = Date.now();
    expect((await post(gradeChange(Math.floor(now / 1000) - 10))).status).toBe(200);
    expect((await post(gradeChange(now - 20_000, 3))).status).toBe(200);
    expect((await post(gradeChange(String(Math.floor(now / 1000) - 30), 2))).status).toBe(200);
    expect(updates()).toBe(3);
  });

  it('a failed write does not burn the event: the retry is applied', async () => {
    const body = gradeChange(isoAgo(5));
    failUpdate = true;
    expect((await post(body)).status).toBe(500);
    failUpdate = false;
    const res = await post(body);
    expect(res.status).toBe(200);
    expect(updates()).toBe(2);
  });

  it('a bad signature is refused before any freshness or replay bookkeeping', async () => {
    sigValid = false;
    const res = await post(gradeChange(isoAgo(5)));
    expect(res.status).toBe(401);
    expect(calls.length).toBe(0);
  });
});
