// 21.12.2026, external report: POST /vc/aae/evaluate answered `permitted`
// without `requiresStepUp` for amounts above the envelope's autonomousThreshold
// up to stepUpThreshold (101 to 1000 with the default 100/1000/10000).
// @moltrust/aae <= 1.1.0 never read autonomousThreshold; 1.1.1 does.
// Local only: db mocked, no network.
import { describe, it, expect, vi, beforeAll } from 'vitest';
import { defaultAAE } from '@moltrust/aae';

vi.mock('../services/db.js', () => ({ query: vi.fn(async () => ({ rows: [] })) }));

let routes: { request: (path: string, init: RequestInit) => Response | Promise<Response> };
beforeAll(async () => { routes = (await import('./aae.js')).default; });

const envelope = () => JSON.parse(JSON.stringify(
  defaultAAE('did:web:moltrust.ch', 'did:moltrust:bands0001', 'https://example.invalid/rev')));

async function evaluateAt(amount: number) {
  const res = await routes.request('/evaluate', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ authorizationEnvelope: envelope(), action: 'transfer', amount }),
  });
  expect(res.status).toBe(200);
  return res.json() as Promise<Record<string, unknown>>;
}

describe('POST /vc/aae/evaluate: amount bands of the default envelope (100/1000/10000)', () => {
  it('100 (= autonomousThreshold) stays autonomous', async () => {
    const r = await evaluateAt(100);
    expect(r).toMatchObject({ allowed: true, reason: 'permitted' });
    expect(r.requiresStepUp).toBeUndefined();
    expect(r.requiresHumanApproval).toBeUndefined();
  });

  for (const amount of [101, 500, 1000, 1001, 10000]) {
    it(`${amount} requires step-up`, async () => {
      const r = await evaluateAt(amount);
      expect(r).toMatchObject({ allowed: true, requiresStepUp: true });
      expect(r.requiresHumanApproval).toBeUndefined();
    });
  }

  it('10001 requires human approval', async () => {
    const r = await evaluateAt(10001);
    expect(r).toMatchObject({ allowed: true, requiresHumanApproval: true });
  });
});
