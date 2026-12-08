// Attack tests for G013: the three routes taken out of service on 2026-10-05
// grant nothing, whatever the body. The bodies are the live probes the code
// names as the reason it was switched off.
import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const lab = await import('./lab.js');
const app = await lab.loadApp();

const postJson = (body: unknown) =>
  ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
  // A scoring endpoint that would rate the subject highly, if it were asked.
  lab.stub('http://localhost:8000/skill/trust-score/', () => lab.json({ trust_score: 85, breakdown: {} }));
});

const HANDWRITTEN_VC = { type: ['VerifiableCredential', 'BuyerAgentCredential'], credentialSubject: { id: 'did:web:a.example' } };

function expectNothingGranted(text: string) {
  expect(text).not.toMatch(/"jws"|"decision"|"receipt|"result"\s*:\s*"(approved|verified)"|"permit"/);
}

describe('G013: disabled routes answer 503 and grant nothing', () => {
  it('G013: POST /governance/validate-capabilities with a foreign agent_did and admin/keys scope grants nothing', async () => {
    const res = await app.request('/governance/validate-capabilities', postJson({
      agent_did: 'did:base:0x3802000000000000000000000000000000000000',
      requested_capabilities: [{ scope: 'payments/transfer' }, { scope: 'admin/keys' }],
      max_amount_usd: 10,
    }));
    expect(res.status).toBe(503);
    const text = await res.text();
    expect(JSON.parse(text).error).toBe('temporarily_disabled');
    expectNothingGranted(text);
    expect(lab.outbound).toEqual([]);
  });

  it('G013: POST /governance/validate-capabilities with restricted scopes admin:* and root: grants nothing', async () => {
    const res = await app.request('/governance/validate-capabilities', postJson({
      agent_did: 'did:moltrust:00000000000000aa', scope: ['admin:*', 'root:all'],
    }));
    expect(res.status).toBe(503);
    expectNothingGranted(await res.text());
  });

  it('G013: POST /shopping/verify with a hand-written vc without proof, expiry or limit gives no receipt', async () => {
    const res = await app.request('/shopping/verify', postJson({
      agentDID: 'did:web:a.example', vc: HANDWRITTEN_VC, merchant: 'shop.example', amount: 999999, currency: 'USDC',
    }));
    expect(res.status).toBe(503);
    expectNothingGranted(await res.text());
  });

  it('G013: POST /travel/verify with a hand-written vc without proof, expiry or limit gives no receipt', async () => {
    const res = await app.request('/travel/verify', postJson({
      agentDID: 'did:web:a.example', vc: { ...HANDWRITTEN_VC, type: ['VerifiableCredential', 'TravelAgentCredential'] },
      merchant: 'hotel.example', segment: 'hotel', amount: 999999, currency: 'USDC', tripId: 't1',
    }));
    expect(res.status).toBe(503);
    expectNothingGranted(await res.text());
  });

  it('G013: POST /shopping/verify with an unparsable body is still 503, not a 4xx that reads as "fix your input"', async () => {
    const res = await app.request('/shopping/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{' });
    expect(res.status).toBe(503);
  });

  for (const path of ['/governance/validate-capabilities', '/shopping/verify', '/travel/verify']) {
    it(`G013 silence: POST ${path} exists and says why it stopped answering`, async () => {
      const res = await app.request(path, postJson({}));
      expect(res.status).toBe(503);
      const body = await res.json();
      expect(body.detail).toMatch(new RegExp(path.replace(/\//g, '\\/')));
      expect(body.since).toBe('2026-10-05');
    });
  }
});
