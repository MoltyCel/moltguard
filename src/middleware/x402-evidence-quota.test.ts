// MolCheck on a plan key is paid from the receipt quota, not per call (ops
// BELEG-ZAEHLUNG-1216). The quota itself is moltrust-api's (POST /evidence/charge);
// here: when the middleware asks, what it sends, and what each answer leads to.
// Every refusal or failure of the quota leaves the call priced per call as before.
import { createHash } from 'node:crypto';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { Hono } from 'hono';

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

const queryMock = vi.fn();
vi.mock('../services/db.js', () => ({
  query: (text: string, params?: unknown[]) => queryMock(text, params),
  default: {},
}));
const settleMock = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({
  settle: (payload: unknown, requirements: unknown) => settleMock(payload, requirements),
}));

const { createX402Middleware } = await import('./x402.js');
const { EVIDENCE_CHARGE_URL, prepaidHeaders, PREPAID_HEADER, opId } =
  await import('../services/evidence-quota.js');
const { runMolCheck } = await import('../services/molcheck.js');

const app = new Hono();
app.use('*', createX402Middleware());
app.post('/api/molcheck/check', async (c) => c.json({
  verdict: 'DENY',
  record: { core: { enforce_version: '3.0' }, core_digest: 'sha256:' + 'ab'.repeat(32) },
  served: await c.req.text(),
}));

const KEY = 'mt_live_quota_key_000000000000000';
const BODY = '{"mandate":{"grants":[]},"transaction":{"to":"0xab"}}';
const UPGRADE = 'https://moltrust.ch/pricing?plan=verifier_usage#verifier';
const fetchMock = vi.fn();

function answer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function call(headers: Record<string, string> = {}, body: string = BODY) {
  return app.request('/api/molcheck/check', {
    method: 'POST', body, headers: { 'Content-Type': 'application/json', ...headers },
  });
}

beforeEach(() => {
  queryMock.mockReset();
  settleMock.mockReset();
  fetchMock.mockReset();
  queryMock.mockImplementation(async () => ({ rows: [], rowCount: 0 }));   // no agent plan, no free call
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env.MOLTRUST_INTERNAL_QUOTA_TOKEN;
});

describe('MolCheck paid from the receipt quota', () => {
  it('covered: served without x402, and the API was asked with the key, route and body hash', async () => {
    fetchMock.mockResolvedValue(answer(200, {
      covered: true, counted: true, plan: 'verifier_free', used: 17, limit: 10000 }));
    const res = await call({ 'X-API-Key': KEY });
    expect(res.status).toBe(200);
    expect((await res.json()).served).toBe(BODY);
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=receipt_quota');
    expect(res.headers.get('X-MolTrust-Evidence-Used')).toBe('17');
    expect(res.headers.get('X-MolTrust-Evidence-Limit')).toBe('10000');
    expect(settleMock).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(EVIDENCE_CHARGE_URL);
    expect(init.headers['X-API-Key']).toBe(KEY);
    expect(JSON.parse(init.body)).toEqual({
      route: 'POST /guard/api/molcheck/check',
      op: createHash('sha256').update(BODY).digest('hex'),
    });
  });

  it('quota used up on Free without a card: priced per call, the 402 names the next step', async () => {
    fetchMock.mockResolvedValue(answer(402, { error: 'evidence_quota_exhausted', upgrade: UPGRADE }));
    const res = await call({ 'X-API-Key': KEY });
    expect(res.status).toBe(402);
    expect(res.headers.get('PAYMENT-REQUIRED')).toBeTruthy();
    expect(res.headers.get('X-MolTrust-Evidence-Quota')).toBe('exhausted');
    expect(res.headers.get('X-MolTrust-Evidence-Upgrade')).toBe(UPGRADE);
  });

  it('key without an account: priced per call as before', async () => {
    fetchMock.mockResolvedValue(answer(403, { error: 'not_a_plan_key' }));
    const res = await call({ 'X-API-Key': KEY });
    expect(res.status).toBe(402);
    expect(res.headers.get('X-MolTrust-Evidence-Quota')).toBeNull();
  });

  it.each([
    ['unreachable', () => fetchMock.mockRejectedValue(new TypeError('fetch failed'))],
    ['500', () => fetchMock.mockResolvedValue(answer(500, {}))],
    ['200 without covered', () => fetchMock.mockResolvedValue(answer(200, { covered: false }))],
  ])('quota lookup %s: priced, never a free call', async (_name, arrange) => {
    arrange();
    const res = await call({ 'X-API-Key': KEY });
    expect(res.status).toBe(402);
    expect(res.headers.get('X-MolTrust-Charged')).toBeNull();
  });

  it('a payment header wins: the quota is not asked', async () => {
    const res = await call({ 'X-API-Key': KEY, 'X-PAYMENT': 'not-a-valid-payment' });
    expect(fetchMock).not.toHaveBeenCalledWith(EVIDENCE_CHARGE_URL, expect.anything());
    expect(res.status).not.toBe(200);
  });

  it('no key: the quota is not asked, 402 as before', async () => {
    const res = await call();
    expect(res.status).toBe(402);
    expect(fetchMock).not.toHaveBeenCalledWith(EVIDENCE_CHARGE_URL, expect.anything());
  });

  it('a body the handler refuses uses no receipt', async () => {
    const res = await call({ 'X-API-Key': KEY }, 'not json');
    expect(res.status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalledWith(EVIDENCE_CHARGE_URL, expect.anything());
  });
});

describe('the forwarded check carries the prepaid token', () => {
  it('token set: header sent upstream', async () => {
    process.env.MOLTRUST_INTERNAL_QUOTA_TOKEN = 'q'.repeat(48);
    const upstream = vi.fn().mockResolvedValue(answer(200, {
      verdict: 'PERMIT', record: { core_digest: 'sha256:' + 'cd'.repeat(32) } }));
    const r = await runMolCheck(BODY, upstream as unknown as typeof fetch);
    expect(r.ok).toBe(true);
    expect(upstream.mock.calls[0][1].headers[PREPAID_HEADER]).toBe('q'.repeat(48));
  });

  it.each([['unset', undefined], ['too short', 'short']])('token %s: no header', (_n, v) => {
    if (v !== undefined) process.env.MOLTRUST_INTERNAL_QUOTA_TOKEN = v;
    expect(prepaidHeaders()).toEqual({});
  });

  it('op id is the SHA-256 of the body', () => {
    expect(opId('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});
