// Class K4 (ops KLASSEN-SWEEP-1219, 19.12.2026): a request value reaches a
// comparison or a signed credential before its type and range are checked.
// JavaScript compares any type with `<` and `>`: `{} < 1` and `{} > 90` are
// both false and NaN is false against everything, so a range check without a
// type check lets every non-number through. JSON.parse turns 1e309 into
// Infinity, which JSON.stringify later signs as null.
//
// One hostile list, fed into the envelope narrowing and into every issuing or
// deciding route that takes a number. Each must answer with a refusal and sign
// nothing. Local only: database, holder binding and signer are stubbed.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { buildDefaultAAE, narrowAAE, WideningError } from './aae.js';
import type { AAE } from './aae.js';

// Each entry is the JSON text a client puts on the wire, so NaN and the
// infinities arrive as the tokens a hostile client sends (JSON.parse refuses
// those, 1e309 it turns into Infinity), and as the value narrowAAE receives.
const HOSTILE: Array<{ name: string; json: string; value: unknown }> = [
  { name: '{}', json: '{}', value: {} },
  { name: '[]', json: '[]', value: [] },
  { name: '"x"', json: '"x"', value: 'x' },
  { name: '"nan"', json: '"nan"', value: 'nan' },
  { name: 'NaN', json: 'NaN', value: NaN },
  { name: 'Infinity', json: 'Infinity', value: Infinity },
  { name: '-Infinity', json: '-Infinity', value: -Infinity },
  { name: '1e309', json: '1e309', value: JSON.parse('1e309') },
  { name: '-1', json: '-1', value: -1 },
  { name: 'true', json: 'true', value: true },
];

// --- stubs -----------------------------------------------------------------------

const signed: unknown[] = [];
vi.mock('../services/credential.js', async (orig) => ({
  ...(await orig<typeof import('../services/credential.js')>()),
  createJWS: vi.fn(async (payload: unknown) => { signed.push(payload); return 'header.payload.signature'; }),
}));

vi.mock('../services/challenge.js', async (orig) => ({
  ...(await orig<typeof import('../services/challenge.js')>()),
  requireHolderBinding: vi.fn(async () => ({ ok: true })),
}));

let storedEnvelope: AAE | null = null;
vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async () => ({ rows: [], rowCount: 0 })),
}));
// What the lookup answers is covered by routes/aae.evaluate.test.ts; here only
// the numbers next to a found envelope are under test.
vi.mock('../services/envelope-lookup.js', () => ({
  lookupEnvelope: vi.fn(async (credentialId: string, did: string) =>
    ({ ok: true, credentialId, did, authorizationEnvelope: storedEnvelope })),
}));

const brand = { id: 'b1', did: 'did:web:api.moltrust.ch:brands:k4', name: 'K4 Brand',
  domain: 'k4.example', api_key: 'sg_k4', created_at: new Date().toISOString() };
const createReseller = vi.fn(async () => ({}));
vi.mock('../services/salesguard-db.js', () => ({
  createBrand: vi.fn(async () => brand),
  getBrandByApiKey: vi.fn(async (k: string) => (k === 'sg_k4' ? brand : null)),
  getBrandByDid: vi.fn(), getProduct: vi.fn(), getReseller: vi.fn(), getResellersByBrand: vi.fn(),
  createProduct: vi.fn(async () => ({})), createReseller,
  skusNotOwnedByBrand: vi.fn(async () => []),
}));

const { default: shopping } = await import('../routes/shopping.js');
const { default: travel } = await import('../routes/travel.js');
const { default: salesguard } = await import('../routes/salesguard.js');
const { default: aae } = await import('../routes/aae.js');

type App = { request: (path: string, init?: RequestInit) => Response | Promise<Response> };

// The body as JSON text with `field` set to the raw token.
function bodyWith(base: Record<string, unknown>, field: string, json: string): string {
  return JSON.stringify({ ...base, [field]: '__K4__' }).replace('"__K4__"', json);
}

async function post(app: App, path: string, text: string, headers: Record<string, string> = {}) {
  const r = await app.request(path, {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: text,
  });
  return { status: r.status, body: (await r.json()) as any };
}

beforeEach(() => {
  signed.length = 0;
  createReseller.mockClear();
  storedEnvelope = null;
});

// --- narrowAAE: regression guard for the envelope fields ---------------------------

describe('narrowAAE refuses every hostile value in a numeric field', () => {
  const base = () => {
    const b = buildDefaultAAE('did:web:moltrust.ch', 'did:web:k4.probe', 86400, ['*']);
    b.constraints.scope = { counterpartyMinScore: 50 };
    b.constraints.obligations = { requireHumanApprovalAbove: 100 };
    return b;
  };
  const at = (path: string, v: unknown) =>
    path.split('.').reduceRight<unknown>((acc, k) => ({ [k]: acc }), v) as Partial<AAE>;
  const fields = [
    'constraints.limits.autonomousThreshold', 'constraints.limits.stepUpThreshold',
    'constraints.limits.approvalThreshold', 'constraints.limits.maxTransactionsPerHour',
    'constraints.duration.ttl', 'constraints.duration.maxSessionDuration',
    'constraints.scope.counterpartyMinScore', 'constraints.obligations.requireHumanApprovalAbove',
    'mandate.delegation.maxSubAgents', 'mandate.delegation.maxDepth',
  ];
  // -1 is left out here: for an at-most field a lower number is a narrowing, and
  // the envelope takes it. It is a range question for the routes below.
  const vectors = HOSTILE.filter((h) => h.name !== '-1');
  for (const f of fields) {
    for (const h of vectors) {
      it(`${f} = ${h.name} → WideningError`, () => {
        expect(() => narrowAAE(base(), at(f, h.value))).toThrow(WideningError);
      });
    }
  }

  it('-1 below a minimum score is refused (atLeast)', () => {
    expect(() => narrowAAE(base(), at('constraints.scope.counterpartyMinScore', -1)))
      .toThrow(WideningError);
  });

  it('control: a finite lower threshold is still taken', () => {
    const out = narrowAAE(base(), at('constraints.limits.approvalThreshold', 5000));
    expect(out.constraints.limits.approvalThreshold).toBe(5000);
  });
});

// --- issuing routes ------------------------------------------------------------------

const BUYER = { agentDID: 'did:moltrust:k4buyer000000001', humanDID: 'did:moltrust:k4human000000001',
  proof: { nonce: 'n', signatureB64url: 's' } };
const TRAVEL = { agentDID: 'did:moltrust:k4travel00000001', principalDID: 'did:moltrust:k4princ000000001',
  travelers: [{ name: 'K4 Traveler' }], proof: { nonce: 'n', signatureB64url: 's' } };

const ISSUE_CASES: Array<{ route: string; app: App; base: Record<string, unknown>; fields: string[] }> = [
  { route: '/vc/buyer-agent/issue', app: shopping, base: BUYER,
    fields: ['spendLimit', 'validDays', 'maxTransactionsPerDay'] },
  { route: '/vc/travel-agent/issue', app: travel, base: TRAVEL,
    fields: ['spendLimit', 'validDays', 'maxTransactionsPerDay', 'hotelMaxStarRating',
             'advanceBookingDays'] },
];

for (const { route, app, base, fields } of ISSUE_CASES) {
  describe(`POST ${route}`, () => {
    it('control: the defaults are signed once', async () => {
      const r = await post(app, route, JSON.stringify(base));
      expect(r.status).toBe(201);
      expect(signed).toHaveLength(1);
    });

    for (const f of fields) {
      for (const h of HOSTILE) {
        it(`${f} = ${h.name} → 400, nothing signed`, async () => {
          const r = await post(app, route, bodyWith(base, f, h.json));
          expect(r.status).toBe(400);
          expect(signed).toHaveLength(0);
        });
      }
    }
  });
}

// --- salesguard reseller authorization --------------------------------------------------

describe('POST /salesguard/reseller/authorize', () => {
  const day = 86_400_000;
  const RESELLER = { reseller_did: 'did:web:reseller.k4.example', reseller_name: 'r',
    authorized_skus: ['sku-1'], expires_at: new Date(Date.now() + 30 * day).toISOString() };
  const auth = { authorization: 'Bearer sg_k4' };
  const send = (body: Record<string, unknown>) =>
    post(salesguard, '/salesguard/reseller/authorize', JSON.stringify(body), auth);

  it('control: a 30-day authorization is signed once and stored', async () => {
    const r = await send(RESELLER);
    expect(r.status).toBe(201);
    expect(signed).toHaveLength(1);
    expect(createReseller).toHaveBeenCalledTimes(1);
  });

  const badExpiry: Array<[string, unknown]> = [
    ['beyond two years', new Date(Date.now() + 800 * day).toISOString()],
    ['year 275000', '+275000-01-01T00:00:00.000Z'],
    ['date only, no offset', '2027-06-01'],
    ['no offset', '2027-06-01T00:00:00'],
    ['not a date', 'soon'],
    ['a number', Date.now() + 30 * day],
    ['an object', {}],
  ];
  for (const [label, v] of badExpiry) {
    it(`expires_at ${label} → 400, nothing signed or stored`, async () => {
      const r = await send({ ...RESELLER, expires_at: v });
      expect(r.status).toBe(400);
      expect(signed).toHaveLength(0);
      expect(createReseller).not.toHaveBeenCalled();
    });
  }

  // "x" and "nan" are valid SKU strings; every other entry is not a string.
  for (const h of HOSTILE.filter((v) => typeof v.value !== 'string')) {
    it(`authorized_skus [${h.name}] → 400, nothing signed`, async () => {
      const r = await post(salesguard, '/salesguard/reseller/authorize',
        bodyWith(RESELLER, 'authorized_skus', `[${h.json}]`), auth);
      expect(r.status).toBe(400);
      expect(signed).toHaveLength(0);
    });
  }

  it('a past instant is accepted: a brand ends an authorization with it', async () => {
    const r = await send({ ...RESELLER, expires_at: new Date(Date.now() - day).toISOString() });
    expect(r.status).toBe(201);
  });

  it('an offset other than Z is read as that instant', async () => {
    const t = new Date(Date.now() + 10 * day);
    const iso = t.toISOString().replace(/\.\d+Z$/, '+00:00');
    const r = await send({ ...RESELLER, expires_at: iso });
    expect(r.status).toBe(201);
  });
});

// --- the deciding route: /vc/aae/evaluate --------------------------------------------------

describe('/vc/aae/evaluate refuses an amount or score that is not a finite number', () => {
  const envelope = () => buildDefaultAAE('did:web:moltrust.ch', 'did:web:k4.probe', 86400, ['*']);

  for (const f of ['amount', 'counterpartyScore']) {
    for (const h of HOSTILE) {
      it(`POST ${f} = ${h.name} → 400`, async () => {
        const r = await post(aae, '/evaluate',
          bodyWith({ authorizationEnvelope: envelope(), action: 'pay' }, f, h.json));
        expect(r.status).toBe(400);
        expect(r.body.error).toBeDefined();
      });
    }
  }

  const query: Array<[string, string]> = [
    ['amount', 'abc'], ['amount', '$5000'], ['amount', 'NaN'], ['amount', 'Infinity'],
    ['amount', '1e309'], ['amount', '-1'], ['amount', '0x10'],
    ['counterpartyScore', 'abc'], ['counterpartyScore', '101'], ['counterpartyScore', '-5'],
    ['counterpartyScore', 'NaN'],
  ];
  for (const [f, v] of query) {
    it(`GET ${f}=${v} → 400`, async () => {
      storedEnvelope = envelope();
      const r = await aae.request(`/evaluate?credentialId=c1&did=did:web:k4.probe&action=pay&${f}=${encodeURIComponent(v)}`);
      expect(r.status).toBe(400);
      expect((await r.json() as any).error).toBe('invalid_param');
    });
  }

  it('control: finite values are evaluated (GET and POST)', async () => {
    storedEnvelope = envelope();
    const g = await aae.request('/evaluate?credentialId=c1&did=did:web:k4.probe&action=pay&amount=12.5&counterpartyScore=70');
    expect(g.status).toBe(200);
    const p = await post(aae, '/evaluate', JSON.stringify(
      { authorizationEnvelope: envelope(), action: 'pay', amount: 12.5, counterpartyScore: 70 }));
    expect(p.status).toBe(200);
  });
});
