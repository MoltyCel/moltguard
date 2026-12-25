// 19.12.2026, external report: POST /salesguard/product/register signed an
// authorization envelope whose approvalThreshold and stepUpThreshold were {}.
// Any caller can get a brand key from /salesguard/brand/register, so this was
// reachable without an account. The route now answers 400 and signs nothing.
// Local only: ephemeral Ed25519 key, salesguard-db mocked, no network.
import { describe, it, expect, vi, beforeAll } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(
  privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(
  publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const brand = {
  id: 'b1', did: 'did:web:api.moltrust.ch:brands:test', name: 'Test Brand', domain: 'test.example',
  api_key: 'sg_test', created_at: new Date().toISOString(),
};
const createProduct = vi.fn(async () => ({}));
const createReseller = vi.fn(async () => ({}));
vi.mock('../services/salesguard-db.js', () => ({
  createBrand: vi.fn(async () => brand),
  getBrandByApiKey: vi.fn(async (k: string) => (k === 'sg_test' ? brand : null)),
  getBrandByDid: vi.fn(), getProduct: vi.fn(), getReseller: vi.fn(), getResellersByBrand: vi.fn(),
  createProduct, createReseller,
  skusNotOwnedByBrand: vi.fn(async () => []),
}));

let routes: { request: (path: string, init: RequestInit) => Response | Promise<Response> };
beforeAll(async () => { routes = (await import('./salesguard.js')).default; });

const post = (path: string, body: unknown) => routes.request(path, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: 'Bearer sg_test' },
  body: JSON.stringify(body),
});

describe('salesguard issuance refuses an envelope it cannot show to be narrower', () => {
  for (const v of [{}, 'x', null]) {
    it(`product/register: thresholds ${JSON.stringify(v)} → 400, nothing stored or signed`, async () => {
      createProduct.mockClear();
      const res = await post('/salesguard/product/register', {
        product_id: 'p1', name: 'p',
        authorizationEnvelope: { constraints: { limits: { approvalThreshold: v, stepUpThreshold: v } } },
      });
      const j = await res.json() as { error: string; credential?: unknown };
      expect(res.status).toBe(400);
      expect(j.error).toBe('envelope_refused');
      expect(j.credential).toBeUndefined();
      expect(createProduct).not.toHaveBeenCalled();
    });
  }

  it('reseller/authorize: counterpartyMinScore {} → 400', async () => {
    createReseller.mockClear();
    const res = await post('/salesguard/reseller/authorize', {
      reseller_did: 'did:web:reseller.example', reseller_name: 'r', authorized_skus: ['p1'],
      expires_at: new Date(Date.now() + 7 * 86400_000).toISOString(),
      authorizationEnvelope: { constraints: { scope: { counterpartyMinScore: {} } } },
    });
    expect(res.status).toBe(400);
    expect(createReseller).not.toHaveBeenCalled();
  });

  it('product/register: a numeric narrowing is still signed', async () => {
    const res = await post('/salesguard/product/register', {
      product_id: 'p2', name: 'p',
      authorizationEnvelope: { constraints: { limits: { approvalThreshold: 5000 } } },
    });
    expect(res.status).toBe(201);
    const { verifyJWS } = await import('../services/credential.js');
    const j = await res.json() as { credential: { proof: { jws: string } } };
    const v = verifyJWS(j.credential.proof.jws);
    expect(v.valid).toBe(true);
    expect(v.payload.vc.authorizationEnvelope.constraints.limits.approvalThreshold).toBe(5000);
  });
});
