// POST /salesguard/reseller/authorize signs an AuthorizedResellerCredential
// naming authorized_skus. A brand authorizes resellers for its own products
// only: every SKU must be a product registered by the authenticated brand.
// Ephemeral Ed25519 key, the real salesguard-db over a stubbed query, no network.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(
  privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(
  publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const brands = [
  { id: 'b1', did: 'did:web:api.moltrust.ch:brands:one', name: 'One', domain: 'one.example', api_key: 'sg_one' },
  { id: 'b2', did: 'did:web:api.moltrust.ch:brands:two', name: 'Two', domain: 'two.example', api_key: 'sg_two' },
];
// product_id -> brand_id
const products = new Map<string, string>([['own-1', 'b1'], ['own-2', 'b1'], ['two-1', 'b2']]);
let resellerRows = 0;

const query = vi.fn(async (text: string, params: any[] = []) => {
  if (text.includes('FROM brands WHERE api_key')) {
    const b = brands.find((x) => params[0].includes(x.api_key));
    return { rows: b ? [b] : [], rowCount: b ? 1 : 0 };
  }
  if (text.includes('FROM products WHERE brand_id')) {
    const [brandId, ids] = params as [string, string[]];
    const rows = ids.filter((id) => products.get(id) === brandId).map((product_id) => ({ product_id }));
    return { rows, rowCount: rows.length };
  }
  if (text.includes('INSERT INTO resellers')) { resellerRows++; return { rows: [{}], rowCount: 1 }; }
  throw new Error(`unexpected query: ${text.slice(0, 60)}`);
});
vi.mock('../services/db.js', () => ({ default: { query }, query }));

const { default: routes } = await import('./salesguard.js');

const authorize = async (skus: unknown, key = 'sg_one') => {
  const r = await routes.request('/salesguard/reseller/authorize', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
    body: JSON.stringify({
      reseller_did: 'did:web:reseller.example', reseller_name: 'r', authorized_skus: skus,
      expires_at: new Date(Date.now() + 7 * 86400_000).toISOString(),
    }),
  });
  return { status: r.status, body: (await r.json()) as any };
};

beforeEach(() => { resellerRows = 0; });

describe('reseller/authorize: SKUs belong to the authenticated brand', () => {
  it("a SKU of another brand: 403, nothing signed or stored", async () => {
    const r = await authorize(['two-1']);
    expect(r.status).toBe(403);
    expect(r.body.error).toBe('sku_not_owned');
    expect(r.body.credential).toBeUndefined();
    expect(resellerRows).toBe(0);
  });

  it('a SKU no brand registered: 403, nothing stored', async () => {
    const r = await authorize(['own-1', 'nobody-1']);
    expect(r.status).toBe(403);
    expect(r.body.skus).toEqual(['nobody-1']);
    expect(resellerRows).toBe(0);
  });

  it('a non-string SKU: 400, nothing stored', async () => {
    const r = await authorize([{ id: 'own-1' }]);
    expect(r.status).toBe(400);
    expect(resellerRows).toBe(0);
  });

  it('own SKUs: 201, credential signed and stored (no false refusal)', async () => {
    const r = await authorize(['own-1', 'own-2']);
    expect(r.status).toBe(201);
    expect(r.body.credential.credentialSubject.authorizedSkus).toEqual(['own-1', 'own-2']);
    expect(resellerRows).toBe(1);
  });

  it('the other brand can authorize its own SKU', async () => {
    const r = await authorize(['two-1'], 'sg_two');
    expect(r.status).toBe(201);
    expect(resellerRows).toBe(1);
  });
});
