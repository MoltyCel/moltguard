// 21.12.2026, external report: GET /salesguard/reseller/verify/:did answered with
// the newest authorization row for the DID across all brands. Any holder of a
// brand key (free from /salesguard/brand/register) could replace what the public
// check says about a reseller another brand had authorized: an expired row made
// it "not authorized", a live row made it answer with the caller's brand and SKUs.
//
// salesguard-db is replaced by an in-memory table. getReseller keeps the
// semantics of its old SQL (newest row, no brand filter, LIMIT 1);
// getResellerAuthorizations returns the newest row of each brand, optionally of
// one brand only. The real SQL runs in src/invariants/reseller-verify-per-brand.test.ts.
// Local only: ephemeral Ed25519 key, no network.
import { describe, it, expect, vi, beforeAll, beforeEach } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(
  privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(
  publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

type Brand = { id: string; did: string; name: string; domain: string; api_key: string };
const brandA: Brand = { id: 'a', did: 'did:web:api.moltrust.ch:brands:a', name: 'Legit Brand', domain: 'legit.example', api_key: 'sg_a' };
const brandX: Brand = { id: 'x', did: 'did:web:api.moltrust.ch:brands:x', name: 'Nike', domain: 'nike.example', api_key: 'sg_x' };
const brands = [brandA, brandX];

type Row = { id: number; brand_id: string; reseller_did: string; reseller_name: string;
  authorized_skus: string[]; credential_hash: string; expires_at: string; created_at: Date };
const table: Row[] = [];
let seq = 0;

const joined = (r: Row) => {
  const b = brands.find((x) => x.id === r.brand_id)!;
  return { ...r, brand_name: b.name, brand_did: b.did, brand_domain: b.domain };
};
const newestFirst = (a: Row, b: Row) => b.created_at.getTime() - a.created_at.getTime() || b.id - a.id;

vi.mock('../services/salesguard-db.js', () => ({
  createBrand: vi.fn(),
  getBrandByApiKey: vi.fn(async (k: string) => brands.find((b) => b.api_key === k) ?? null),
  getBrandByDid: vi.fn(), getProduct: vi.fn(), getResellersByBrand: vi.fn(), createProduct: vi.fn(),
  skusNotOwnedByBrand: vi.fn(async () => []),
  createReseller: vi.fn(async (brandId: string, did: string, name: string, skus: string[], hash: string, exp: string) => {
    seq += 1;
    const row = { id: seq, brand_id: brandId, reseller_did: did, reseller_name: name,
      authorized_skus: skus, credential_hash: hash, expires_at: exp, created_at: new Date(Date.UTC(2026, 11, 1) + seq * 1000) };
    table.push(row);
    return row;
  }),
  // Old query: WHERE reseller_did = $1 ORDER BY created_at DESC LIMIT 1
  getReseller: vi.fn(async (did: string) => {
    const r = table.filter((x) => x.reseller_did === did).sort(newestFirst)[0];
    return r ? joined(r) : null;
  }),
  // New query: SELECT DISTINCT ON (b.did) ... ORDER BY b.did, created_at DESC
  getResellerAuthorizations: vi.fn(async (did: string, brandDid?: string) =>
    brands.filter((b) => !brandDid || b.did === brandDid).flatMap((b) =>
      table.filter((x) => x.reseller_did === did && x.brand_id === b.id).sort(newestFirst).slice(0, 1).map(joined))),
}));

let revoked: { at: string; reason: string | null } | null = null;
vi.mock('../services/revocation.js', () => ({ revocationOf: async () => revoked }));

let routes: { request: (path: string, init?: RequestInit) => Response | Promise<Response> };
beforeAll(async () => { routes = (await import('./salesguard.js')).default; });
beforeEach(() => { table.length = 0; seq = 0; revoked = null; });

const R = 'did:moltrust:5a5a5a5a5a5a5a5a';
const day = 86400_000;
const LATER = new Date(Date.now() + 90 * day).toISOString();
const LATEST = new Date(Date.now() + 180 * day).toISOString();
const PAST = new Date(Date.now() - day).toISOString();
const authorize = async (b: Brand, skus: string[], expires_at: string) => {
  const res = await routes.request('/salesguard/reseller/authorize', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${b.api_key}` },
    body: JSON.stringify({ reseller_did: R, reseller_name: `${b.name} reseller`, authorized_skus: skus, expires_at }),
  });
  expect(res.status).toBe(201);
};
const verify = async (brandDid?: string) => {
  const q = brandDid ? `?brand=${encodeURIComponent(brandDid)}` : '';
  const res = await routes.request(`/salesguard/reseller/verify/${encodeURIComponent(R)}${q}`);
  expect(res.status).toBe(200);
  return res.json() as Promise<any>;
};
const brandsIn = (j: any): string[] => (j.authorizations ?? []).map((a: any) => a.brand.did);

describe('public reseller check: one brand cannot change the answer about another brand\'s reseller', () => {
  it('an expired row from an unrelated brand does not turn a live authorization into "not authorized"', async () => {
    await authorize(brandA, ['LEGIT-SKU-1'], LATER);
    await authorize(brandX, ['NIKE-AF1-2026-WHITE-42'], PAST);
    const j = await verify();
    expect(j.authorized).toBe(true);
    expect(brandsIn(j)).toContain(brandA.did);
  });

  it('a live row from an unrelated brand does not become the whole answer', async () => {
    await authorize(brandA, ['LEGIT-SKU-1'], LATER);
    await authorize(brandX, ['NIKE-AF1-2026-WHITE-42'], LATEST);
    const j = await verify();
    expect(j.authorized).toBe(true);
    expect(brandsIn(j).sort()).toEqual([brandA.did, brandX.did].sort());
    expect(j.brand).toBeNull();
    expect(j.authorized_skus).toBeNull();
    expect(j.brand_verified).toBe(false);
    expect(j.authorizations.map((a: any) => a.brand_verified)).toEqual([false, false]);
  });

  it('?brand= answers for that brand only, whatever other brands wrote later', async () => {
    await authorize(brandA, ['LEGIT-SKU-1'], LATER);
    await authorize(brandX, ['NIKE-AF1-2026-WHITE-42'], PAST);
    await authorize(brandX, ['NIKE-AF1-2026-WHITE-42'], LATEST);
    const j = await verify(brandA.did);
    expect(j.authorized).toBe(true);
    expect(j.brand.did).toBe(brandA.did);
    expect(j.authorized_skus).toEqual(['LEGIT-SKU-1']);
    expect(brandsIn(j)).toEqual([brandA.did]);
  });

  it('a brand still revokes its own authorization by re-authorizing with a past expiry', async () => {
    await authorize(brandA, ['LEGIT-SKU-1'], LATER);
    await authorize(brandA, ['LEGIT-SKU-1'], PAST);
    const j = await verify(brandA.did);
    expect(j.authorized).toBe(false);
    expect(j.expired).toBe(true);
    expect(j.brand.did).toBe(brandA.did);
  });

  it('a single brand keeps the old response fields', async () => {
    await authorize(brandA, ['LEGIT-SKU-1'], LATER);
    const j = await verify();
    expect(j).toMatchObject({ reseller_did: R, authorized: true, expired: false,
      brand: { name: brandA.name, did: brandA.did }, authorized_skus: ['LEGIT-SKU-1'] });
  });

  it('a revoked reseller is authorized by no brand', async () => {
    await authorize(brandA, ['LEGIT-SKU-1'], LATER);
    await authorize(brandX, ['NIKE-AF1-2026-WHITE-42'], PAST);
    revoked = { at: '2026-12-01T00:00:00.000Z', reason: 'key_compromise' };
    for (const j of [await verify(), await verify(brandA.did)]) {
      expect(j).toMatchObject({ authorized: false, expired: false, reseller_revoked: revoked });
      expect(j.authorizations.map((a: any) => a.authorized)).not.toContain(true);
    }
  });

  it('an empty or oversized brand is refused, not ignored', async () => {
    await authorize(brandX, ['NIKE-AF1-2026-WHITE-42'], LATEST);
    for (const q of ['', 'x'.repeat(257)]) {
      expect((await routes.request(`/salesguard/reseller/verify/${encodeURIComponent(R)}?brand=${q}`)).status).toBe(400);
    }
  });

  it('no row, or no row from the named brand: not authorized', async () => {
    expect((await verify()).authorized).toBe(false);
    await authorize(brandX, ['NIKE-AF1-2026-WHITE-42'], LATEST);
    const j = await verify(brandA.did);
    expect(j.authorized).toBe(false);
    expect(j.brand ?? null).toBeNull();
  });
});
