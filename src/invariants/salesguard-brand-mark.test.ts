// Enforces docs/invariants/salesguard-brand-mark.md: whatever MoltGuard signs or
// answers about a brand says whether the brand is proven, and an unproven brand
// never gets a `verified: true` answer. A product without a record is unknown,
// not risky. Points 5 to 8, the proof itself, are in brand-domain-proof.test.ts.
//
// The first half drives the mounted routes the way an outside caller does:
// register a brand without any proof, then use the key. The second half reads
// the sources, so that a new signer or a new reader of the brand tables cannot
// leave the mark out. Local only: tables in memory, ephemeral key, no network.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { stripComments } from './verdict-revocation.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(
  privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(
  publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

type Row = Record<string, any>;
const tables = { brands: [] as Row[], products: [] as Row[], resellers: [] as Row[] };
const withBrand = (r: Row | undefined) => {
  const b = r && tables.brands.find((x) => x.id === r.brand_id);
  return b ? { ...r, brand_name: b.name, brand_did: b.did, brand_domain: b.domain } : null;
};
const put = (t: Row[], r: Row) => { t.push({ created_at: new Date().toISOString(), ...r }); return t[t.length - 1]; };

vi.mock('../services/salesguard-db.js', () => ({
  createBrand: async (did: string, name: string, domain: string, api_key: string) =>
    put(tables.brands, { id: `b${tables.brands.length}`, did, name, domain, api_key }),
  getBrandByApiKey: async (k: string) => tables.brands.find((b) => b.api_key === k) ?? null,
  getBrandByDid: async (did: string) => tables.brands.find((b) => b.did === did) ?? null,
  createProduct: async (brand_id: string, product_id: string, name: string, credential_hash: string) =>
    put(tables.products, { brand_id, product_id, name, credential_hash }),
  getProducts: async (id: string) => tables.products.filter((p) => p.product_id === id).map(withBrand),
  createReseller: async (brand_id: string, reseller_did: string, reseller_name: string,
    authorized_skus: string[], credential_hash: string, expires_at: string) =>
    put(tables.resellers, { brand_id, reseller_did, reseller_name, authorized_skus, credential_hash, expires_at }),
  getResellerAuthorizations: async (did: string) =>
    tables.resellers.filter((r) => r.reseller_did === did).map(withBrand),
  getResellersByBrand: async () => [],
  // Read by the reseller route once it checks who registered a SKU.
  skusNotOwnedByBrand: async (brand_id: string, skus: string[]) =>
    skus.filter((s) => !tables.products.some((p) => p.product_id === s && p.brand_id === brand_id)),
}));

// The registry knows no revocation of the reseller.
vi.mock('../services/revocation.js', () => ({ revocationOf: async () => null }));

const { default: routes } = await import('../routes/salesguard.js');
const { verifyJWS } = await import('../services/credential.js');
const { spec } = await import('../openapi/spec.js');

const BRAND = { name: 'Example Watches SA', domain: 'example-watches.example' };
const RESELLER = 'did:web:reseller.example';

async function post(path: string, body: unknown, key?: string) {
  const res = await routes.request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json()) as any };
}
const get = async (path: string) => (await (await routes.request(path)).json()) as any;

/** The payload under the signature, after checking the signature. */
function signedSubject(credential: any) {
  const v = verifyJWS(credential.proof.jws);
  expect(v.valid).toBe(true);
  return v.payload.vc;
}

let key: string;
let registered: any;
beforeEach(async () => {
  for (const t of Object.values(tables)) t.length = 0;
  registered = await post('/salesguard/brand/register', BRAND);
  key = registered.body.api_key;
});

const registerProduct = () => post('/salesguard/product/register', { product_id: 'SKU-1', name: 'Watch' }, key);
const authorizeReseller = () => post('/salesguard/reseller/authorize', {
  reseller_did: RESELLER, reseller_name: 'Shop', authorized_skus: ['SKU-1'],
  expires_at: new Date(Date.now() + 86_400_000).toISOString(),
}, key);

describe('a brand registered without proof', () => {
  it('is told so at registration', () => {
    expect(registered.status).toBe(201);
    expect(registered.body.brand_verified).toBe(false);
  });

  it('is marked inside the signed product provenance, next to its name and domain', async () => {
    const r = await registerProduct();
    expect(r.status).toBe(201);
    const vc = signedSubject(r.body.credential);
    expect(vc).toMatchObject({ brand: BRAND.name, brandDomain: BRAND.domain, brandVerified: false });
    expect(vc.brandVerificationNote).toEqual(expect.any(String));
    expect(r.body.credential.credentialSubject).toEqual(vc);
  });

  it('is marked inside the signed reseller authorization', async () => {
    await registerProduct();
    const r = await authorizeReseller();
    expect(r.status).toBe(201);
    const vc = signedSubject(r.body.credential);
    expect(vc).toMatchObject({ brandName: BRAND.name, brandVerified: false });
    expect(r.body.credential.credentialSubject).toEqual(vc);
  });

  it('does not make a product verified or low risk', async () => {
    await registerProduct();
    const body = await get('/salesguard/verify/SKU-1');
    expect(body).toMatchObject({ verified: false, risk_level: 'MEDIUM', brand_verified: false });
    expect(body.brand).toMatchObject(BRAND);
    expect(body.credential_hash).toMatch(/^sha256:/);
  });

  it('is marked in the reseller answer', async () => {
    await registerProduct();
    await authorizeReseller();
    const body = await get(`/salesguard/reseller/verify/${encodeURIComponent(RESELLER)}`);
    expect(body).toMatchObject({ authorized: true, brand_verified: false });
  });

  it('control: an unknown product keeps its own answer', async () => {
    const body = await get('/salesguard/verify/NOPE');
    expect(body.verified).toBe(false);
    expect(body).not.toHaveProperty('brand_verified');
  });
});

// Point 4. Reported 2026-12-23: any ID without a record, "example" included, was
// answered with risk HIGH and "This product may be counterfeit".
describe('a product ID without a record', () => {
  const IDS = ['NOPE', 'example', 'AIRMAX-90-WHITE-43', 'sku-1', '0', 'null', 'did:web:x.example', 'a b', 'ü', 'x'.repeat(300)];

  it.each(IDS)('is unknown and gets no risk level: %s', async (id) => {
    await registerProduct(); // SKU-1; the record of another product changes nothing
    const body = await get(`/salesguard/verify/${encodeURIComponent(id)}`);
    expect(body).toMatchObject({ product_id: id, verified: false, status: 'unknown', risk_level: null });
    expect(body.message).toEqual(expect.any(String));
    expect(body.message).not.toMatch(/counterfeit|fake|suspicious|\brisk\b/i);
  });

  it('control: a product with a record has a risk level and is not unknown', async () => {
    await registerProduct();
    const body = await get('/salesguard/verify/SKU-1');
    expect(body).not.toHaveProperty('status');
    expect(body.risk_level).toBe('MEDIUM');
  });

  it('is described the same way in the OpenAPI document', () => {
    const p = (spec as any).components.schemas.SalesguardVerifyResult.properties;
    expect(p.status?.enum).toEqual(['unknown']);
    expect(p.risk_level.type).toEqual(['string', 'null']);
    expect(p.risk_level.enum).toEqual(['LOW', 'MEDIUM', null]);
  });
});

// ── The sources ──

const ROOT = join(__dirname, '..', '..');
const SERVICE = 'src/services/salesguard.ts';
const PROOF = 'src/services/brand-proof.ts';

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) return n === 'redteam' ? [] : sources(p);
    return p.endsWith('.ts') && !p.endsWith('.test.ts') && !p.endsWith('.d.ts') ? [p] : [];
  });
}
const count = (text: string, re: RegExp) => [...text.matchAll(re)].length;

/** What is wrong with a file that reads brands; empty when nothing is. */
function unmarked(text: string): string[] {
  const c = stripComments(text);
  const out: string[] = [];
  const signers = count(c, /\bcreateJWS\(/g);
  if (count(c, /\.\.\.brandMark\(/g) < signers) out.push('signs a subject without ...brandMark(');
  if (/\bverified:\s*true\b/.test(c)) out.push('answers a literal verified: true');
  if (/\bbrand_?verified:\s*true\b/i.test(c)) out.push('claims a proven brand without a proof');
  return out;
}

describe('sources that handle a brand', () => {
  const files = sources(join(ROOT, 'src')).map((p) => ({ name: relative(ROOT, p), text: readFileSync(p, 'utf8') }));

  it('only the known files read the brand tables', () => {
    const readers = files.filter((f) => /\b(FROM|JOIN|INTO|UPDATE)\s+(brands|products|resellers)\b/i.test(stripComments(f.text)));
    expect(readers.map((f) => f.name)).toEqual(['src/services/salesguard-db.ts']);
    const users = files.filter((f) => /salesguard-db\.js/.test(stripComments(f.text))).map((f) => f.name).sort();
    expect(users).toEqual(['src/routes/salesguard.ts', SERVICE]);
  });

  it('each of them carries the mark wherever it signs', () => {
    const service = files.find((f) => f.name === SERVICE)!;
    expect(count(stripComments(service.text), /\bcreateJWS\(/g)).toBe(2);
    for (const name of [SERVICE, 'src/routes/salesguard.ts']) {
      expect(unmarked(files.find((f) => f.name === name)!.text), name).toEqual([]);
    }
  });

  it('only the function that reads the stored proof says that a brand is proven', () => {
    const claims = files.filter((f) => /\bbrand_?verified:\s*true\b/i.test(stripComments(f.text)));
    expect(claims.map((f) => f.name)).toEqual([PROOF]);
    expect(count(stripComments(claims[0].text), /\bbrand_?verified:\s*true\b/gi)).toBe(1);
    // Only the statement that uses up the one-time value writes the proof.
    const writes = files.flatMap((f) => [...stripComments(f.text).matchAll(/UPDATE\s+brands[^`]*/g)].map((m) => m[0]))
      .filter((q) => /SET[^`]*\bproven_domain\s*=/.test(q));
    expect(writes).toHaveLength(1);
    expect(writes[0]).toMatch(/WHERE id = \$1 AND domain_challenge = \$2 AND domain_challenge_expires_at > now\(\)/);
  });

  it('the check itself turns red and stays quiet for the right reasons', () => {
    expect(unmarked('const s = { ...brandMark(brand, now) }; createJWS(s)')).toEqual([]);
    expect(unmarked('// verified: true\nreturn { verified: false }')).toEqual([]);
    expect(unmarked('createJWS({ brand })')).toHaveLength(1);
    expect(unmarked('// ...brandMark(\ncreateJWS({ brand })')).toHaveLength(1);
    expect(unmarked('return { verified: true }')).toHaveLength(1);
    expect(unmarked('return { brand_verified: true }')).toHaveLength(1);
  });

  it('sees an answer behind a string that holds a slash and a star', () => {
    expect(unmarked("const accept = '*/*';\nreturn { verified: true };\n/** The next function. */")).toHaveLength(1);
    expect(unmarked("const accept = '*/*';\n// verified: true\n/* verified: true */")).toEqual([]);
  });
});
