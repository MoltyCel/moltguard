// Enforces docs/invariants/salesguard-brand-mark.md, points 5 to 8: a brand is
// proven only by its own one-time value, published on its own domain, for a
// limited time; and one brand's product ID never blocks or answers for another's.
//
// Drives the mounted routes the way an outside caller does, over the real SQL,
// because half of the rules live in the statements. MOLTGUARD_TEST_PG names a
// PostgreSQL that takes `postgres` without a password (CI: the service container
// in ci.yml). Without it this file is skipped on a developer's machine and fails
// in CI. DNS and HTTP are replaced; nothing leaves the machine.
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(
  privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(
  publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');

const ROOT = join(import.meta.dirname, '..', '..');
const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;
const SCHEMA = 'brand_domain_proof_test';
const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');

let db: pg.Client;
vi.mock('../services/db.js', () => ({ default: {}, query: (text: string, params?: unknown[]) => db.query(text, params) }));
vi.mock('../services/revocation.js', () => ({ revocationOf: async () => null }));

/** What the DNS holds: name -> TXT records, each in its parts. */
let txt: Record<string, string[][]> = {};
vi.mock('node:dns/promises', async (orig) => ({
  ...(await orig<typeof import('node:dns/promises')>()),
  Resolver: class {
    async resolveTxt(name: string) {
      if (!(name in txt)) throw Object.assign(new Error(`queryTxt ENOTFOUND ${name}`), { code: 'ENOTFOUND' });
      return txt[name];
    }
  },
}));

const { default: routes } = await import('../routes/salesguard.js');
const { verifyJWS } = await import('../services/credential.js');
const { setSkillTransport } = await import('../services/skillFetch.js');

/** The web: URL -> answer. `address` is what every host name resolves to. */
let web: Record<string, { status: number; location: string | null; body: string | null }> = {};
let address = '185.199.108.133';
let sent: string[] = [];
setSkillTransport({
  resolve: async () => [{ address, family: 4 }],
  send: async (url) => { sent.push(url.href); return web[url.href] ?? { status: 404, location: null, body: '' }; },
});

async function call(method: 'GET' | 'POST', path: string, body?: unknown, key?: string) {
  const res = await routes.request(path, {
    method,
    headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) },
    ...(method === 'POST' && { body: JSON.stringify(body ?? {}) }),
  });
  return { status: res.status, headers: res.headers, body: (await res.json()) as any };
}
const post = (path: string, body: unknown, key?: string) => call('POST', path, body, key);
const get = async (path: string) => (await call('GET', path)).body;

interface Brand { key: string; did: string }
async function brand(name: string, domain: string): Promise<Brand> {
  const r = await post('/salesguard/brand/register', { name, domain });
  expect(r.status).toBe(201);
  expect(r.body.brand_verified).toBe(false);
  return { key: r.body.api_key, did: r.body.did };
}
const challenge = async (b: Brand) => (await post('/salesguard/brand/domain/challenge', {}, b.key)).body;
/** Asks for the check, as if the interval since the last one had passed. */
async function check(b: Brand, method = 'dns-txt') {
  await db.query('UPDATE brands SET domain_checked_at = NULL WHERE did = $1', [b.did]);
  return post('/salesguard/brand/domain/verify', { method }, b.key);
}
async function prove(b: Brand) {
  const { publish } = await challenge(b);
  txt[publish['dns-txt'].name] = [[publish['dns-txt'].value]];
  const r = await check(b);
  expect(r.status).toBe(200);
  return r.body;
}
const product = (b: Brand, id = 'SKU-1') => post('/salesguard/product/register', { product_id: id, name: 'Watch' }, b.key);
const RESELLER = 'did:web:reseller.example';
const reseller = (b: Brand, id = 'SKU-1') => post('/salesguard/reseller/authorize', {
  reseller_did: RESELLER, reseller_name: 'Shop', authorized_skus: [id],
  expires_at: new Date(Date.now() + 86_400_000).toISOString(),
}, b.key);
/** What the signature covers. */
function signed(r: { status: number; body: any }) {
  expect(r.status).toBe(201);
  const v = verifyJWS(r.body.credential.proof.jws);
  expect(v.valid).toBe(true);
  expect(r.body.credential.credentialSubject).toEqual(v.payload.vc);
  return v.payload.vc;
}

it('has a database to ask in CI', () => {
  if (process.env.CI) expect(ADMIN_URL, 'MOLTGUARD_TEST_PG').toBeTruthy();
});

describe.skipIf(!ADMIN_URL)('a brand and its domain', () => {
  beforeAll(async () => {
    db = new pg.Client({ connectionString: ADMIN_URL });
    await db.connect();
    await db.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE; CREATE SCHEMA ${SCHEMA}; SET search_path TO ${SCHEMA}`);
    const schema = read('src/invariants/fixtures/shared-schema.sql');
    for (const table of ['brands', 'products', 'resellers']) {
      await db.query(schema.match(new RegExp(`CREATE TABLE ${table} \\([\\s\\S]*?\\n\\);`))![0]);
    }
    // A brand from before the change, with a product. Twice: the file promises
    // that it can run again.
    await db.query(`INSERT INTO brands (did, name, domain, api_key) VALUES ('did:old', 'Old', 'old.example', 'sg_old')`);
    await db.query(`INSERT INTO products (brand_id, product_id, name) SELECT id, 'OLD-1', 'Watch' FROM brands`);
    await db.query(read('migrations/2026-12-25_brand_domain_proof.sql'));
    await db.query(read('migrations/2026-12-25_brand_domain_proof.sql'));
  }, 60_000);
  afterAll(async () => {
    await db?.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await db?.end();
  });
  beforeEach(async () => {
    await db.query(`DELETE FROM resellers; DELETE FROM products WHERE product_id <> 'OLD-1'; DELETE FROM brands WHERE did <> 'did:old'`);
    txt = {}; web = {}; sent = []; address = '185.199.108.133';
  });

  describe('proves it', () => {
    it('with a TXT record; what is signed afterwards says so, with domain, method, time and end', async () => {
      const a = await brand('Example Watches', 'Example-Watches.example');
      expect(signed(await product(a, 'BEFORE')).brandVerified).toBe(false);
      const answer = await prove(a);
      expect(answer).toMatchObject({ did: a.did, brand_verified: true,
        brand_verification: { domain: 'example-watches.example', method: 'dns-txt' } });

      const vc = signed(await product(a));
      expect(vc).toMatchObject({ brandVerified: true, brandVerification: { domain: 'example-watches.example', method: 'dns-txt' } });
      expect(vc.brandVerificationNote).toContain('example-watches.example');
      const { verifiedAt, expiresAt } = vc.brandVerification;
      expect((Date.parse(expiresAt) - Date.parse(verifiedAt)) / 86_400_000).toBeCloseTo(180, 0);
      expect(signed(await reseller(a))).toMatchObject({ brandVerified: true, brandVerification: vc.brandVerification });
      expect(vc.brandDomain).toBe('example-watches.example');

      const lookup = `/salesguard/reseller/verify/${encodeURIComponent(RESELLER)}`;
      expect(await get(`${lookup}?brand=${encodeURIComponent(a.did)}`))
        .toMatchObject({ authorized: true, brand_verified: true, brand: { domain: 'example-watches.example' } });
      // A caller who names no brand reads the mark in the entry, next to the domain.
      const open = await get(lookup);
      expect(open).toMatchObject({ authorized: true, brand_verified: false });
      expect(open.authorizations[0]).toMatchObject({ brand_verified: true, brand: { domain: 'example-watches.example' } });
    });

    it('with a TXT record that arrives in parts, next to others', async () => {
      const a = await brand('A', 'a.example');
      const { value, name } = (await challenge(a)).publish['dns-txt'];
      txt[name] = [['v=spf1 -all'], [value.slice(0, 20), value.slice(20)]];
      expect((await check(a)).status).toBe(200);
    });

    it('with a file on the domain', async () => {
      const a = await brand('A', 'a.example');
      const { url, content } = (await challenge(a)).publish['well-known'];
      expect(url).toBe('https://a.example/.well-known/moltrust-brand-verification.txt');
      web[url] = { status: 200, location: null, body: `${content}\n` };
      const r = await check(a, 'well-known');
      expect(r.body).toMatchObject({ brand_verified: true, brand_verification: { method: 'well-known' } });
    });

    it('and does it again before or after the end', async () => {
      const a = await brand('A', 'a.example');
      await prove(a);
      await challenge(a); // an open value leaves the proof as it is
      expect(signed(await product(a, 'P1')).brandVerified).toBe(true);
      await db.query(`UPDATE brands SET domain_proof_expires_at = now() - interval '1 second' WHERE did = $1`, [a.did]);
      const late = signed(await product(a, 'P2'));
      expect(late.brandVerified).toBe(false);
      expect(late).not.toHaveProperty('brandVerification');
      expect(await get('/salesguard/verify/P1?domain=a.example'))
        .toMatchObject({ verified: false, risk_level: 'MEDIUM', brand_verified: false });
      await prove(a);
      expect(signed(await product(a, 'P3')).brandVerified).toBe(true);
    });
  });

  describe('is not proven', () => {
    const unproven = async (b: Brand) => expect(signed(await product(b, `P-${Math.random()}`)).brandVerified).toBe(false);

    it.each([
      ['no record', (_name: string, _value: string) => ({})],
      ['another value', (name: string) => ({ [name]: [['moltrust-brand-verification=0']] })],
      ['the value inside a longer text', (name: string, value: string) => ({ [name]: [[`x ${value}`]] })],
      ['the value split over two records', (name: string, value: string) => ({ [name]: [[value.slice(0, 20)], [value.slice(20)]] })],
      ['the value on the domain itself', (name: string, value: string) => ({ [name.replace('_moltrust-challenge.', '')]: [[value]] })],
    ])('by %s', async (_case, records) => {
      const a = await brand('A', 'a.example');
      const { name, value } = (await challenge(a)).publish['dns-txt'];
      txt = records(name, value) as typeof txt;
      expect(await check(a)).toMatchObject({ status: 422, body: { error: 'proof_not_found' } });
      await unproven(a);
    });

    it('by the value of another brand, although it stands on the domain', async () => {
      const owner = await brand('Nike', 'nike.example');
      const thief = await brand('Nike', 'nike.example');
      await prove(owner);
      await challenge(thief);
      expect((await check(thief)).status).toBe(422);
      await unproven(thief);
    });

    it('by a redirect, an error page or an oversized file', async () => {
      const a = await brand('A', 'a.example');
      const { url, content } = (await challenge(a)).publish['well-known'];
      web['https://evil.example/'] = { status: 200, location: null, body: content };
      for (const answer of [
        { status: 302, location: 'https://evil.example/', body: '' },
        { status: 404, location: null, body: content },
        { status: 200, location: null, body: null },
        { status: 200, location: null, body: `<html>${content}</html>` },
      ]) {
        web[url] = answer;
        expect((await check(a, 'well-known')).status).toBe(422);
      }
      expect(sent).toEqual([url, url, url, url]);
      await unproven(a);
    });

    it.each(['127.0.0.1', '10.0.0.5', '169.254.169.254', '100.87.12.34'])(
      'by a host at %s, and nothing is sent there', async (inner) => {
        const a = await brand('A', 'a.example');
        const { url, content } = (await challenge(a)).publish['well-known'];
        web[url] = { status: 200, location: null, body: content };
        address = inner;
        expect((await check(a, 'well-known')).status).toBe(422);
        expect(sent).toEqual([]);
        await unproven(a);
      });

    it('twice by one value, by a replaced one, by an old one, or without one', async () => {
      const a = await brand('A', 'a.example');
      expect(await check(a)).toMatchObject({ status: 409, body: { error: 'no_challenge' } });
      await prove(a);
      expect((await check(a)).status).toBe(409);
      // The record of the first value still stands; the new value is another one.
      await challenge(a);
      expect((await check(a)).status).toBe(422);

      const b = await brand('B', 'b.example');
      const { name, value } = (await challenge(b)).publish['dns-txt'];
      txt[name] = [[value]];
      await db.query(`UPDATE brands SET domain_challenge_expires_at = now() - interval '1 second' WHERE did = $1`, [b.did]);
      expect((await check(b)).status).toBe(409);
      await unproven(b);
    });

    it('any more once another brand proves the same domain', async () => {
      const before = await brand('Seller', 'sold.example');
      const other = await brand('Other', 'other.example');
      await prove(before);
      await prove(other);
      await product(before);
      const after = await brand('Buyer', 'sold.example');
      await prove(after);
      expect(await get('/salesguard/verify/SKU-1?domain=sold.example')).toMatchObject({ verified: false, status: 'unknown' });
      await unproven(before);
      expect(signed(await product(after)).brandVerified).toBe(true);
      expect(signed(await product(other)).brandVerified).toBe(true);
      // A failed attempt ends nobody's proof.
      await challenge(before);
      expect((await check(before)).status).toBe(422);
      expect(await get('/salesguard/verify/SKU-1?domain=sold.example')).toMatchObject({ verified: true, brand: { did: after.did } });
    });

    it('when it asks too often; then nobody is asked', async () => {
      const a = await brand('A', 'a.example');
      await challenge(a);
      await check(a, 'well-known');
      const again = await post('/salesguard/brand/domain/verify', { method: 'well-known' }, a.key);
      expect(again).toMatchObject({ status: 429, body: { error: 'too_many_checks' } });
      expect(again.headers.get('retry-after')).toBe('30');
      expect(sent).toHaveLength(1);
    });

    it.each(['https://a.example', 'a.example/x', 'localhost', '127.0.0.1', '[::1]', 'a.example:8443', 'x@a.example', '..', 'a..example'])(
      'when it is registered with %s', async (domain) => {
        const a = await brand('A', domain);
        expect(await post('/salesguard/brand/domain/challenge', {}, a.key))
          .toMatchObject({ status: 400, body: { error: 'invalid_domain' } });
        expect((await check(a)).status).toBe(400);
        await unproven(a);
      });

    it('without its key', async () => {
      for (const path of ['challenge', 'verify']) {
        expect((await post(`/salesguard/brand/domain/${path}`, { method: 'dns-txt' })).status).toBe(401);
        expect((await post(`/salesguard/brand/domain/${path}`, { method: 'dns-txt' }, 'sg_nobody')).status).toBe(401);
      }
    });
  });

  describe('and its product IDs', () => {
    it('are its own: another brand with the same ID blocks nobody', async () => {
      const first = await brand('Squatter', 'squatter.example');
      const a = await brand('A', 'a.example');
      expect((await product(first)).status).toBe(201);
      expect((await product(a)).status).toBe(201);
      expect((await product(a)).status).toBe(409);
      expect((await reseller(a)).status).toBe(201);
    });

    it('answer for the domain asked about, whatever others registered under the same name', async () => {
      const a = await brand('Nike', 'nike.example');
      const other = await brand('Nike', 'proven-but-not-nike.example');
      const claims = await brand('Nike', 'nike.example');
      await prove(a);
      await prove(other);
      await product(other);
      await product(claims);

      // Nothing by the brand itself yet.
      expect(await get('/salesguard/verify/SKU-1?domain=nike.example'))
        .toMatchObject({ verified: false, status: 'unknown', risk_level: null, records: [] });
      // A caller who names nobody gets no verdict from a stranger's proof.
      const open = await get('/salesguard/verify/SKU-1');
      expect(open).toMatchObject({ verified: false, risk_level: 'MEDIUM', brand: null, brand_verified: false });
      expect(open.records.map((r: any) => [r.brand.did, r.brand_verified]).sort())
        .toEqual([[other.did, true], [claims.did, false]].sort());

      await product(a);
      for (const spelling of ['nike.example', 'NIKE.example.']) {
        const named = await get(`/salesguard/verify/SKU-1?domain=${spelling}`);
        expect(named).toMatchObject({ verified: true, risk_level: 'LOW', brand_verified: true, brand: { did: a.did } });
        expect(named.records).toHaveLength(1);
      }
    });

    it('come in a list with a bound, which never decides about a named domain', async () => {
      const a = await brand('A', 'a.example');
      await prove(a);
      await db.query(`WITH b AS (INSERT INTO brands (did, name, domain, api_key)
          SELECT 'did:flood:' || i, 'Flood', 'flood.example', 'sg_flood_' || i FROM generate_series(1, 60) i RETURNING id)
        INSERT INTO products (brand_id, product_id, name) SELECT id, 'SKU-1', 'Watch' FROM b`);
      await product(a);
      const open = await get('/salesguard/verify/SKU-1');
      expect(open.records).toHaveLength(50);
      expect(open).toMatchObject({ verified: false, more_records: true });
      const named = await get('/salesguard/verify/SKU-1?domain=a.example');
      expect(named).toMatchObject({ verified: true, brand: { did: a.did } });
      expect(named).not.toHaveProperty('more_records');
    });

    it('give no verdict without a domain, not even for a single proven record', async () => {
      const a = await brand('Nike', 'not-nike.example');
      await prove(a);
      await product(a);
      const body = await get('/salesguard/verify/SKU-1');
      expect(body).toMatchObject({ verified: false, risk_level: 'MEDIUM', brand_verified: true });
      expect(body.message).toContain('?domain=');
      expect((await call('GET', '/salesguard/verify/SKU-1?domain=https://a.example')).status).toBe(400);
      expect((await call('GET', '/salesguard/verify/SKU-1?domain=')).status).toBe(400);
    });
  });

  describe('in the database', () => {
    it('keep what was there: an old brand is unproven, its product still found', async () => {
      expect(await get('/salesguard/verify/OLD-1'))
        .toMatchObject({ verified: false, risk_level: 'MEDIUM', brand_verified: false, brand: { did: 'did:old' } });
    });

    it('refuse half a proof', async () => {
      await expect(db.query(`UPDATE brands SET proven_domain = 'old.example' WHERE did = 'did:old'`))
        .rejects.toThrow('brands_domain_proof_whole');
    });
  });
});
