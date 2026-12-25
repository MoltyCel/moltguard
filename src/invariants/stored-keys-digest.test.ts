// Invariant (docs/invariants/stored-keys-digest.md): a key MoltGuard issues is
// stored as its digest, and nothing that stands in a table works as a key.
//
// The keys come from the mounted routes and the statements run on a real
// PostgreSQL. MOLTGUARD_TEST_PG names one that takes `postgres` without a
// password (CI: the service container in ci.yml). Without it that half is
// skipped on a developer's machine and fails in CI.
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { sqlInSource } from './sql-statements.js';
import { storedForm } from '../lib/api-key-store.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
process.env.MOLTGUARD_SIGNING_KEY = Buffer.from(
  privateKey.export({ type: 'pkcs8', format: 'pem' }) as string).toString('base64');
process.env.MOLTGUARD_PUBLIC_KEY = Buffer.from(
  publicKey.export({ type: 'spki', format: 'pem' }) as string).toString('base64');
process.env.HACKATHON_REGISTRATION_ENABLED = '1';

const ROOT = join(import.meta.dirname, '..', '..');
const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;
const SCHEMA = 'stored_keys_test';

let db: pg.Client;
vi.mock('../services/db.js', () => ({ default: {}, query: (text: string, params?: unknown[]) => db.query(text, params) }));

const { default: salesguard } = await import('../routes/salesguard.js');
const { default: hackathon } = await import('../routes/hackathon.js');

const post = (path: string, body: unknown, key?: string) => ({
  path,
  init: {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(key && { authorization: `Bearer ${key}` }) },
    body: JSON.stringify(body),
  },
});
async function registerBrand(): Promise<string> {
  const r = post('/salesguard/brand/register', { name: 'Acme', domain: 'acme.example' });
  const res = await salesguard.request(r.path, r.init);
  expect(res.status).toBe(201);
  return ((await res.json()) as { api_key: string }).api_key;
}
let product = 0;
async function useBrandKey(key: string): Promise<number> {
  const r = post('/salesguard/product/register', { product_id: `P-${++product}`, name: 'Boot' }, key);
  return (await salesguard.request(r.path, r.init)).status;
}
const stored = async (table: 'brands' | 'hackathon_keys') =>
  (await db.query(`SELECT * FROM ${table}`)).rows as Record<string, unknown>[];

it('has a database to ask in CI', () => {
  if (process.env.CI) expect(ADMIN_URL, 'MOLTGUARD_TEST_PG').toBeTruthy();
});

describe.skipIf(!ADMIN_URL)('a key MoltGuard issues', () => {
  beforeAll(async () => {
    db = new pg.Client({ connectionString: ADMIN_URL });
    await db.connect();
    await db.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE; CREATE SCHEMA ${SCHEMA}; SET search_path TO ${SCHEMA}`);
    const schema = readFileSync(join(ROOT, 'src/invariants/fixtures/shared-schema.sql'), 'utf8');
    for (const table of ['brands', 'products', 'hackathon_keys']) {
      await db.query(schema.match(new RegExp(`CREATE TABLE ${table} \\([\\s\\S]*?\\n\\);`))![0]);
    }
  }, 60_000);
  beforeEach(async () => { await db.query('TRUNCATE brands, products, hackathon_keys'); });
  afterAll(async () => {
    await db?.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await db?.end();
  });

  it('for a brand works, and the row holds its digest only', async () => {
    const key = await registerBrand();
    expect(key).toMatch(/^sg_[0-9a-f]{32}$/);
    expect(await useBrandKey(key)).toBe(201);
    const [row] = await stored('brands');
    expect(row.api_key).toBe(storedForm(key));
    expect(JSON.stringify(row)).not.toContain(key);
  });

  it('for a hackathon leaves its digest only', async () => {
    const r = post('/hackathon/register', { email: 'a@example.org' });
    const res = await hackathon.request(r.path, r.init);
    expect(res.status).toBe(201);
    const { api_key: key } = (await res.json()) as { api_key: string };
    expect(key).toMatch(/^mt_hack_[0-9a-f]{32}$/);
    const [row] = await stored('hackathon_keys');
    expect(row.api_key).toBe(storedForm(key));
    expect(JSON.stringify(row)).not.toContain(key);
  });

  it('for a brand works from a row written before the change, and after its conversion', async () => {
    const key = `sg_${'0123456789abcdef'.repeat(2)}`;
    await db.query("INSERT INTO brands (did, name, domain, api_key) VALUES ('did:web:old', 'Old', 'old.example', $1)", [key]);
    expect(await useBrandKey(key)).toBe(201);
    await db.query('UPDATE brands SET api_key = $1', [storedForm(key)]);
    expect(await useBrandKey(key)).toBe(201);
  });

  it('is not what the row holds: no value of a brand row opens the account', async () => {
    const key = await registerBrand();
    const [row] = await stored('brands');
    for (const value of Object.values(row).map(String)) {
      expect(await useBrandKey(value), value).toBe(401);
      expect(await useBrandKey(`sg_${value}`), value).toBe(401);
    }
    expect(await useBrandKey(key)).toBe(201);
  });

  it('of one brand is not the key of another', async () => {
    await registerBrand();
    expect(await useBrandKey(`sg_${'f'.repeat(32)}`)).toBe(401);
  });
});

// A third kind of key would be stored by a new statement. It turns this red, and
// whoever adds it to the list adds its case above.
it('no other statement writes or compares a key', () => {
  // `token` is the paid coin in payment_events; api_keys has api-key-lookup.md.
  const SECRET = /\b\w*(api_?key|secret|password|_token)\w*\b/i;
  const found = sqlInSource().statements
    .filter((s) => SECRET.test(s.sql.replace(/\bapi_keys\b/gi, '')))
    .map((s) => `${s.where.replace(/:\d+$/, '')} ${s.sql.replace(/\s+/g, ' ').match(/(INTO|FROM|UPDATE) \w+/)![0]}`);
  expect([...new Set(found)].sort()).toEqual([
    'src/routes/hackathon.ts INTO hackathon_keys',
    'src/services/salesguard-db.ts FROM brands',
    'src/services/salesguard-db.ts INTO brands',
  ]);
});
