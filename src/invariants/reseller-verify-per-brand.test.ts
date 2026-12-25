// Enforces docs/invariants/reseller-verify-per-brand.md: the public reseller
// check is built per brand, and what one brand enters never changes what the
// check says about another.
//
// The generated tables go through the mounted route and the real SQL, because
// the rule was once broken inside the statement. MOLTGUARD_TEST_PG names a
// PostgreSQL that takes `postgres` without a password (CI: the service container
// in ci.yml). Without it that half is skipped on a developer's machine and fails
// in CI.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { sqlInSource } from './sql-statements.js';

const ROOT = join(import.meta.dirname, '..', '..');
const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;
const SCHEMA = 'reseller_verify_test';

let db: pg.Client;
vi.mock('../services/db.js', () => ({ default: {}, query: (text: string, params?: unknown[]) => db.query(text, params) }));
// The registry knows no revocation; that rule is verdict-asks-revocation.md.
vi.mock('../services/revocation.js', () => ({ revocationOf: async () => null }));

const { default: routes } = await import('../routes/salesguard.js');

const DID = 'did:moltrust:abcdefabcdefabcd';
const BRANDS = [0, 1, 2].map((i) => `did:web:api.moltrust.ch:brands:${i}`);

// Small deterministic generator, so that a failure names a seed that repeats it.
function rng(seed: number) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

interface Row { brand: string; did: string; sku: string; live: boolean; expires: Date | null; created: Date }

function generate(seed: number): Row[] {
  const r = rng(seed);
  return Array.from({ length: 1 + Math.floor(r() * 7) }, (_, i) => {
    const live = r() < 0.5;
    const never = r() < 0.1;
    return {
      brand: BRANDS[Math.floor(r() * BRANDS.length)],
      did: r() < 0.9 ? DID : 'did:moltrust:0000000000000000',
      sku: `SKU-${i}`,
      live: live || never,
      expires: never ? null : new Date(Date.now() + (live ? 30 : -30) * 86_400_000),
      // Distinct times in random order: the newest row is not the last one written.
      created: new Date(Date.UTC(2026, 0, 1) + Math.floor(r() * 1000) * 60_000 + i),
    };
  });
}

async function fill(rows: Row[]) {
  await db.query('DELETE FROM resellers');
  for (const r of rows) {
    await db.query(
      `INSERT INTO resellers (brand_id, reseller_did, reseller_name, authorized_skus, expires_at, created_at)
       SELECT id, $2, 'Shop', $3, $4, $5 FROM brands WHERE did = $1`,
      [r.brand, r.did, [r.sku], r.expires, r.created]);
  }
}

async function check(brand?: string) {
  const q = brand ? `?brand=${encodeURIComponent(brand)}` : '';
  const res = await routes.request(`/salesguard/reseller/verify/${encodeURIComponent(DID)}${q}`);
  expect(res.status).toBe(200);
  return (await res.json()) as any;
}

/** What a brand says about the reseller today: its newest row. */
const statement = (rows: Row[], brand: string) => rows
  .filter((r) => r.did === DID && r.brand === brand)
  .sort((a, b) => b.created.getTime() - a.created.getTime())[0];

it('no statement that reads resellers by DID keeps only some of the brands', () => {
  const byDid = sqlInSource().statements.map((s) => s.sql)
    .filter((q) => /FROM\s+resellers\b/i.test(q) && /reseller_did\s*=/i.test(q));
  expect(byDid.length).toBeGreaterThan(0);
  for (const q of byDid) expect(q).not.toMatch(/\b(LIMIT|FETCH)\b/i);
});

it('has a database to ask in CI', () => {
  if (process.env.CI) expect(ADMIN_URL, 'MOLTGUARD_TEST_PG').toBeTruthy();
});

describe.skipIf(!ADMIN_URL)('the reseller check on generated tables', () => {
  beforeAll(async () => {
    db = new pg.Client({ connectionString: ADMIN_URL });
    await db.connect();
    await db.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE; CREATE SCHEMA ${SCHEMA}; SET search_path TO ${SCHEMA}`);
    const schema = readFileSync(join(ROOT, 'src/invariants/fixtures/shared-schema.sql'), 'utf8');
    for (const table of ['brands', 'products', 'resellers']) {
      await db.query(schema.match(new RegExp(`CREATE TABLE ${table} \\([\\s\\S]*?\\n\\);`))![0]);
    }
    await db.query(readFileSync(join(ROOT, 'migrations/2026-12-25_brand_domain_proof.sql'), 'utf8'));
    for (const did of BRANDS) {
      await db.query('INSERT INTO brands (did, name, domain, api_key) VALUES ($1, $1, $1, $1)', [did]);
    }
  }, 60_000);
  afterAll(async () => {
    await db?.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await db?.end();
  });

  it('every brand is answered from its own newest row, whatever the others entered', async () => {
    for (let seed = 1; seed <= 100; seed++) {
      const rows = generate(seed);
      const expected = BRANDS.map((brand) => ({ brand, row: statement(rows, brand) })).filter((e) => e.row);

      await fill(rows);
      const all = await check();
      expect(all.authorized, `seed ${seed}`).toBe(expected.some((e) => e.row.live));
      expect(all.authorizations.map((a: any) => [a.brand.did, a.authorized, a.expired, a.authorized_skus]), `seed ${seed}`)
        .toEqual(expected.map((e) => [e.brand, e.row.live, !e.row.live, [e.row.sku]]));
      // The single fields speak for a brand only when no other brand has a row.
      const only = expected.length === 1 ? expected[0] : undefined;
      expect(all.brand?.did ?? null, `seed ${seed}`).toBe(only?.brand ?? null);
      expect(all.authorized_skus ?? null, `seed ${seed}`).toEqual(only ? [only.row.sku] : null);

      for (const brand of BRANDS) {
        const own = expected.find((e) => e.brand === brand);
        const one = await check(brand);
        expect([one.authorized, one.brand?.did ?? null, one.authorized_skus ?? null], `seed ${seed} ${brand}`)
          .toEqual([own?.row.live ?? false, own ? brand : null, own ? [own.row.sku] : null]);
      }
    }
  }, 60_000);
});
