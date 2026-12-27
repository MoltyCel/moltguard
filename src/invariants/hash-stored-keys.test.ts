// scripts/hash_stored_keys.mjs, run as the program it is, against a real
// PostgreSQL (docs/invariants/stored-keys-digest.md). MOLTGUARD_TEST_PG as in
// db-role.test.ts; without it the database half is skipped on a developer's
// machine and fails in CI.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { storedForm } from '../lib/api-key-store.js';

const ROOT = join(import.meta.dirname, '..', '..');
const SCRIPT = join(ROOT, 'scripts', 'hash_stored_keys.mjs');
const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;
const DATABASE = 'moltguard_hash_keys_test';
const { digestOf, rescuePlace } = (await import(SCRIPT)) as {
  digestOf: (key: string) => string;
  rescuePlace: (home: string) => { file: string; key: string };
};

const BRAND_KEYS = [`sg_${'a1'.repeat(16)}`, `sg_${'b2'.repeat(16)}`];
const HACK_KEY = `mt_hack_${'c3'.repeat(16)}`;
const NEW_KEY = `sg_${'d4'.repeat(16)}`;

it('computes the digest the service looks for', () => {
  for (const key of [...BRAND_KEYS, HACK_KEY, 'ü']) expect(digestOf(key)).toBe(storedForm(key));
});

it('has a database to ask in CI', () => {
  if (process.env.CI) expect(ADMIN_URL, 'MOLTGUARD_TEST_PG').toBeTruthy();
});

describe.skipIf(!ADMIN_URL)('hash_stored_keys.mjs', () => {
  let db: pg.Client;
  let home: string;
  let place: { file: string; key: string };

  const script = (...args: string[]) => {
    const u = new URL(ADMIN_URL!);
    const r = spawnSync(process.execPath, [SCRIPT, ...args], {
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH, HOME: home,
        PGHOST: u.hostname, PGPORT: u.port, PGUSER: 'postgres', PGDATABASE: DATABASE,
      },
    });
    // Whatever happens, no key and no digest is printed.
    expect(r.stdout + r.stderr).not.toMatch(/sg_|mt_hack_|sha256:/);
    return { code: r.status, out: r.stdout.trim().split('\n') };
  };
  const values = async () => ({
    brands: (await db.query('SELECT api_key FROM brands ORDER BY did')).rows.map((r) => r.api_key),
    hackathon_keys: (await db.query('SELECT api_key FROM hackathon_keys')).rows.map((r) => r.api_key),
  });
  const BEFORE = { brands: [...BRAND_KEYS, storedForm(NEW_KEY)], hackathon_keys: [HACK_KEY] };
  const AFTER = { brands: [...BRAND_KEYS, NEW_KEY].map(storedForm), hackathon_keys: [storedForm(HACK_KEY)] };
  const addBrand = (did: string, key: string) =>
    db.query("INSERT INTO brands (did, name, domain, api_key) VALUES ($1, 'n', 'd.example', $2)", [did, key]);

  beforeAll(async () => {
    const server = new pg.Client({ connectionString: ADMIN_URL });
    await server.connect();
    await server.query(`DROP DATABASE IF EXISTS ${DATABASE}`);
    await server.query(`CREATE DATABASE ${DATABASE}`);
    await server.end();
    const u = new URL(ADMIN_URL!);
    u.pathname = `/${DATABASE}`;
    db = new pg.Client({ connectionString: u.href });
    await db.connect();
    const schema = readFileSync(join(ROOT, 'src/invariants/fixtures/shared-schema.sql'), 'utf8');
    for (const table of ['brands', 'hackathon_keys']) {
      await db.query(schema.match(new RegExp(`CREATE TABLE ${table} \\([\\s\\S]*?\\n\\);`))![0]);
    }
  }, 60_000);
  afterAll(async () => { await db?.end(); });

  beforeEach(async () => {
    home = mkdtempSync(join(tmpdir(), 'hash-stored-keys-'));
    place = rescuePlace(home);
    await db.query('TRUNCATE brands, hackathon_keys');
    await addBrand('1', BRAND_KEYS[0]);
    await addBrand('2', BRAND_KEYS[1]);
    await addBrand('3', storedForm(NEW_KEY)); // issued after the deploy
    await db.query("INSERT INTO hackathon_keys (api_key, email, expires_at) VALUES ($1, 'e@example.org', now())", [HACK_KEY]);
    return () => rmSync(home, { recursive: true, force: true });
  });

  it('counts and changes nothing without --apply', async () => {
    expect(script()).toEqual({
      code: 0,
      out: [
        'dry run: brands rows=3, digest=1, to_convert=2, other_shape=0',
        'dry run: hackathon_keys rows=1, digest=0, to_convert=1, other_shape=0',
      ],
    });
    expect(await values()).toEqual(BEFORE);
    expect(existsSync(place.file)).toBe(false);
  });

  it('counts a key that was not issued by the service', async () => {
    await addBrand('4', 'demo');
    expect(script().out[0]).toBe('dry run: brands rows=4, digest=1, to_convert=3, other_shape=1');
  });

  it('converts every row, once, and brings the old state back', async () => {
    expect(script('--apply').code).toBe(0);
    expect(await values()).toEqual(AFTER);
    // The rescue file is encrypted, and both files are for the owner only.
    expect(readFileSync(place.file, 'latin1')).not.toContain('sg_');
    for (const path of [place.file, place.key]) expect(statSync(path).mode & 0o777).toBe(0o600);

    // A second run has nothing to do and leaves the way back alone.
    const rescue = readFileSync(place.file);
    expect(script('--apply')).toMatchObject({ code: 0, out: [expect.stringContaining('to_convert=0'), expect.stringContaining('to_convert=0')] });
    expect(readFileSync(place.file).equals(rescue)).toBe(true);

    expect(script('--restore').out[0]).toBe('dry run: brands in_rescue_file=2, to_restore=2, stay_digest=1');
    expect(await values()).toEqual(AFTER);
    expect(script('--restore', '--apply').code).toBe(0);
    expect(await values()).toEqual(BEFORE);
  });

  it('refuses when a rescue file of an earlier run exists', async () => {
    expect(script('--apply').code).toBe(0);
    await addBrand('4', `sg_${'e5'.repeat(16)}`);
    const before = await values();
    expect(script('--apply')).toEqual({
      code: 1, out: ['refused, nothing changed: a rescue file of an earlier run exists; --restore or --drop-rescue first'],
    });
    expect(await values()).toEqual(before);
  });

  it('changes nothing, and keeps no rescue file, when a statement fails half way', async () => {
    // The second table refuses its new value, after brands was rewritten.
    await db.query("ALTER TABLE hackathon_keys ADD CONSTRAINT no_digest CHECK (api_key NOT LIKE 'sha256:%')");
    try {
      expect(script('--apply')).toEqual({ code: 1, out: ['refused, nothing changed: 23514'] });
      expect(await values()).toEqual(BEFORE);
      expect(existsSync(place.file) || existsSync(place.key)).toBe(false);
    } finally {
      await db.query('ALTER TABLE hackathon_keys DROP CONSTRAINT no_digest');
    }
  });

  it('refuses two brands with the same key', async () => {
    await addBrand('4', BRAND_KEYS[0]);
    expect(script()).toEqual({ code: 1, out: ['refused, nothing changed: brands: two rows hold the same key'] });
  });

  it('gives nothing back without the right rescue key', async () => {
    expect(script('--restore').out).toEqual(['refused, nothing changed: no way back: a rescue file is missing']);
    script('--apply');
    writeFileSync(place.key, Buffer.alloc(32));
    expect(script('--restore', '--apply').out).toEqual(['refused, nothing changed: the rescue file cannot be opened with this key']);
    expect(await values()).toEqual(AFTER);
  });

  it('removes the way back only with --apply', () => {
    script('--apply');
    expect(script('--drop-rescue').out).toEqual(['dry run: rescue files to remove=2']);
    expect(existsSync(place.file) && existsSync(place.key)).toBe(true);
    expect(script('--drop-rescue', '--apply').out).toEqual(['applied: rescue files to remove=2']);
    expect(existsSync(place.file) || existsSync(place.key)).toBe(false);
  });
});
