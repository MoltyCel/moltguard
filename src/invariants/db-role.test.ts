// Invariant (docs/invariants/db-role.md): MoltGuard runs with a database role of
// its own that reaches the tables its statements name and nothing else, and it
// never creates a table.
//
// Runs against a real PostgreSQL 16, because only the server decides what a role
// may do. MOLTGUARD_TEST_PG names an empty one that takes the administrator
// `postgres` without a password (CI: the service container in ci.yml). Without
// it the database half is skipped on a developer's machine and fails in CI.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import { sqlInFile, sqlInSource } from './sql-statements.js';

const ROOT = join(import.meta.dirname, '..', '..');
const ADMIN_URL = process.env.MOLTGUARD_TEST_PG;
const DATABASE = 'moltguard_role_test';
const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');

const { statements, ddl, unread } = sqlInSource();

describe('the source', () => {
  it('creates and changes no table', () => {
    expect(ddl).toEqual([]);
  });

  it('has no statement this check cannot read', () => {
    expect(unread).toEqual([]);
    expect(statements.length).toBeGreaterThan(100);
  });

  it('reads both branches of a condition, and reports what it cannot read', () => {
    const { statements: found, unread: missed, ddl: made } = sqlInFile('x.ts', `
      const DAYS = 9;
      async function f(column: 'a' | 'b', name: string) {
        await client.query(\`SELECT \${column} FROM t WHERE d > \${DAYS} \${name ? 'AND x' : ''}\`);
        await query('SELECT * FROM ' + name);
        await query('CREATE TABLE IF NOT EXISTS t (a int)');
        c.req.query('limit');
      }`);
    expect(found.map((s) => s.sql)).toEqual([
      'SELECT a FROM t WHERE d > 9 AND x', 'SELECT a FROM t WHERE d > 9 ',
      'SELECT b FROM t WHERE d > 9 AND x', 'SELECT b FROM t WHERE d > 9 ',
    ]);
    expect(missed).toEqual(['src/x.ts:5']);
    expect(made).toEqual(['src/x.ts:6']);
  });
});

it('has a database to ask in CI', () => {
  if (process.env.CI) expect(ADMIN_URL, 'MOLTGUARD_TEST_PG').toBeTruthy();
});

describe.skipIf(!ADMIN_URL)('the role moltguard', () => {
  const url = (user: string) => {
    const u = new URL(ADMIN_URL!);
    u.username = user;
    u.pathname = `/${DATABASE}`;
    return u.href;
  };
  let admin: pg.Client;     // the database administrator
  let guard: pg.Client;     // logged in as moltguard
  const refusal = (sql: string) => guard.query(sql).then(() => 'allowed', (e: { code: string }) => e.code);

  beforeAll(async () => {
    const server = new pg.Client({ connectionString: ADMIN_URL });
    await server.connect();
    await server.query(`DROP DATABASE IF EXISTS ${DATABASE}`);
    await server.query(`DO $$ BEGIN
      IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'moltstack') THEN CREATE ROLE moltstack LOGIN; END IF; END $$`);
    await server.query(`CREATE DATABASE ${DATABASE}`);
    await server.end();

    admin = new pg.Client({ connectionString: url('postgres') });
    await admin.connect();
    // As in production, some tables belong to postgres and the rest to moltstack.
    await admin.query('GRANT CREATE ON SCHEMA public TO moltstack');
    await admin.query(read('src/invariants/fixtures/shared-schema.sql'));
    await admin.query('SET ROLE moltstack');
    await admin.query(read('migrations/2026-09-19_skill_audits.sql'));
    await admin.query(read('migrations/2026-12-24_moltguard_tables.sql'));
    await admin.query(read('migrations/2026-12-25_x402_kept_answers.sql'));
    await admin.query(read('migrations/2026-12-25_x402_kept_answers.sql')); // it may run again
    await admin.query('RESET ROLE');
    await admin.query(read('migrations/2026-12-25_brand_domain_proof.sql'));
    // Twice: the file promises that it can run again.
    await admin.query(read('ops/account/moltguard_role.sql'));
    await admin.query(read('ops/account/moltguard_role.sql'));

    guard = new pg.Client({ connectionString: url('moltguard') });
    await guard.connect();
  }, 60_000);
  afterAll(async () => {
    await guard?.end();
    await admin?.end();
  });

  it('may run every statement of the source', async () => {
    // EXPLAIN checks the rights without running the statement.
    const refused: string[] = [];
    for (const { where, sql } of statements) {
      await guard.query(`EXPLAIN (GENERIC_PLAN) ${sql}`)
        .catch((e: Error) => refused.push(`${where}: ${e.message}`));
    }
    expect(refused).toEqual([]);
  });

  it.each([
    ['a table of the API', 'SELECT 1 FROM foreign_table', '42501'],
    ['the e-mail address behind an API key', 'SELECT email FROM api_keys', '42501'],
    ['the address an agent registered from', 'SELECT registration_ip FROM agents', '42501'],
    ['the public key of an agent, for writing', "UPDATE agents SET public_key_hex = 'x'", '42501'],
    ['the request log, for reading', 'SELECT 1 FROM request_log', '42501'],
    ['a new table', 'CREATE TABLE t (a int)', '42501'],
    ['a new table that exists already', 'CREATE TABLE IF NOT EXISTS x402_receipts (a int)', '42501'],
    ['the role of the API', 'SET ROLE moltstack', '42501'],
    ['the key of a brand, for writing', "UPDATE brands SET api_key = 'x'", '42501'],
    ['the registered domain of a brand, for writing', "UPDATE brands SET domain = 'x'", '42501'],
  ])('is refused %s', async (_name, sql, code) => {
    expect(await refusal(sql)).toBe(code);
  });

  it('is not created when everyone may read a table', async () => {
    await admin.query('GRANT SELECT ON foreign_table TO PUBLIC');
    try {
      await expect(admin.query(`BEGIN; ${read('ops/account/moltguard_role.sql')}`))
        .rejects.toThrow('role moltguard also reaches: foreign_table');
    } finally {
      await admin.query('ROLLBACK');
      await admin.query('REVOKE SELECT ON foreign_table FROM PUBLIC');
    }
  });

  describe('with the service running', () => {
    let child: ChildProcess;
    let base: string;
    let output = '';
    const cwd = mkdtempSync(join(tmpdir(), 'moltguard-role-'));

    beforeAll(async () => {
      const port = await new Promise<number>((resolve) => {
        const s = createServer().listen(0, '127.0.0.1', () => {
          const { port: p } = s.address() as AddressInfo;
          s.close(() => resolve(p));
        });
      });
      base = `http://127.0.0.1:${port}`;
      child = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), join(ROOT, 'src', 'index.ts')], {
        cwd,
        env: {
          PATH: process.env.PATH, HOME: cwd, PORT: String(port),
          BASE_RPC_URL: 'http://127.0.0.1:9', MOLTGUARD_DB_URL: url('moltguard'),
          HARNESS_PASSWORD_HASH: '$2a$10$abcdefghijklmnopqrstuv', JWT_SECRET: 'x'.repeat(32),
          HACKATHON_REGISTRATION_ENABLED: '1',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      child.stdout!.on('data', (d) => { output += d; });
      child.stderr!.on('data', (d) => { output += d; });
      const deadline = Date.now() + 60_000;
      while (!(await fetch(`${base}/health`).then((r) => r.ok, () => false))) {
        if (child.exitCode !== null || Date.now() > deadline) throw new Error(`not started: ${output}`);
        await new Promise((r) => setTimeout(r, 100));
      }
    }, 70_000);
    afterAll(() => {
      child?.kill('SIGKILL');
      rmSync(cwd, { recursive: true, force: true });
    });

    it('starts and reaches the database as moltguard', async () => {
      expect(await (await fetch(`${base}/health`)).json()).toMatchObject({ database: 'connected' });
      const { rows } = await admin.query(
        `SELECT DISTINCT usename FROM pg_stat_activity WHERE application_name = 'moltguard' AND datname = $1`, [DATABASE]);
      expect(rows).toEqual([{ usename: 'moltguard' }]);
    });

    it('writes and reads its own tables', async () => {
      const register = () => fetch(`${base}/hackathon/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"email":"role@example.org"}',
      });
      expect((await register()).status).toBe(201);
      expect((await register()).status).toBe(409);
      expect(output).not.toMatch(/permission denied/);
    });
  });
});

// The three writers that used to create their table, called through the code.
describe.skipIf(!ADMIN_URL)('a table MoltGuard used to create', () => {
  it('is written without the right to create one', async () => {
    const u = new URL(ADMIN_URL!);
    u.username = 'moltguard';
    u.pathname = `/${DATABASE}`;
    process.env.MOLTGUARD_DB_URL = u.href;
    const { recordAudit, getAuditByHash, AUDITOR_VERSION } = await import('../services/skill.js');
    const { consumeFreeCall } = await import('../services/free-tier.js');
    const pool = (await import('../services/db.js')).default;
    try {
      const skillHash = `sha256:${'a'.repeat(64)}`;
      await recordAudit({
        skillHash, skillName: 'n', skillVersion: '1', githubUrl: 'u', profile: 'p',
        score: 90, passed: true, findings: [], auditorVersion: AUDITOR_VERSION,
      });
      expect(await getAuditByHash(skillHash)).toMatchObject({ score: 90 });
      const free = await consumeFreeCall({
        identity: { kind: 'did', id: 'did:moltrust:00000000000000aa', via: 'api_key', proofHash: null },
        net: '192.0.2.0/24', path: '/api/agent/score', priceKey: '/api/agent/score', listAmount: 1,
      });
      expect(free.status).toBe('granted');
    } finally {
      await pool.end();
    }
  });
});
