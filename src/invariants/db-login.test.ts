// Invariant (docs/invariants/db-login.md): MoltGuard logs in to PostgreSQL as
// its operating system account and never sends a password.
//
// The real pool runs. The server is a stand-in that speaks the first messages of
// the PostgreSQL protocol: it asks for a password or accepts the login, and
// records every message the client sends after the startup packet.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type AddressInfo, type Server } from 'node:net';
import { join } from 'node:path';
import { Client, type Pool } from 'pg';

const PASSWORD = 'zq-not-a-real-password';

const message = (type: string, body: Buffer) => {
  const head = Buffer.alloc(5);
  head.write(type);
  head.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
};
const int32 = (n: number) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
const ASK_FOR_PASSWORD = message('R', int32(3));
const READY = message('Z', Buffer.from('I'));
const LOGIN_OK = Buffer.concat([message('R', int32(0)), READY]);
const EMPTY_RESULT = Buffer.concat([message('C', Buffer.from('SELECT 0\0')), READY]);

let dir: string;
let pool: Pool | null;
const servers: Server[] = [];

/** Listen on a port of 127.0.0.1 or on a socket file; collect what clients send. */
async function fakePostgres(where: number | string, reply: Buffer) {
  const received: Buffer[] = [];
  const server = createServer((socket) => {
    let started = false;
    socket.on('error', () => {});
    socket.on('data', (chunk) => {
      const data = chunk as Buffer;
      if (!started) {
        started = true;
        socket.write(reply);
        return;
      }
      received.push(data);
      socket.write(data[0] === 'Q'.charCodeAt(0) ? EMPTY_RESULT : LOGIN_OK);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => {
    if (typeof where === 'string') server.listen(where, resolve);
    else server.listen(where, '127.0.0.1', resolve);
  });
  return { received, port: (server.address() as AddressInfo).port };
}

async function loadPool(): Promise<Pool> {
  pool = (await import('../services/db.js')).default;
  return pool;
}

beforeEach(() => {
  // Short path: a socket file name may not exceed about 100 bytes.
  dir = mkdtempSync('/tmp/mg-db-');
  pool = null;
  vi.resetModules();
  // Every place the driver could take a password from is filled.
  const pgpass = join(dir, 'pgpass');
  writeFileSync(pgpass, `*:*:*:*:${PASSWORD}\n`, { mode: 0o600 });
  vi.stubEnv('PGPASSFILE', pgpass);
  vi.stubEnv('PGPASSWORD', PASSWORD);
  vi.stubEnv('MOLTGUARD_DB_URL', undefined);
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await pool?.end();
  for (const s of servers.splice(0)) s.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('the database login', () => {
  it.each([
    ['nothing', undefined],
    ['localhost', 'postgresql://moltstack@localhost/moltstack'],
    ['localhost with the default port', 'postgresql://moltstack@localhost:5432/moltstack'],
    ['127.0.0.1', 'postgresql://moltstack@127.0.0.1/moltstack'],
    ['::1', 'postgresql://moltstack@[::1]:5432/moltstack'],
  ])('goes through the local socket when %s is configured', async (_name, url) => {
    vi.stubEnv('MOLTGUARD_DB_URL', url);
    const { options } = await loadPool();
    const { host, port, user, database } = new Client(options);
    expect({ host, port, user, database }).toEqual({
      host: '/var/run/postgresql', port: 5432, user: 'moltstack', database: 'moltstack',
    });
  });

  it('leaves another host and port alone', async () => {
    vi.stubEnv('MOLTGUARD_DB_URL', 'postgresql://lab@127.0.0.1:1/lab');
    const { options } = await loadPool();
    const { host, port, user, database } = new Client(options);
    expect({ host, port, user, database }).toEqual({ host: '127.0.0.1', port: 1, user: 'lab', database: 'lab' });
  });

  it.each([
    ['PGPASSWORD', () => vi.stubEnv('PGPASSFILE', '/dev/null')],
    ['the password file', () => vi.stubEnv('PGPASSWORD', undefined)],
  ])('sends no password from %s when the server asks for one', async (_name, only) => {
    only();
    const server = await fakePostgres(0, ASK_FOR_PASSWORD);
    vi.stubEnv('MOLTGUARD_DB_URL', `postgresql://moltstack@127.0.0.1:${server.port}/moltstack`);
    const p = await loadPool();
    await expect(p.query('select 1')).rejects.toThrow(/does not use a password/);
    expect(Buffer.concat(server.received).toString()).not.toContain(PASSWORD);
  });

  it('works over a socket that accepts the account', async () => {
    const server = await fakePostgres(join(dir, '.s.PGSQL.5432'), LOGIN_OK);
    vi.stubEnv('PGPORT', '5432');
    vi.stubEnv('MOLTGUARD_DB_URL', `postgresql://moltstack@${encodeURIComponent(dir)}/moltstack`);
    const p = await loadPool();
    await expect(p.query('select 1')).resolves.toMatchObject({ rows: [] });
    expect(Buffer.concat(server.received).toString()).not.toContain(PASSWORD);
  });

  it('refuses a configured password at startup without repeating it', async () => {
    vi.stubEnv('MOLTGUARD_DB_URL', `postgresql://moltstack:${PASSWORD}@127.0.0.1:9/moltstack`);
    const error = await loadPool().then(() => null, (e: Error) => e);
    expect(error?.message).toMatch(/MOLTGUARD_DB_URL must not carry a password/);
    expect(error?.message).not.toContain(PASSWORD);
  });
});

describe('the source', () => {
  const root = join(import.meta.dirname, '..');
  const files = readdirSync(root, { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));

  it('opens database connections in services/db.ts only', () => {
    const users = files.filter((f) => /(from|import\(|require\()\s*['"]pg['"]/.test(readFileSync(join(root, f), 'utf8')));
    expect(users).toEqual(['services/db.ts']);
  });
});
