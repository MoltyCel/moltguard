// Invariant (docs/invariants/health-names-database.md): GET /health says whether
// the database answers, and keeps answering 200 while it does not.
//
// The real route and the real pool run. The database is a stand-in that speaks
// the first messages of the PostgreSQL protocol and can be taken away.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import type { Pool } from 'pg';

const message = (type: string, body: Buffer) => {
  const head = Buffer.alloc(5);
  head.write(type);
  head.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
};
const READY = message('Z', Buffer.from('I'));
const LOGIN_OK = Buffer.concat([message('R', Buffer.alloc(4)), READY]);
const RESULT = Buffer.concat([message('C', Buffer.from('SELECT 1\0')), READY]);

let server: Server;
let pool: Pool;
let sockets: Socket[];
let queries: number;
let silent: boolean;

async function stopDatabase() {
  for (const s of sockets) s.destroy();
  if (server.listening) await new Promise((resolve) => server.close(resolve));
}

async function loadHealth() {
  const { default: routes } = await import('../routes/health.js');
  pool = (await import('../services/db.js')).default;
  return async () => {
    const res = await routes.request('/health');
    return { code: res.status, body: (await res.json()) as Record<string, unknown> };
  };
}

beforeEach(async () => {
  vi.resetModules();
  sockets = [];
  queries = 0;
  silent = false;
  server = createServer((socket) => {
    sockets.push(socket);
    let started = false;
    socket.on('error', () => {});
    socket.on('data', () => {
      if (!started) {
        started = true;
        socket.write(LOGIN_OK);
        return;
      }
      queries += 1;
      if (!silent) socket.write(RESULT);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  vi.stubEnv('MOLTGUARD_DB_URL', `postgresql://lab@127.0.0.1:${(server.address() as AddressInfo).port}/lab`);
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await stopDatabase();
  await pool.end();
});

describe('GET /health', () => {
  it('says connected while the database answers', async () => {
    const health = await loadHealth();
    expect(await health()).toMatchObject({ code: 200, body: { status: 'ok', database: 'connected' } });
  });

  it('says unavailable when the database cannot be reached, and stays 200', async () => {
    await stopDatabase();
    const health = await loadHealth();
    expect(await health()).toMatchObject({ code: 200, body: { status: 'ok', database: 'unavailable' } });
  });

  it('follows a database that goes away while the service runs', async () => {
    const health = await loadHealth();
    expect((await health()).body.database).toBe('connected');
    await stopDatabase();
    expect((await health()).body.database).toBe('unavailable');
  });

  it('does not wait for a database that never answers, and asks it once at a time', async () => {
    silent = true;
    const health = await loadHealth();
    const started = Date.now();
    const answers = await Promise.all([health(), health(), health(), health()]);
    expect(answers.map((a) => a.body.database)).toEqual(Array(4).fill('unavailable'));
    // The deploy probe gives up after 5 s and would read no answer at all.
    expect(Date.now() - started).toBeLessThan(4000);
    expect(queries).toBe(1);
  });
});

describe('the OpenAPI document', () => {
  type Schema = { required: string[]; properties: Record<string, { type: string; enum?: string[]; format?: string }> };

  it('describes the answer of /health: every field, and both values of database', async () => {
    const health = await loadHealth();
    const { default: openapi } = await import('../routes/openapi.js');
    const doc = (await (await openapi.request('/openapi.json')).json()) as any;
    // The schema the route points to, not one picked by name.
    const { $ref } = doc.paths['/health'].get.responses['200'].content['application/json'].schema;
    const schema: Schema = doc.components.schemas[$ref.split('/').pop()];

    const connected = (await health()).body;
    await stopDatabase();
    const unavailable = (await health()).body;
    expect([connected.database, unavailable.database]).toEqual(['connected', 'unavailable']);

    for (const answer of [connected, unavailable]) {
      expect(Object.keys(schema.properties).sort()).toEqual(Object.keys(answer).sort());
      expect([...schema.required].sort()).toEqual(Object.keys(answer).sort());
      for (const [field, value] of Object.entries(answer)) {
        expect(typeof value, field).toBe(schema.properties[field].type);
      }
      expect(schema.properties.status.enum).toEqual([answer.status]);
      expect(schema.properties.timestamp.format).toBe('date-time');
      expect(new Date(answer.timestamp as string).toISOString()).toBe(answer.timestamp);
    }
    expect(schema.properties.database.enum).toEqual([connected.database, unavailable.database]);
  });
});

describe('the pool', () => {
  it('survives the loss of an idle connection', async () => {
    await loadHealth();
    // An 'error' event without a listener ends the process.
    expect(() => pool.emit('error', new Error('terminating connection'), {} as never)).not.toThrow();
  });
});
