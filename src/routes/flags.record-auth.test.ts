// POST /api/flags/record writes flag_records, which GET /api/flags serves and
// the outcome tracker settles. It takes the internal JWT (middleware/auth.ts),
// like /internal/*. Database stubbed, ephemeral JWT secret, no network.
import { beforeEach, describe, expect, it, vi } from 'vitest';

process.env.JWT_SECRET = 'test-only-' + Math.random().toString(36).slice(2);

const query = vi.fn(async () => ({ rows: [], rowCount: 1 }));
const connect = vi.fn(async () => ({ query, release: () => {} }));
vi.mock('../services/db.js', () => ({ default: { connect, query }, query }));

const { default: flags } = await import('./flags.js');
const { signJWT } = await import('../middleware/auth.js');

const record = (headers: Record<string, string> = {}) => flags.request('/api/flags/record', {
  method: 'POST',
  headers: { 'content-type': 'application/json', ...headers },
  body: JSON.stringify({ market_id: '5765055', anomaly_score: 0.9 }),
});

beforeEach(() => { query.mockClear(); connect.mockClear(); });

describe('POST /api/flags/record needs the internal JWT', () => {
  it('no Authorization header: 401, nothing written', async () => {
    const r = await record();
    expect(r.status).toBe(401);
    expect(connect).not.toHaveBeenCalled();
  });

  it('token signed with another secret: 401, nothing written', async () => {
    const h = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
    const b = Buffer.from('{"sub":"x"}').toString('base64url');
    const r = await record({ authorization: `Bearer ${h}.${b}.${Buffer.alloc(32).toString('base64url')}` });
    expect(r.status).toBe(401);
    expect(connect).not.toHaveBeenCalled();
  });

  it('valid internal token: 200, row written (no false refusal)', async () => {
    const now = Math.floor(Date.now() / 1000);
    const r = await record({ authorization: `Bearer ${signJWT({ sub: 'harness-operator', iat: now, exp: now + 60 })}` });
    expect(r.status).toBe(200);
    expect(((await r.json()) as any).success).toBe(true);
    expect(query).toHaveBeenCalledTimes(1);
  });
});
