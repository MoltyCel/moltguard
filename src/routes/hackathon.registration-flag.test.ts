// POST /hackathon/register issues keys that skip the x402 paywall. It belongs
// to a time-boxed event, so it is off unless HACKATHON_REGISTRATION_ENABLED is
// set; when off it answers 410 and issues nothing. Database stubbed, no network.
import { afterEach, describe, expect, it, vi } from 'vitest';

const query = vi.fn(async (text: string) => {
  if (text.includes('FROM hackathon_keys')) return { rows: [], rowCount: 0 };
  if (text.includes('INSERT INTO hackathon_keys')) return { rows: [], rowCount: 1 };
  throw new Error(`unexpected query: ${text.slice(0, 60)}`);
});
vi.mock('../services/db.js', () => ({ default: { query }, query }));

const { default: hackathon } = await import('./hackathon.js');

let ip = 0;
const register = (email: string) => hackathon.request('/hackathon/register', {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'x-real-ip': `198.51.100.${++ip}` },
  body: JSON.stringify({ email }),
});
const inserts = () => query.mock.calls.filter(([t]) => String(t).includes('INSERT INTO hackathon_keys')).length;

afterEach(() => {
  delete process.env.HACKATHON_REGISTRATION_ENABLED;
  query.mockClear();
});

describe('POST /hackathon/register is off unless enabled', () => {
  it('flag unset: 410, no key issued, no query', async () => {
    const r = await register('a@example.org');
    expect(r.status).toBe(410);
    expect(((await r.json()) as any).api_key).toBeUndefined();
    expect(query).not.toHaveBeenCalled();
  });

  for (const v of ['0', 'false', 'off', '']) {
    it(`flag "${v}": 410, no key issued`, async () => {
      process.env.HACKATHON_REGISTRATION_ENABLED = v;
      const r = await register('b@example.org');
      expect(r.status).toBe(410);
      expect(inserts()).toBe(0);
    });
  }

  it('flag "1": 201, one key issued (no false refusal)', async () => {
    process.env.HACKATHON_REGISTRATION_ENABLED = '1';
    const r = await register('c@example.org');
    expect(r.status).toBe(201);
    expect(((await r.json()) as any).api_key).toMatch(/^mt_hack_[0-9a-f]{32}$/);
    expect(inserts()).toBe(1);
  });
});
