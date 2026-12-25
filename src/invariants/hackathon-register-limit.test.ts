// Invariant (docs/invariants/hackathon-register-limit.md): one client gets three
// hackathon keys per hour, and cannot choose the address it is counted under.
//
// The real route and the real client address rule run. Only the socket address,
// the clock and the database are set by the test.
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const query = vi.fn(async (text: string) => {
  if (text.includes('FROM hackathon_keys')) return { rows: [], rowCount: 0 };
  if (text.includes('INSERT INTO hackathon_keys')) return { rows: [], rowCount: 1 };
  throw new Error(`unexpected query: ${text.slice(0, 60)}`);
});
vi.mock('../services/db.js', () => ({ default: { query }, query }));

const { default: hackathon } = await import('../routes/hackathon.js');

const HOUR = 3600_000;
const saved = process.env.HACKATHON_REGISTRATION_ENABLED;
let clock = Date.now();
let mail = 0;

beforeAll(() => {
  process.env.HACKATHON_REGISTRATION_ENABLED = '1';
  vi.useFakeTimers({ toFake: ['Date'] });
});
afterAll(() => {
  vi.useRealTimers();
  if (saved === undefined) delete process.env.HACKATHON_REGISTRATION_ENABLED;
  else process.env.HACKATHON_REGISTRATION_ENABLED = saved;
});
// Two hours between tests: every window of the previous test has ended.
beforeEach(() => {
  clock += 2 * HOUR;
  vi.setSystemTime(clock);
  query.mockClear();
});

type Sender = { peer?: string; headers?: Record<string, string> };

/** Every request names a new e-mail address, so only the limit can refuse it. */
const register = async ({ peer = '127.0.0.1', headers = {} }: Sender): Promise<number> =>
  (await hackathon.request(
    '/hackathon/register',
    {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ email: `limit-${++mail}@example.org` }),
    },
    { incoming: { socket: { remoteAddress: peer, remotePort: 40000, remoteFamily: 'IPv4' } } },
  )).status;
/** A client behind the local reverse proxy. */
const client = (address: string): Sender => ({ headers: { 'X-Real-IP': address } });

async function statuses(count: number, sender: (i: number) => Sender): Promise<number[]> {
  const out: number[] = [];
  for (let i = 0; i < count; i++) out.push(await register(sender(i)));
  return out;
}
const issued = () => query.mock.calls.filter(([t]) => String(t).includes('INSERT INTO hackathon_keys')).length;

describe('POST /hackathon/register issues three keys per client and hour', () => {
  it('refuses the fourth, and issues again after the hour', async () => {
    const from = client('198.51.100.1');
    expect(await statuses(4, () => from)).toEqual([201, 201, 201, 429]);
    expect(issued()).toBe(3);
    vi.setSystemTime(clock + HOUR + 1);
    expect(await register(from)).toBe(201);
  });

  it('leaves another address alone', async () => {
    await statuses(4, () => client('198.51.100.2'));
    expect(await register(client('198.51.100.3'))).toBe(201);
  });

  it.each(['X-Real-IP', 'X-Forwarded-For', 'CF-Connecting-IP'])(
    'ignores %s from a peer that is not a trusted proxy', async (name) => {
      const rotating = (i: number): Sender => ({
        peer: '203.0.113.50', headers: { [name]: `198.51.100.${100 + i}` },
      });
      expect(await statuses(4, rotating)).toEqual([201, 201, 201, 429]);
      expect(issued()).toBe(3);
    });

  it('counts peers without a header apart', async () => {
    await statuses(4, () => ({ peer: '203.0.113.51' }));
    expect(await register({ peer: '203.0.113.52' })).toBe(201);
  });

  it('treats the addresses of one IPv6 /64 as one client', async () => {
    expect(await statuses(4, (i) => client(`2001:db8:1:2::${i + 1}`))).toEqual([201, 201, 201, 429]);
    expect(await register(client('2001:db8:1:3::1'))).toBe(201);
  });
});

describe('the source', () => {
  const src = join(import.meta.dirname, '..');
  const HEADER = /['"`](?:x-real-ip|x-forwarded-for|cf-connecting-ip)['"`]/i;

  it('reads a forwarding header in one place, after the check of the peer', () => {
    const readers = (readdirSync(src, { recursive: true }) as string[])
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
      .filter((f) => HEADER.test(readFileSync(join(src, f), 'utf8')));
    expect(readers).toEqual([join('middleware', 'clientIp.ts')]);
  });
});
