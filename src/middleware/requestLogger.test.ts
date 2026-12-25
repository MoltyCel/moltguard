// request_log.ip holds the network of the caller, never the address (ops FIX-MOLTGUARD-IPV6-1223).
//
// The middleware runs as mounted, behind a loopback peer that sets X-Real-IP
// like nginx does. Only the database is replaced. The cases are those of
// moltrust-api tests/test_trust_ring_long.py for app/ip_anon.py: both services
// write the same column, so one network must be one string in both.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';

const db = vi.hoisted(() => ({ calls: [] as { sql: string; params: unknown[] }[] }));
vi.mock('../services/db.js', () => ({
  default: {
    query: async (sql: string, params: unknown[]) => {
      db.calls.push({ sql, params });
      return { rows: [] };
    },
  },
}));

import { requestLogger } from './requestLogger.js';

const app = new Hono();
app.use('*', requestLogger);
app.get('/probe', (c) => c.text('ok'));

beforeEach(() => {
  db.calls.length = 0;
});

async function stored(address: string | undefined, peer = '127.0.0.1') {
  const headers: Record<string, string> = address === undefined ? {} : { 'X-Real-IP': address };
  await app.request('/probe', { headers }, {
    incoming: { socket: { remoteAddress: peer, remotePort: 40000, remoteFamily: 'IPv4' } },
  });
  const insert = db.calls.find((q) => q.sql.includes('INSERT INTO request_log'));
  const geo = db.calls.find((q) => q.sql.includes('ip_geo_cache'));
  return { log: insert?.params[3], geo: geo?.params[0] };
}

// Documentation ranges (RFC 3849, RFC 5737).
const CASES: [address: string, network: string][] = [
  // One /64 in every spelling: compressed, written out, leading zeros, host bits.
  ['2001:db8:12::a', '2001:db8:12::'],
  ['2001:db8:12:0:0:0:0:b', '2001:db8:12::'],
  ['2001:db8:12:0000::1:2:3', '2001:db8:12::'],
  ['2001:db8:12:0:abcd:ef01:2345:6789', '2001:db8:12::'],
  ['2001:db8:12:7::1', '2001:db8:12:7::'],
  ['2001:db8:12:7:0:0:0:1', '2001:db8:12:7::'],
  ['2001:db8:12:0007:ffff:ffff:ffff:ffff', '2001:db8:12:7::'],
  ['2001:DB8:12:7::A', '2001:db8:12:7::'],
  ['2001:db8::a', '2001:db8::'],
  ['2001:0:0:1::a', '2001:0:0:1::'],
  ['fe80::1%eth0', 'fe80::'],
  // A network stays what it is.
  ['2001:db8:12:7::', '2001:db8:12:7::'],
  ['198.51.100.0', '198.51.100.0'],
  ['198.51.100.77', '198.51.100.0'],
  // An IPv4-mapped address is the IPv4 address it carries, in either notation.
  ['::ffff:198.51.100.77', '198.51.100.0'],
  ['::FFFF:198.51.100.77', '198.51.100.0'],
  ['::ffff:c633:644d', '198.51.100.0'],
];

describe('requestLogger', () => {
  it.each(CASES)('stores %s as %s', async (address, network) => {
    expect(await stored(address)).toEqual({ log: network, geo: network });
  });

  it.each(['unknown', 'localhost', '127.0.0.1', '::1', 'not-an-ip'])('stores %s unchanged', async (value) => {
    expect((await stored(value)).log).toBe(value);
  });

  it('stores the network of a caller that connects without a proxy', async () => {
    expect((await stored(undefined, '2001:db8:12:7::a')).log).toBe('2001:db8:12:7::');
  });
});
