// A market id from the request must not change where the call to Polymarket goes:
// it is one path segment under /markets/, or there is no call.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../middleware/rateLimit.js', () => ({ rateLimit: async (_c: unknown, next: () => Promise<void>) => next() }));

import app from './market.js';
import { checkMarketIntegrity } from '../services/market.js';

const ORIGIN = 'https://gamma-api.polymarket.com';
let called: URL[] = [];

beforeEach(() => {
  called = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    called.push(new URL(url));
    return new Response(JSON.stringify({ question: 'q', volume: '10', volume24hr: '1' }), { status: 200 });
  }));
});
afterEach(() => { vi.unstubAllGlobals(); });

describe('checkMarketIntegrity', () => {
  it.each(['../x', 'a%2Fb', 'a/b', '1339767?a=b', '1339767#x', '..%2Fx', 'a b'])('%s stays one path segment', async (id) => {
    await checkMarketIntegrity(id);
    expect(called).toHaveLength(1);
    const [url] = called;
    expect(url.origin).toBe(ORIGIN);
    expect(url.search + url.hash).toBe('');
    const segments = url.pathname.split('/');
    expect(segments).toHaveLength(3);
    expect(segments[1]).toBe('markets');
    expect(decodeURIComponent(segments[2])).toBe(id);
  });

  it.each(['..', '.', ''])('"%s" cannot be a segment: no call', async (id) => {
    const result = await checkMarketIntegrity(id);
    expect(called).toEqual([]);
    expect(result.assessment).toMatch(/unavailable/);
  });
});

describe.each(['/api/market/check-free/', '/api/market/check/'])('GET %s:marketId', (route) => {
  it.each([
    ['../x', '..%2Fx'],
    ['../tags', '..%2Ftags'],
    ['a%2Fb', 'a%252Fb'],
    ['a/b/c', 'a%2Fb%2Fc'],
    ['1339767?a=b', '1339767%3Fa%3Db'],
    ['a condition id', '0x' + 'ab'.repeat(32)],
    ['a slug', 'xi-jinping-out-before-2027'],
    ['zero', '0'],
  ])('%s: 400 and no call', async (_name, sent) => {
    const res = await app.request(route + sent);
    expect(called.map(String)).toEqual([]);
    expect(res.status).toBe(400);
    expect((await res.json() as { error: string }).error).toBe('invalid_market_id');
  });

  it('a Gamma market id is looked up', async () => {
    const id = route.includes('free') ? '1339767' : '559651';
    const res = await app.request(route + id);
    expect(res.status).toBe(200);
    expect((await res.json() as { marketId: string }).marketId).toBe(id);
    expect(called.map(String)).toEqual([`${ORIGIN}/markets/${id}`]);
  });
});
