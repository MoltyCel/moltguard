// The existence lookups behind the X402-FIX check: Gamma's answer codes map to
// true / false / null, and null never means "exists".
import { describe, it, expect } from 'vitest';
import { polymarketMarketExists } from './x402-id-exists.js';

const answer = (status: number) => (async () => new Response('{}', { status })) as unknown as typeof fetch;

describe('polymarketMarketExists', () => {
  it('200 is a known market', async () => {
    expect(await polymarketMarketExists('1339767', answer(200))).toBe(true);
  });
  it('404 and 422 are unknown markets', async () => {
    expect(await polymarketMarketExists('999999999', answer(404))).toBe(false);
    expect(await polymarketMarketExists('0xabc', answer(422))).toBe(false);
  });
  it('5xx and network errors are "could not ask", not "exists"', async () => {
    expect(await polymarketMarketExists('1339767', answer(503))).toBeNull();
    const broken = (async () => { throw new Error('down'); }) as unknown as typeof fetch;
    expect(await polymarketMarketExists('1339767', broken)).toBeNull();
  });
});
