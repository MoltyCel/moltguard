// Attack tests for the free-tier claims: one request per 10 minutes per client
// IP on the two free lookups, and what the free score leaves out.
import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('../services/db.js', async () => (await import('./lab.js')).dbModule());

const lab = await import('./lab.js');
const app = await lab.loadApp();

// Only Date is faked: the window is measured with Date.now(), and the event
// loop the database stand-in yields to keeps running.
vi.useFakeTimers({ toFake: ['Date'] });
let clock = Date.UTC(2027, 0, 1);
/** Move past the current rate-limit window. */
function nextWindow() {
  clock += 11 * 60_000;
  vi.setSystemTime(clock);
}

const DAY = 86400;
function history(addr: string) {
  const t = Math.floor(clock / 1000) - 120 * DAY;
  return [
    { hash: '0x' + '01'.repeat(32), from: '0x' + '9'.repeat(40), to: addr, value: '1000', timeStamp: String(t) },
    { hash: '0x' + '02'.repeat(32), from: addr, to: '0x' + '8'.repeat(40), value: '0', timeStamp: String(t + DAY) },
  ];
}

let n = 0;
const freshWallet = () => '0x' + (++n).toString(16).padStart(40, '0');

beforeEach(() => {
  lab.resetStubs();
  lab.db.reset();
  nextWindow();
  lab.stubChain({ block: 23_000_000, usdcMicro: 5_000_000n });
  lab.stub('https://gamma-api.polymarket.com/markets/', () => lab.json({ question: 'q', volume: '100', volume24hr: '1' }));
});

const SPOOF_HEADERS: Array<Record<string, string>> = [
  { 'X-Forwarded-For': '198.51.100.1' },
  { 'X-Real-IP': '198.51.100.2' },
  { 'CF-Connecting-IP': '198.51.100.3' },
  { 'X-Forwarded-For': '198.51.100.4, 198.51.100.5', 'X-Real-IP': '198.51.100.6' },
];

describe('G003: one free lookup per 10 minutes per client IP', () => {
  it('G003: a second GET /api/agent/score-free/:address inside the window is 429 and runs no lookup', async () => {
    expect((await app.request(`/api/agent/score-free/${freshWallet()}`)).status).toBe(200);
    const before = lab.outbound.length;
    const res = await app.request(`/api/agent/score-free/${freshWallet()}`);
    expect(res.status).toBe(429);
    expect((await res.json()).error).toBe('rate_limited');
    expect(lab.outbound.length).toBe(before);
  });

  it('G003: rotating proxy headers on GET /api/agent/score-free/:address does not open a new bucket', async () => {
    expect((await app.request(`/api/agent/score-free/${freshWallet()}`)).status).toBe(200);
    for (const headers of SPOOF_HEADERS) {
      const res = await app.request(`/api/agent/score-free/${freshWallet()}`, { headers });
      expect(res.status).toBe(429);
    }
  });

  it('G003: a second GET /api/market/check-free/:marketId inside the window is 429 and runs no lookup', async () => {
    expect((await app.request('/api/market/check-free/111111')).status).toBe(200);
    const before = lab.outbound.length;
    const res = await app.request('/api/market/check-free/222222');
    expect(res.status).toBe(429);
    expect(lab.outbound.length).toBe(before);
  });

  it('G003: rotating proxy headers on GET /api/market/check-free/:marketId does not open a new bucket', async () => {
    expect((await app.request('/api/market/check-free/333333')).status).toBe(200);
    for (const headers of SPOOF_HEADERS) {
      expect((await app.request('/api/market/check-free/444444', { headers })).status).toBe(429);
    }
  });

  it('G003: a call to GET /api/market/check-free/:marketId does not buy a second GET /api/agent/score-free/:address', async () => {
    expect((await app.request('/api/market/check-free/555555')).status).toBe(200);
    expect((await app.request(`/api/agent/score-free/${freshWallet()}`)).status).toBe(429);
  });

  it('G003 silence: the first GET /api/agent/score-free/:address after the window has passed is served', async () => {
    expect((await app.request(`/api/agent/score-free/${freshWallet()}`)).status).toBe(200);
    expect((await app.request(`/api/agent/score-free/${freshWallet()}`)).status).toBe(429);
    nextWindow();
    expect((await app.request(`/api/agent/score-free/${freshWallet()}`)).status).toBe(200);
  });
});

describe('G004: the free score carries the score only', () => {
  it('G004: GET /api/agent/score-free/:address for a wallet with history has no breakdown, signals or wallet data', async () => {
    const addr = freshWallet();
    lab.stubChain({ block: 23_000_000, usdcMicro: 5_000_000n, txs: history(addr) });
    const res = await app.request(`/api/agent/score-free/${addr}`);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(Object.keys(body).sort()).toEqual(['_meta', 'score', 'wallet']);
    expect(JSON.stringify(body)).not.toMatch(/breakdown|signals|walletAge|txCount|counterparties|sybil/i);
  });

  it('G004 silence: GET /api/agent/score-free/:address still gives the score the paid GET /api/agent/score/:address gives, which alone carries the breakdown', async () => {
    const addr = freshWallet();
    lab.stubChain({ block: 23_000_000, usdcMicro: 5_000_000n, txs: history(addr) });
    const free = await (await app.request(`/api/agent/score-free/${addr}`)).json();
    const paid = await (await app.request(`/api/agent/score/${addr}`)).json();
    expect(paid.breakdown).toBeDefined();
    expect(free.score).toBe(paid.score);
    expect(free.score).toBeGreaterThan(0);
  });
});
