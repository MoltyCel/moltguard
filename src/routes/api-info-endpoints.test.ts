import { describe, expect, it } from 'vitest';
import { API_INFO_ENDPOINTS, listingProblems, parseListing } from './api-info-endpoints.js';

// ops ADOPT-KLEIN-1210: /api/info listed GET /api/market/feed as paid ($0.02)
// with no X402_PRICES entry; the middleware served it free.

describe('/api/info route list', () => {
  it('every listed route has a price or is marked free', () => {
    expect(listingProblems(API_INFO_ENDPOINTS)).toEqual([]);
  });

  it('a paid line without a price entry fails', () => {
    const problems = listingProblems({
      free: [],
      paid: ['GET  /api/market/feed             ($0.02)', 'GET  /api/nowhere/:id  ($0.01)'],
    });
    expect(problems).toHaveLength(2);
    expect(problems.some((p) => p.startsWith('paid but no X402_PRICES entry: GET  /api/nowhere'))).toBe(true);
    expect(problems.some((p) => p.startsWith('paid but no X402_PRICES entry: GET  /api/market/feed'))).toBe(true);
  });

  it('a free line outside X402_FREE_PATHS fails', () => {
    expect(listingProblems({ free: ['GET  /api/agent/score/:address'], paid: [] }))
      .toEqual(['free but not in X402_FREE_PATHS: GET  /api/agent/score/:address']);
  });

  it('a shown price that differs from the table fails', () => {
    expect(listingProblems({ free: [], paid: ['GET  /api/agent/score/:address  ($0.05)'] }))
      .toHaveLength(1);
  });

  it('parses method, fixed path and shown price', () => {
    expect(parseListing('GET  /skill/audit?url=<github-url>   (5/hr)'))
      .toEqual({ method: 'GET', path: '/skill/audit', shown: null });
    expect(parseListing('GET  /prediction/integrity/:id    ($0.02)'))
      .toEqual({ method: 'GET', path: '/prediction/integrity', shown: '0.02' });
  });
});
