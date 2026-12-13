// The route list of GET /api/info. Every line is either free, and then its
// path is in X402_FREE_PATHS, or paid, and then it has an X402_PRICES entry
// with the price the line shows. api-info-endpoints.test.ts holds both.
//
// ops ADOPT-KLEIN-1210 (Console report, ADOPT round 10.12.2026): the paid list
// named GET /api/market/feed at $0.02 while the price table had no entry and
// X402_FREE_PATHS served it free since 2026-09-14. The document said one thing
// and the middleware did another.

import { X402_FREE_PATHS, X402_PRICES, matchPriceKey } from '../middleware/x402-prices.js';

export const API_INFO_ENDPOINTS: { free: string[]; paid: string[] } = {
  free: [
    'GET  /health',
    'GET  /api/info',
    'GET  /api/agent/sample',
    'GET  /api/market/sample',
    'GET  /api/agent/score-free/:address  (1/10min)',
    'GET  /api/market/check-free/:id      (1/10min)',
    'GET  /api/market/feed',
    'POST /api/credential/verify',
    'GET  /skill/info',
    'GET  /skill/schema',
    'GET  /skill/audit?url=<github-url>   (5/hr)',
    'GET  /skill/verify/:skillHash',
    'GET  /skill/verify/did/:did',
    'GET  /shopping/info',
    'GET  /shopping/schema',
    'GET  /shopping/receipt/:id',
    'POST /shopping/verify',
    'GET  /travel/info',
    'GET  /travel/schema',
    'GET  /travel/receipt/:id',
    'GET  /travel/trip/:tripId',
    'POST /travel/verify',
    'POST /prediction/wallet-link',
    'GET  /prediction/wallet/:address',
    'GET  /prediction/leaderboard',
  ],
  paid: [
    'GET  /api/agent/score/:address    ($0.01)',
    'GET  /api/agent/detail/:address   ($0.01)',
    'GET  /api/sybil/scan/:address     ($0.02)',
    'GET  /api/market/check/:id        ($0.01)',
    'POST /api/credential/issue        ($0.02)',
    'POST /vc/skill/issue              ($5.00)',
    'GET  /prediction/integrity/:id    ($0.02)',
    'POST /vc/prediction/issue         ($5.00)',
    'POST /vc/buyer-agent/issue        ($5.00)',
    'POST /vc/travel-agent/issue       ($5.00)',
  ],
};

/** "GET  /a/b/:id  (x)" -> ["GET", "/a/b"]: method and the path up to the first placeholder or query. */
export function parseListing(line: string): { method: string; path: string; shown: string | null } {
  const m = /^(GET|POST|PUT|PATCH|DELETE)\s+(\S+)(.*)$/.exec(line.trim());
  if (!m) throw new Error(`unreadable /api/info line: ${line}`);
  const raw = m[2].split('?')[0];
  const fixed = raw.split('/').filter((seg) => !/^[:<{]/.test(seg)).join('/');
  const price = /\(\$(\d+\.\d{2})\)/.exec(m[3]);
  return { method: m[1], path: fixed || '/', shown: price ? price[1] : null };
}

function isFreePath(path: string): boolean {
  return X402_FREE_PATHS.some((p) => path === p || path.startsWith(p + '/'));
}

/**
 * Lines that are neither priced nor marked free. Empty means the document and
 * the middleware agree. A paid line must match a price entry and show its
 * price; a free line must be a free path and carry no price.
 */
export function listingProblems(endpoints: { free: string[]; paid: string[] }): string[] {
  const problems: string[] = [];
  for (const line of endpoints.free) {
    const { path, shown } = parseListing(line);
    if (!isFreePath(path)) problems.push(`free but not in X402_FREE_PATHS: ${line.trim()}`);
    if (shown !== null) problems.push(`free but shows a price: ${line.trim()}`);
  }
  for (const line of endpoints.paid) {
    const { method, path, shown } = parseListing(line);
    const key = matchPriceKey(method, path);
    if (key === null) { problems.push(`paid but no X402_PRICES entry: ${line.trim()}`); continue; }
    if (isFreePath(path)) problems.push(`paid but served free: ${line.trim()}`);
    if (shown === null || Number(shown) !== X402_PRICES[key]) {
      problems.push(`shown price ${shown} differs from ${X402_PRICES[key]}: ${line.trim()}`);
    }
  }
  return problems;
}
