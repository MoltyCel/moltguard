// The price table on public/index.html names the same prices X402_PRICES charges.
//
// Origin: ops PREIS-SEITE-1216 (2026-12-16). The table still showed the prices
// from before 2026-11-03 ($0.005 / $0.05, /api/market/feed at $0.02 while it is
// free); agents reading the page expected a different amount than the 402 asked for.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';

import { X402_PRICES, X402_FREE_PATHS, matchPriceKey } from './x402-prices.js';

const ROW = /<td class="method">(GET|POST)<\/td><td class="path">([^<]+)<\/td><td class="(price|free)">([^<]+)<\/td>/g;

function rows(html: string) {
  return [...html.matchAll(ROW)].map(([, method, path, kind, label]) => ({
    method,
    path: path.replace(/:[a-z_]+/g, 'x'),
    kind,
    label,
  }));
}

function mismatches(html: string): string[] {
  const out: string[] = [];
  for (const r of rows(html)) {
    const key = matchPriceKey(r.method, r.path);
    if (r.kind === 'price') {
      const shown = Number(r.label.replace('$', ''));
      if (key === null) out.push(`${r.method} ${r.path}: shown ${r.label}, no price entry`);
      else if (X402_PRICES[key] !== shown) out.push(`${r.method} ${r.path}: shown ${r.label}, charged ${X402_PRICES[key]}`);
    } else if (key !== null) {
      out.push(`${r.method} ${r.path}: shown free, charged ${X402_PRICES[key]}`);
    }
  }
  return out;
}

const html = readFileSync(join(process.cwd(), 'public', 'index.html'), 'utf8');

describe('public/index.html price table', () => {
  it('reads the table', () => {
    expect(rows(html).filter((r) => r.kind === 'price').length).toBeGreaterThanOrEqual(5);
  });

  it('matches X402_PRICES', () => {
    expect(mismatches(html)).toEqual([]);
  });

  it('catches an old price', () => {
    const old = html.replace(
      '<td class="path">/radar/market/:id</td><td class="price">$0.01</td>',
      '<td class="path">/radar/market/:id</td><td class="price">$0.05</td>',
    );
    expect(mismatches(old)).toEqual(['GET /radar/market/x: shown $0.05, charged 0.01']);
  });

  it('catches a free path shown as paid', () => {
    expect(X402_FREE_PATHS).toContain('/api/market/feed');
    const paid = '<td class="method">GET</td><td class="path">/api/market/feed</td><td class="price">$0.02</td>';
    expect(mismatches(paid)).toEqual(['GET /api/market/feed: shown $0.02, no price entry']);
  });
});
