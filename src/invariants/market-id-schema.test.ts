// Invariant (docs/invariants/market-id-schema.md): the OpenAPI document states
// the form of a market id the way the routes check it.
//
// A caller who read "string" sent a condition id to /api/market/check and got
// 400 invalid_market_id. The document is read as it is served.
import { describe, it, expect } from 'vitest';
import openapi from '../routes/openapi.js';
import { ID_PARAM_ROUTES } from '../middleware/x402-prices.js';

type Param = { name: string; in: string; description?: string; schema: { pattern?: string } };
type Operation = { parameters?: Param[]; responses: Record<string, unknown> };
type Document = { paths: Record<string, Record<string, Operation>> };

const doc = await (await openapi.request('/openapi.json')).json() as Document;

/** The operations of one route key ("GET /radar/market") that end in one path parameter. */
function operations(key: string): Operation[] {
  const [method, prefix] = key.split(' ');
  return Object.entries(doc.paths)
    .filter(([path]) => path.startsWith(`${prefix}/{`) && !path.slice(prefix.length + 1).includes('/'))
    .map(([, item]) => item[method.toLowerCase()])
    .filter((op) => op !== undefined);
}

// check-free has no price, so it is not a key of ID_PARAM_ROUTES. Its handler
// uses the entry of the paid route (src/routes/market.ts).
const DOCUMENTED: [string, RegExp][] = [
  ...Object.entries(ID_PARAM_ROUTES).map(([key, { pattern }]): [string, RegExp] => [key, pattern]),
  ['GET /api/market/check-free', ID_PARAM_ROUTES['GET /api/market/check'].pattern],
];

describe('OpenAPI: the market id has the form the route accepts', () => {
  it.each(DOCUMENTED)('%s', (key, pattern) => {
    const found = operations(key);
    expect(found).toHaveLength(1);
    const params = (found[0].parameters ?? []).filter((p) => p.in === 'path');
    expect(params).toHaveLength(1);
    expect(params[0].schema.pattern).toBe(pattern.source);
    expect(params[0].description).toBeTruthy();
    expect(Object.keys(found[0].responses)).toContain('400');
  });
});
