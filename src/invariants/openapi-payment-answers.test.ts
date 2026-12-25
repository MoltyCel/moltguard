// Enforces docs/invariants/openapi-payment-answers.md: the OpenAPI document, as
// it is served, names the payment codes of 409 and 503 on every priced route and
// on no other.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { matchPriceKey, X402_PRICES } from '../middleware/x402-prices.js';
import { spec } from '../openapi/spec.js';
import openapi from '../routes/openapi.js';
import { HOLDER_PROOF_ROUTES } from '../services/x402-request.js';

type Operation = { responses: Record<string, { description: string; content?: unknown }> };
type Paths = Record<string, Record<string, Operation>>;
const { paths } = await (await openapi.request('/openapi.json')).json() as { paths: Paths };

const operations = Object.entries(paths).flatMap(([path, item]) =>
  Object.entries(item).filter(([, op]) => op?.responses).map(([method, op]) => ({
    name: `${method.toUpperCase()} ${path}`, op, method, path, route: matchPriceKey(method.toUpperCase(), path),
  })));
const priced = operations.filter((o) => o.route !== null);

const CODES: Record<string, string[]> = {
  '409': ['payment_conflict', 'payment_identifier_conflict'],
  '503': ['settlement_unknown', 'payment_lookup_unavailable'],
};
const PROOF = 'payment_proof_mismatch';

describe('payment answers in the OpenAPI document', () => {
  it('documents every entry of the price table', () => {
    expect(new Set(priced.map((o) => o.route))).toEqual(new Set(Object.keys(X402_PRICES)));
  });

  it.each(priced)('$name names the payment codes', ({ op, route, method, path }) => {
    for (const [status, codes] of Object.entries(CODES)) {
      for (const code of codes) expect(op.responses[status]?.description).toContain(code);
      // What the route itself says for the same status is still there.
      const own = (spec.paths as unknown as Paths)[path][method].responses[status]?.description;
      if (own) expect(op.responses[status].description.startsWith(own)).toBe(true);
    }
    expect(op.responses['409'].description.includes(PROOF)).toBe(HOLDER_PROOF_ROUTES.has(route!));
  });

  it('names them on no free route', () => {
    const all = [...Object.values(CODES).flat(), PROOF];
    const wrong = operations.filter((o) => o.route === null
      && all.some((code) => JSON.stringify(o.op.responses).includes(code)));
    expect(wrong.map((o) => o.name)).toEqual([]);
  });

  it('uses the codes the service answers with', () => {
    const code = ['../services/x402-verify.ts', '../middleware/x402-repeat.ts']
      .map((f) => readFileSync(new URL(f, import.meta.url), 'utf8')).join('\n');
    for (const c of [...Object.values(CODES).flat(), PROOF]) expect(code).toContain(`'${c}'`);
  });
});
