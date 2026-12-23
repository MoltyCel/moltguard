// The example of every market id in the OpenAPI document. Directories fill the
// path from it, so each one has to be an id the route quotes a price for:
// docs/invariants/market-id-schema.md. Set when the document is served, because
// the radar example changes with the store.
import type { OpenAPIV3_1 } from 'openapi-types';
import { radarExampleId } from '../middleware/x402-id-exists.js';
import { EXAMPLE_CONDITION_ID, EXAMPLE_MARKET_ID } from '../services/x402-bazaar.js';

/** A copy of the document with the examples set; the document itself stays as it is. */
export async function withMarketExamples(doc: OpenAPIV3_1.Document): Promise<OpenAPIV3_1.Document> {
  const examples: Record<string, string> = {
    '/api/market/check/{marketId}': EXAMPLE_MARKET_ID,
    '/api/market/check-free/{marketId}': EXAMPLE_MARKET_ID,
    '/prediction/integrity/{market_id}': EXAMPLE_CONDITION_ID,
    '/radar/market/{id}': await radarExampleId() ?? EXAMPLE_CONDITION_ID,
  };
  const paths = { ...doc.paths };
  for (const [path, example] of Object.entries(examples)) {
    const get = paths[path]?.get;
    if (!get) continue;
    // On the parameter and in its schema: readers look in one or the other.
    const parameters = get.parameters?.map((p) =>
      'in' in p && p.in === 'path' ? { ...p, example, schema: { ...p.schema, example } } : p);
    paths[path] = { ...paths[path], get: { ...get, parameters } } as OpenAPIV3_1.PathItemObject;
  }
  return { ...doc, paths };
}
