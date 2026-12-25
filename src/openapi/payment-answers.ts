// The 409 and 503 that every priced route can give because of its payment
// (src/middleware/x402-repeat.ts, src/middleware/x402.ts). Set when the document
// is served, from the price table, so a new priced route has them too:
// docs/invariants/openapi-payment-answers.md.
import type { OpenAPIV3_1 } from 'openapi-types';
import { matchPriceKey } from '../middleware/x402-prices.js';
import { HOLDER_PROOF_ROUTES } from '../services/x402-request.js';

const METHODS = ['get', 'post', 'put', 'patch', 'delete'] as const;

const CONFLICT =
  'payment_conflict: the payment belongs to a request with other content; '
  + 'payment_identifier_conflict: the payment-identifier belongs to a request with other content';
const PROOF_MISMATCH =
  '; payment_proof_mismatch: the payment has been answered, and the repeat carries neither the holder proof nor the '
  + 'payment-identifier of the first request';
const NOT_CHARGED = '. Nothing is charged for a request refused with one of these codes';
const UNAVAILABLE =
  'settlement_unknown: it is not known whether the payment went through; payment_lookup_unavailable: an earlier payment '
  + 'could not be looked up, nothing was charged for this request. In both cases do not sign another payment, repeat '
  + 'the same request with the same payment header after Retry-After';

/** The answer of the route itself stays in front; the payment codes follow it. */
function withText(answer: OpenAPIV3_1.ResponseObject | undefined, text: string): OpenAPIV3_1.ResponseObject {
  if (answer) {
    const own = answer.description.endsWith('.') ? answer.description : `${answer.description}.`;
    return { ...answer, description: `${own} Because of the payment: ${text}` };
  }
  return {
    description: text,
    content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } },
  };
}

/** A copy of the document with the payment answers set; the document itself stays as it is. */
export function withPaymentAnswers(doc: OpenAPIV3_1.Document): OpenAPIV3_1.Document {
  const paths = { ...doc.paths };
  for (const [path, item] of Object.entries(paths)) {
    for (const method of METHODS) {
      const operation = item?.[method];
      const route = operation && matchPriceKey(method.toUpperCase(), path);
      if (!operation || !route) continue;
      const responses = (operation.responses ?? {}) as Record<string, OpenAPIV3_1.ResponseObject>;
      const conflict = CONFLICT + (HOLDER_PROOF_ROUTES.has(route) ? PROOF_MISMATCH : '') + NOT_CHARGED;
      paths[path] = {
        ...paths[path],
        [method]: {
          ...operation,
          responses: {
            ...responses,
            '409': withText(responses['409'], conflict),
            '503': withText(responses['503'], UNAVAILABLE),
          },
        },
      } as OpenAPIV3_1.PathItemObject;
    }
  }
  return { ...doc, paths };
}
