// Which request a payment belongs to.
//
// The signature of an EIP-3009 authorization covers the transfer and nothing
// about the request, so the request is tied to the payment here: by a digest of
// method, path and body, and by the `payment-identifier` a client may send.
// Spec: https://github.com/x402-foundation/x402/blob/main/specs/extensions/payment_identifier.md
import { canonicalJson, sha256Digest } from './x402-receipt.js';

export const PAYMENT_IDENTIFIER_KEY = 'payment-identifier';

/**
 * The entry a 402 carries to offer the extension. The schema is the short form,
 * as in x402-moltrust-ext.ts: the whole 402 has to fit into its header. The
 * format of the id is in the specification and in the answer to an unusable one.
 */
export const PAYMENT_IDENTIFIER_OFFER = {
  [PAYMENT_IDENTIFIER_KEY]: { info: { required: false }, schema: { type: 'object' } },
} as const;

const PAYMENT_ID = /^[A-Za-z0-9_-]{16,128}$/;

/** The id in a decoded PaymentPayload: null when none was sent, undefined when it is unusable. */
export function paymentIdentifier(payload: Record<string, unknown>): string | null | undefined {
  const entry = (payload.extensions as Record<string, any> | null | undefined)?.[PAYMENT_IDENTIFIER_KEY];
  const id = entry?.info?.id;
  if (id === undefined || id === null) return null;
  return typeof id === 'string' && PAYMENT_ID.test(id) ? id : undefined;
}

/**
 * Routes whose body carries a holder proof. The proof is used up by the handler,
 * so a repeat may need a new one and is still the same request.
 */
export const HOLDER_PROOF_ROUTES: ReadonlySet<string> = new Set([
  'POST /vc/skill/issue',
  'POST /vc/prediction/issue',
  'POST /vc/buyer-agent/issue',
  'POST /vc/travel-agent/issue',
]);

export interface PaidRequest {
  method: string;
  path: string;
  /** Entry of X402_PRICES. */
  route: string;
  paymentId: string | null;
  fingerprint: string;
  /** Digest of the holder proof. Null on a route without one. */
  proofDigest: string | null;
}

/** `path` as the price table reads it. No priced route reads the query string. */
export function describeRequest(
  method: string, path: string, route: string, body: string, paymentId: string | null,
): PaidRequest {
  let content: unknown = method === 'GET' ? null : body;
  let proofDigest: string | null = null;
  try {
    if (method !== 'GET') content = JSON.parse(body);
    if (HOLDER_PROOF_ROUTES.has(route) && content && typeof content === 'object' && !Array.isArray(content)) {
      const { proof, walletSignature, ...rest } = content as Record<string, unknown>;
      proofDigest = sha256Digest(canonicalJson([proof ?? null, walletSignature ?? null]));
      content = rest;
    }
    return { method, path, route, paymentId, proofDigest, fingerprint: sha256Digest(canonicalJson([method, path, content])) };
  } catch {
    // Not JSON, or nested too deep to walk: the text itself.
    return { method, path, route, paymentId, proofDigest: null, fingerprint: sha256Digest(JSON.stringify([method, path, body])) };
  }
}
