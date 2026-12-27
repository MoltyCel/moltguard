import { createHash, timingSafeEqual } from 'node:crypto';

/**
 * Requests moltrust-api has already been paid for elsewhere (MG-PAID).
 *
 * The AWS Marketplace entry point in moltrust-api (GET /aws/x402) takes the
 * buyer's payment itself and then calls the moltguard route for the
 * operation. That call must not be asked for USDC a second time. moltrust-api
 * marks it with X-MolTrust-Internal-Paid carrying a shared token; when the
 * token matches MOLTGUARD_INTERNAL_TOKEN, the x402 middleware lets the request
 * through without a payment.
 *
 * Fail closed throughout: no token in the environment, a token that is too
 * short, no header, a wrong value, or any path outside the three below, and
 * the request is priced exactly as before. Neither the token nor the header
 * value is ever logged.
 */

export const INTERNAL_PAID_HEADER = 'X-MolTrust-Internal-Paid';

/**
 * The operations sold through AWS by default, as price keys. Mirrors the
 * upstream paths in moltrust-api app/aws_x402/offers.py (DEFAULT_OPS:
 * agent.score, agent.detail, sybil.scan). The market operations are left out
 * on purpose; their resale terms are not settled.
 */
export const INTERNAL_PAID_KEYS: ReadonlySet<string> = new Set([
  'GET /api/agent/score',
  'GET /api/agent/detail',
  'GET /api/sybil/scan',
]);

/** Shorter than this and the token is treated as unset. */
export const MIN_TOKEN_LENGTH = 32;

function digest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

/** The configured token, or null when it is missing or too short. */
export function internalToken(env: NodeJS.ProcessEnv = process.env): string | null {
  const token = (env.MOLTGUARD_INTERNAL_TOKEN ?? '').trim();
  return token.length >= MIN_TOKEN_LENGTH ? token : null;
}

/**
 * Whether this request is marked as already paid by moltrust-api.
 *
 * Both sides are hashed before the comparison so timingSafeEqual always sees
 * two buffers of the same length; a length mismatch then neither throws nor
 * returns early.
 */
export function isInternallyPaid(
  priceKey: string | null,
  headerValue: string | undefined,
  token: string | null,
): boolean {
  if (token === null) return false;
  if (priceKey === null || !INTERNAL_PAID_KEYS.has(priceKey)) return false;
  if (typeof headerValue !== 'string' || headerValue.length === 0) return false;
  return timingSafeEqual(digest(headerValue.trim()), digest(token));
}
