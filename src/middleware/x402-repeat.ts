// The answer to a repeated paid request, and what of an answer is kept for it
// (docs/invariants/paid-answer-lost.md, docs/invariants/payment-identifier.md).
import type { Context } from 'hono';
import { logInternal } from '../lib/internal-error.js';
import { paymentAddress } from '../paymentAddress.js';
import type { KeptAnswer } from '../services/x402-orders.js';
import { findRepeat, type Repeat } from '../services/x402-verify.js';

const X402_ENABLED = process.env.X402_ENABLED === 'true';

declare module 'hono' {
  interface ContextVariableMap {
    /** This request has been looked up as a repeat already. */
    x402_repeat_checked: boolean;
  }
}

/** Headers that belong to the connection or to the caller's origin, not to the answer. */
const NOT_KEPT = /^(access-control-.*|vary|date|connection|keep-alive|transfer-encoding|content-length|set-cookie)$/i;

/** A copy of the answer as it goes out, or null if it is not one a buyer paid for. */
export async function answerToKeep(res: Response): Promise<KeptAnswer | null> {
  if (res.status < 200 || res.status > 299) return null;
  return {
    status: res.status,
    headers: [...res.headers].filter(([name]) => !NOT_KEPT.test(name)),
    body: await res.clone().text(),
  };
}

/**
 * The answer to a request whose payment, or payment identifier, has been here
 * before: the kept one, or 409 if the request is another. Null for everything
 * that has to go on to the payment check.
 *
 * Runs in front of every check of the request itself, so on the issuance routes
 * the precheck of the holder proof calls it (issuance-proof.ts) and x402.ts finds
 * it done.
 */
export async function answerRepeat(c: Context, method: string, path: string, route: string): Promise<Response | null> {
  const header = c.req.header('PAYMENT-SIGNATURE') || c.req.header('X-PAYMENT');
  if (!X402_ENABLED || !header || c.get('x402_repeat_checked')) return null;
  c.set('x402_repeat_checked', true);
  const body = method === 'GET' ? '' : await c.req.text();
  let repeat: Repeat;
  try {
    repeat = await findRepeat(header, method, path, route, body, paymentAddress());
  } catch (err) {
    // Without the look-up a payment that has been taken could be taken for a new one.
    c.header('X-MolTrust-Charged', 'no; reason=payment_lookup_unavailable');
    c.header('Retry-After', '10');
    return c.json({
      error: 'payment_lookup_unavailable',
      message: 'The payment could not be looked up right now. Nothing was charged for this request; repeat it with the '
        + `same payment header. Reference: ${logInternal('x402 repeat', err)}`,
      charged: false,
    }, 503);
  }
  if (repeat.kind === 'none') return null;
  if (repeat.kind === 'refused') {
    c.header('X-MolTrust-Charged', `no; reason=${repeat.error}`);
    return c.json({ error: repeat.error, message: `${repeat.message} Nothing was charged for this request.`, charged: false }, repeat.status);
  }
  const { status, headers, body: text } = repeat.answer;
  for (const [name, value] of headers) c.header(name, value);
  return c.body(text, status as 200);
}
