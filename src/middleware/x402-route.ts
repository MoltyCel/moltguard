// Does the router have a handler for this request?
//
// The price table matches a tidied path (x402-prices.ts): decoded once, slashes
// collapsed, a trailing slash dropped, everything below a priced prefix
// included. The router matches the path as it was sent. Where the two disagree,
// a caller was quoted a price, paid, and got the 404 of the router
// (docs/invariants/priced-path-has-route.md).
import type { Context } from 'hono';
import { matchedRoutes } from 'hono/route';
import { ADDRESS_PARAM_ROUTES, ID_PARAM_ROUTES, X402_PRICES } from './x402-prices.js';

/** `method` is GET for a HEAD request, as the router reads it. */
export function hasRoute(c: Context, method: string): boolean {
  // app.use() registers under ALL like app.all() does. Hono tells the two apart
  // by the arguments: a middleware takes `next`.
  return matchedRoutes(c).some((r) => r.method === method || (r.method === 'ALL' && r.handler.length < 2));
}

/**
 * Does a priced route have this path, whatever the method? The router only tells
 * for the method of the request, and a priced path called with the wrong one
 * keeps its 402 without an offer.
 */
export function isPricedRoutePath(path: string): boolean {
  return Object.keys(X402_PRICES).some((key) => {
    const base = key.split(' ')[1];
    if (path === base) return true;
    const takesParam = ADDRESS_PARAM_ROUTES.includes(key) || key in ID_PARAM_ROUTES;
    return takesParam && path.startsWith(`${base}/`) && /^[^/]+$/.test(path.slice(base.length + 1));
  });
}

/** The answer for a priced path nobody serves. */
export function noRoute(c: Context, paymentPresented: boolean) {
  if (paymentPresented) c.header('X-MolTrust-Charged', 'no; reason=not_found');
  return c.json({
    error: 'not_found',
    message: 'No route answers this path. Check it for a trailing or doubled slash and for extra segments. '
      + 'No payment was requested or taken.',
    received: c.req.path.slice(0, 100),
    documentation: 'https://api.moltrust.ch/.well-known/x402.json',
    ...(paymentPresented ? { charged: false } : {}),
  }, 404);
}
