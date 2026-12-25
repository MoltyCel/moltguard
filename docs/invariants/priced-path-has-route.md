# Invariant: a price is quoted only on a path that a route answers

Since 2026-12-25. The price table (`src/middleware/x402-prices.ts`) reads a tidied
path: decoded once, slashes collapsed, a slash at the end dropped, and everything
below a priced prefix included. The router takes the path as it was sent. Before
the x402 middleware quotes a price or takes a payment, it asks the router whether a
handler answers the request (`hasRoute()` in `src/middleware/x402-route.ts`). If
none does, the answer is 404 `not_found`, without an offer and without a charge.

A letter written as `%XX` is the same route for both, so `/api/%61gent/score/0x…`
keeps its price.

The test `src/invariants/priced-path-has-route.test.ts` mounts the routers as
`src/index.ts` does and checks for every entry of `X402_PRICES`:

1. The route is there and answers 402 with an offer.
2. With an encoded letter the offer is the same.
3. A slash at the end, doubled slashes, an encoded slash and one more segment get no
   offer, and a payment sent there is not settled.
4. Another method gets no offer: 402 on the path itself, as before, and 404 on a path
   below it that has no route.

## Limits

- Behind an address or a market id, one more segment is a malformed id and gets
  400, as does a path that lacks the address or the id. Neither names a price.
- A priced path called with the wrong method, such as `GET /vc/skill/issue`, keeps
  its 402 without an offer. Nothing can be paid there.

## Origin

ops FIX-PFAD-BEZAHLT-404-1225. A paid `POST /api/credential/issue/` was charged and
answered with 404, on `/vc/skill/issue/x` for 5 USDC.
