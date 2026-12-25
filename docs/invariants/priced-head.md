# Invariant: HEAD on a priced route makes the offer and takes no payment

Since 2026-12-23. `HEAD` on a route that `GET` sells is answered 402 with the
same `PAYMENT-REQUIRED` header as `GET`, and without a body. The request never
reaches the handler:

- a payment header on it is not read, so nothing is claimed or settled,
- an API key or a free call on it is not looked up, so nothing is counted.

A `HEAD` answer has no body. A buyer who paid for it would get nothing.

The test `src/invariants/priced-head.test.ts` runs every `GET` entry of
`X402_PRICES` through the middleware, unpaid and with a payment header.

## Origin

x402-conformance 1.7.0, check R16a (ops X402-CONF-1212): `HEAD` had no entry in
the price table and got a 402 without an offer. Fixed in ops
X402-CONF-FIX-1213.
