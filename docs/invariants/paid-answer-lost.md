# Invariant: a paid answer is delivered once

Since 2026-12-23. This holds for every priced route paid with a signed USDC
authorization (EIP-3009):

- If the connection closes before the header of the answer is written, the
  payment stays open. The payer sends the same request with the same payment
  header again and gets the answer. Nothing is settled a second time.
- If the header has been written, the payment is spent. The same payment
  presented again is answered 402 `authorization_replayed`.

## How a lost answer is recognised

`src/middleware/x402-delivery.ts` watches the response of the Node server. A
connection that closes while no header has been written has carried no byte of
the answer. In production nginx stands in front of MoltGuard; when a caller
hangs up, nginx closes its own connection to MoltGuard, and that is what
MoltGuard sees.

An answer that is lost after its header was written cannot be told apart from
one that arrived. It counts as delivered and stays lost.

## Who can collect it, and for how long

- the same payer, on the same path, with a signature that verifies
- within 600 s of the settlement, and only while the authorization is valid
  (`validBefore`); many clients sign for 300 s
- at most 5 repeats, counted before the handler runs, so that nobody gets the
  work of a handler over and over for one payment

A repeat that arrives while the first request is still being settled is
answered 402 `settlement_in_progress` with `Retry-After: 5`.

The state is the prefix of `x402_receipts.path`: `pending:` is settled and not
served, `undelivered:<repeats>:` is served and lost, a bare path is delivered.
No answer is stored. A repeat runs the handler again, so its answer is as of
the repeat. If the connection closed while an issuance handler was working, the
credential it signed was never sent, and the repeat signs a new one with a new
holder proof.

Not covered: a payment by transaction hash. The hash is public and carries no
signature, so a repeat could not be tied to the payer.

The test `src/invariants/paid-answer-lost.test.ts` runs every entry of
`X402_PRICES` behind a real HTTP server, once with a lost and once with a
delivered answer.

## Origin

x402-conformance 1.7.0, check R20b: the buyer hung up while the facilitator was
settling, sent the same payment again and got 402 `authorization_replayed`.
Fixed in ops DEFEKT-X402-ANTWORT-VERLOREN-1223.
