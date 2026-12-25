# Invariant: a paid answer is kept, and its payment belongs to one request

Since 2026-12-23, with a stored answer since 2026-12-25. This holds for every
priced route paid with a signed USDC authorization (EIP-3009):

- The answer is stored before it is sent. The same payment with the same request
  gets it again, unchanged: same body, same receipt, same transaction. Nothing is
  charged and no handler runs.
- The same payment with another request gets 409 `payment_conflict`. No handler
  runs and nothing is charged.
- While the first request is still being worked on, a repeat gets 402
  `settlement_in_progress` with `Retry-After: 5`.

It does not matter how the answer got lost: the connection closed before or after
the first byte, or the process died.

## The same request

Method, path and body, as a SHA-256 digest. A JSON body is compared by its
content, so spacing and the order of fields do not count. On the four
`/vc/*/issue` routes the holder proof (`proof`, `walletSignature`) is left out,
because a proof can be used once and a repeat may need a new one.

## For how long

An answer is kept for 3600 s after the settlement and deleted at most ten minutes
later. The nonce stays, so the payment stays spent.

`validBefore` does not matter for a payment that has been settled: the
authorization has done its work. The 402 `settlement_pending` names the end of the
hour in `collectUntil`.

## If there is no answer yet

A settled payment without a stored answer stays open for the same hour: the
handler failed, or the process died before it was done. A repeat runs the handler
again, at most six runs in all. Only a 2xx is stored.

## Who gets it

The payer, with a signature that verifies and the same request. On the four
`/vc/*/issue` routes the answer is a credential. There the caller also sends the
holder proof of the request that was answered, or its `payment-identifier`.
Otherwise the answer is 409 `payment_proof_mismatch`.

Not covered: a payment by transaction hash. It carries no signature at all.

The state is in `x402_authorizations`. `x402_receipts.path` has the prefix
`pending:` until the answer is stored.

The test `src/invariants/paid-answer-lost.test.ts` runs every entry of
`X402_PRICES` behind a real HTTP server and against a real database.

## Origin

x402-conformance 1.7.0, check R20b (ops DEFEKT-X402-ANTWORT-VERLOREN-1223), extended in
ops FIX-X402-UNKLAR-1225.
