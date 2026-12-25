# Invariant: a payment with an unknown outcome is kept until the chain decides

Since 2026-12-25. This holds for every priced route paid with a signed USDC
authorization (EIP-3009):

- The facilitator can charge the buyer and its answer can still be lost: a
  timeout, a 5xx, a body that cannot be read, a failure that names a transaction.
  A process can die during the call. In all these cases the payment is kept.
- A kept payment is only given back after `authorizationState(from, nonce)` of the
  USDC contract has been read. If the nonce is used, the transaction is looked up,
  and if it paid us, the buyer gets the answer.
- Until then the buyer is not offered another payment. The answer is 503
  `settlement_unknown` with `Retry-After` and without `accepts` and
  `PAYMENT-REQUIRED`. A 402 is an invitation to sign.

## What a repeat does

The buyer sends the same request with the same payment header.

| chain | the repeat |
|---|---|
| nonce used, the transfer paid us | gets the answer, nothing is submitted |
| nonce used, the transfer already pays for something else, such as a deposit | 402 `authorization_replayed` |
| nonce unused, authorization still valid | is submitted again; USDC accepts a nonce once |
| nonce unused, authorization expired for more than 60 s | the payment is given back, 402 with an offer |
| cannot be read, or used and the transaction is not found | 503 as before |

If the facilitator refuses a payment that was never submitted before and the nonce
is unused, it is given back at once and the 402 names the reason.

A payment that never reached the facilitator is given back without a look at the
chain. That is the case when the handler of a settle-after-answer route found
nothing to charge for.

## Where it is written down

`x402_authorizations.submitted_at` is set before the facilitator is called. If that
write fails, the payment is not submitted. Every payment that is kept writes one
line, `[x402] settlement outcome unknown for <nonce> on <route>`.

The hash of a transaction that was found on the chain is claimed in
`x402_receipts`, as in the direct-transfer rail and in the deposits of
moltrust-api. One transfer pays for one thing.

## Limits

- The transaction is searched from ten minutes before the last submission, over
  24,000 blocks (about 80 minutes).
- If the buyer cancels the authorization on the chain, the nonce counts as used
  and no transaction is found. The answer stays 503.

The test `src/invariants/settlement-outcome-unknown.test.ts` runs every entry of
`X402_PRICES` against a facilitator that charges and stays silent, answers 500, or
reports a failure, and through a crash during the call.

## Origin

ops FIX-X402-UNKLAR-1225.
