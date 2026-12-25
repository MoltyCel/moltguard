# Invariant: one payment identifier, one purchase

Since 2026-12-25. Every 402 offers the x402 extension
[`payment-identifier`](https://github.com/x402-foundation/x402/blob/main/specs/extensions/payment_identifier.md).
It is optional. A buyer who sends an id with a signed USDC authorization
(EIP-3009) can sign again under the same id without being charged again.

| same payer, same route, same id | answer |
|---|---|
| same request, answered | the stored answer, unchanged; the new authorization is not submitted |
| same request, still being worked on | 402 `settlement_in_progress` with `Retry-After: 5` |
| same request, outcome of the first payment unknown | 503 `settlement_unknown`, see `settlement-outcome-unknown.md` |
| other content | 409 `payment_identifier_conflict` |

An id outside the format of the specification (16 to 128 letters, digits, hyphens,
underscores) gets 400 `invalid_payment_identifier`. Nothing is charged in any of
these cases.

## How it is held

The id is claimed with the nonce, in one `INSERT`, before the facilitator is
called. The unique index `x402_authorizations_payment_id` covers payer, route and
id, so of two requests at the same time one is charged. The signature is checked
first: nobody can occupy an id for another payer.

The id is dropped an hour after the settlement together with the answer, and can
then be used again. What counts as the same request is defined in
`paid-answer-lost.md`.

The entry in the 402 carries the short schema `{"type":"object"}`, because the
whole offer has to fit into one response header
(`src/middleware/x402-header-budget.test.ts`).

The test `src/invariants/payment-identifier.test.ts` runs every entry of
`X402_PRICES`: signed twice in a row, signed twice at the same time, and with other
content.

## Origin

ops FIX-X402-UNKLAR-1225.
