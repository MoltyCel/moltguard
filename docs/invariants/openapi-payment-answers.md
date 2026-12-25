# Invariant: the OpenAPI document names the payment answers of every priced route

Since 2026-12-25. Every route in `X402_PRICES` can answer 409 and 503 because of
its payment (`paid-answer-lost.md`, `payment-identifier.md`,
`settlement-outcome-unknown.md`). The document served as `/openapi.json` names
these codes on each of them:

| Status | Codes |
|---|---|
| 409 | `payment_conflict`, `payment_identifier_conflict`, on the four `/vc/*/issue` routes also `payment_proof_mismatch` |
| 503 | `settlement_unknown`, `payment_lookup_unavailable` |

They are set from the price table when the document is served
(`src/openapi/payment-answers.ts`). What a route says itself for the same status
in `src/openapi/spec.ts` stays in front.

The test `src/invariants/openapi-payment-answers.test.ts` reads the document from
the route that serves it. It fails when a price has no route in the document, when
a priced route lacks a code, when a free route has one, and when a code no longer
occurs in the payment code. It does not see a new code; add it here, in
`payment-answers.ts` and in the test.

The document of moltrust-api (`https://api.moltrust.ch/openapi.json`) copies the
paid routes and is not covered.

## Origin

ops FIX-X402-UNKLAR-1225. The change of 2026-12-25 added the answers; the document
did not list them.
