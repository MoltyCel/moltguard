# Invariant: an assessment carries no mandate

Since 2026-12-25. The AgentTrustCredential from `POST /api/credential/issue` says
what MoltGuard found on chain about a wallet. It carries no authorization
envelope, neither in the answer nor in the signed payload.

An envelope says that a principal has granted its holder authority. Here there
is no principal. The wallet pays for its own assessment (the route refuses a
payer that is not the address), and the request names nobody else. With x402 off
the caller may name any wallet.

A request with an `authorizationEnvelope` is refused with 400
`envelope_not_supported`. The route settles its payment before the handler runs,
so `src/middleware/issuance-proof.ts` refuses a paid request first. The route
refuses the same body for calls that carry no payment.

The test `src/invariants/assessment-no-mandate.test.ts` runs the route behind
the precheck and the x402 middleware and checks:

1. A paid credential has no `authorizationEnvelope` and none of its parts, at
   any depth.
2. A paid request with an envelope gets the 400 and the facilitator is not
   called. Without an envelope the payment settles once.
3. The route alone refuses the envelope too.
4. An unpaid request keeps its 402. `null` counts as no envelope.

`src/invariants/issued-envelope-valid.test.ts` also fails if
`src/services/credential.ts` calls `resolveAAE(` again.

## Limits

Credentials issued before this change carry the envelope until they expire, at
most 7 days after issuance. `@moltrust/sdk` does not accept them as a mandate:
the signed payload names no type.

A credential that is to carry a mandate for a wallet needs proof that the caller
controls it, a principal, and a signed type.

## Origin

Unless the caller sent a narrower one, every AgentTrustCredential carried the
default envelope: any one-segment action, up to 100 USDC without a further step.
Until #101 the caller could name any address as the holder. Found while making
the other unsaved envelopes usable for `evaluateAction` (ops VC-ABLAGE-1223);
the SDK refused this one.
