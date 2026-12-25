# Invariant: a refused AgentTrustCredential request is not charged

Since 2026-12-25. `POST /api/credential/issue` settles its payment (0.02 USDC)
before the handler runs, so every refusal the handler can make for the request is
made first in `src/middleware/issuance-proof.ts`:

| refusal | answer | read by both |
|---|---|---|
| no usable `address` | 400 `invalid_address` | `assessmentAddress()` |
| an `authorizationEnvelope` | 400 `envelope_not_supported` | `assessmentEnvelopeProblem()` |
| `address` is not the payer | 403 `payer_mismatch` | the authorization's `from`, against `x402_payer` in the handler |

The answer carries `charged: false` and `X-MolTrust-Charged: no; reason=<error>`.
No nonce is claimed, so the same authorization can be sent again with a corrected
body.

A direct transfer is on chain before the request arrives and names its sender only
there. `verifyPayment()` compares the sender with the `address` of the request
(`x402_expected_payer`). On a mismatch it answers 402 `payer_mismatch` and releases
the transaction hash, and the transfer still pays for a request from its sender.

A request without a payment header is not checked. Crawlers read the price from the
402 and send no body.

The test `src/invariants/credential-refused-before-charge.test.ts` runs the route
behind the precheck and the x402 middleware and checks:

1. Seven bodies without a usable address, and an address that does not pay, in both
   payment headers: refused, the facilitator is not called, no nonce or hash is held.
2. A direct transfer sent for another wallet stays usable for its sender.
3. The payer itself is charged once and gets the credential.
4. Unpaid requests get the same 402 offer, whatever the body.

## Limits

This covers one route. For the issuance routes at 5 USDC see
issuance-refused-before-charge.md.

If the score or the signing key fails after settlement, the caller has paid for an
error. That does not depend on the request.

## Origin

X402-1106 moved the address check in front of the payment for routes that take the
address in the path. Here it is in the body, and a request without one was charged
and then answered with 400. #101 added the payer check to the handler, also after
settlement (ops FIX-ADRESSE-BEZAHLT-1224).
