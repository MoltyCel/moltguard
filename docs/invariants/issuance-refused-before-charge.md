# Invariant: an issuance request with an unusable body is not charged

Since 2026-12-25. The five issuance routes settle their payment before the
handler runs. Whatever the route refuses for the body alone is therefore refused
before that, in `src/middleware/issuance-proof.ts`, with `charged: false` and
`X-MolTrust-Charged: no; reason=<error>`. No nonce is claimed, so the same
authorization can be sent again with a corrected body.

The four routes at 5 USDC read their request with one function each in
`src/lib/issuance-request.ts`. The precheck calls it before the payment, the
handler after it:

| route | function |
|---|---|
| `POST /vc/skill/issue` | `skillIssueRequest()` |
| `POST /vc/buyer-agent/issue` | `buyerIssueRequest()` |
| `POST /vc/travel-agent/issue` | `travelIssueRequest()` |
| `POST /vc/prediction/issue` | `predictionIssueRequest()`; the handler has its own copy of the checks |

An `authorizationEnvelope` that asks for more than we grant is one of these
refusals: 400 `envelope_refused` with the `field`.

A new check on the body goes into the function of its route. For
`POST /api/credential/issue` see credential-refused-before-charge.md.

The test `src/invariants/issuance-refused-before-charge.test.ts` runs the real
routes behind the precheck and the x402 middleware and checks:

1. Every priced route ending in `/issue` is in the test.
2. A paid request without one of the required fields is refused, and the
   facilitator is not called. The same for a body that is no JSON object.
3. For every field and a list of unusable values, the handler alone and the paid
   route agree: what the handler refuses was not charged, what it accepts was
   charged once.
4. The handlers for skill, buyer and travel read the request once, through their
   function, and refuse nothing else before the holder proof.
5. An unpaid request gets the same 402 whatever its body.

## Limits

- `POST /vc/skill/issue` reads the SKILL.md from GitHub after the payment. A
  repository without the file, a file that names no author or another one, a
  failed audit and a skill that already has a credential are refused after it.
- An error of ours after the settlement, such as a missing signing key, does not
  depend on the request and is not covered.
- Check 3 covers the fields listed in the test. A new field of the prediction
  route has to be added there by hand.

## Origin

ops FIX-AUSSTELLUNG-BEZAHLT-400-1225. A travel request without `travelers`, a
buyer request without `humanDID` or with 365 `validDays` and a skill request
without `repositoryUrl` were charged 5 USDC and answered with 400. An envelope
that asked for too much was charged and answered with 500.
