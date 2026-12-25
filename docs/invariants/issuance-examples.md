# Invariant: the examples in the 402 of an issuance route work

Since 2026-12-25. The 402 of a priced issuance route carries an example request
and an example answer (`src/services/x402-bazaar.ts`), and x402 catalogues copy
both. The route accepts that request, and its answer has the shape shown.

The test `src/invariants/issuance-examples.test.ts` sends the example body to
the real handler. Only the nonce and the signature in `proof` are filled in,
and only where the example shows a `proof`. It checks:

1. The route answers 2xx.
2. The example answer has the fields of the real one, with their types. Fixed
   texts such as `@context`, `type` and `issuer` are the same, and the
   credential is valid for the same number of days. The text `string` stands for
   any text, a date for any date.
3. Every priced route ending in `/issue` is compared, here or in
   `openapi-prediction-answers.test.ts`.

An object left empty in the example is not spelled out and is not compared
further: the whole 402 has to fit into its header
(`x402-header-budget.test.ts`). `credentialSubject` is empty in all of them.

## Limits

- The DID in the examples is the example wallet as `did:base`. A caller puts its
  own registered DID there; the test registers the example DID in its stub.
- The database, the score and the SKILL.md on GitHub are stubbed.
- The OpenAPI schemas of these routes name no fields and are not compared.

## Origin

ops FIX-BAZAAR-CREDENTIAL-BEISPIELE-1224. The four examples showed `jws` at the
top level and `issuer` as a text; the routes return `proof.jws` and an object.
The requests for the buyer and the travel agent had no `proof`, the travel one
no `travelers` either, and both were refused.
