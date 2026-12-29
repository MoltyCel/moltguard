# Invariant: the examples in the 402 of an issuance route work, and the OpenAPI document describes the route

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

Since 2026-12-28 the same test compares the request and the answer with the
document served as `/openapi.json`, for all of these routes but
`POST /vc/prediction/issue`:

1. The example body fits the request schema. A field is `required` when the route
   refuses a request without it, and only then.
2. The schema names the fields that the route reads
   (`src/lib/issuance-request.ts`), with their default values.
3. The document names one success status, the one the route answers. Every field
   of the answer is in its schema with its type, and every field of the schema is
   in the answer.
4. The document names the status and the error code of each refusal of the body
   and of the holder proof: 400, 401, 403, 404, 409 and 410.

A field added to a request or to a credential changes the schema in the same pull
request.

An object left empty in the example is not spelled out and is not compared
further: the whole 402 has to fit into its header
(`x402-header-budget.test.ts`). `credentialSubject` is empty in all of them.

## Limits

- The DID in the examples is the example wallet as `did:base`. A caller puts its
  own registered DID there; the test registers the example DID in its stub.
- The database, the score and the SKILL.md on GitHub are stubbed.
- The accepted values the document names, such as `segments`, are not compared.
  The bounds of the numbers come from the table the route checks.
- Refusals that depend on the SKILL.md or on the payment are not compared here.

## Origin

ops FIX-BAZAAR-CREDENTIAL-BEISPIELE-1224. The four examples showed `jws` at the
top level and `issuer` as a text; the routes return `proof.jws` and an object.
The requests for the buyer and the travel agent had no `proof`, the travel one
no `travelers` either, and both were refused.

ops FIX-OPENAPI-REGISTERKEY-1224 added the comparison with the document. Three
routes shared a request schema without a field, and the buyer and the travel
route were described with 200 and without 400 and 401. They answer 201.
