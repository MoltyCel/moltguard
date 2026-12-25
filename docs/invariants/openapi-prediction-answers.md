# Invariant: the prediction answers are described with the fields they have

Since 2026-12-24. The OpenAPI document describes the `200` answer of every route
under `/prediction/` and `/vc/prediction/` with the fields and types the route
returns. The output examples that the 402 of the two paid routes carries
(`src/services/x402-bazaar.ts`) have the same fields.

The test `src/invariants/openapi-prediction-answers.test.ts` calls the real
handlers for a wallet with a record and for one without a trade, reads
`/openapi.json` as it is served, and checks:

1. Every field of an answer is in the schema, with its type. Required fields are
   there.
2. Every field in the schema occurs in one of the answers.
3. The example of a paid route has the fields of the answer. An object or list
   left empty in the example is not spelled out and is not compared further: the
   whole 402 has to fit into its header (`x402-header-budget.test.ts`).
4. Every prediction route in the document and every priced prediction route is
   part of the comparison.

A field that is added to an answer, renamed or removed changes the schema and
the example in the same pull request.

## Limits

- `authorizationEnvelope` in the credential is described as an object without
  its fields. `issued-envelope-valid.md` covers its content.
- Error answers and the prose of the descriptions are not compared.
- The database and Polymarket are stubbed. Whether Polymarket still sends the
  recorded shape is checked by `prediction-sync.md`.

## Origin

ops FIX-PREDICTION-OPENAPI-1223. The document named `linkedDid`,
`integrityScore` and `flags`, and described the leaderboard as a list with
`score`. The example in the 402 of `/prediction/integrity` showed
`avg_prediction_score` and `herding`. No route returned any of these fields.
