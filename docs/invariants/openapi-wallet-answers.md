# Invariant: the wallet attestation answers are described with the fields they have

Since 2026-12-25. The OpenAPI document describes the `200` answers of
`POST /api/wallet/attest` and `GET /api/wallet/attest/{did}` with the fields and
types the routes return. Each route has its own schema, because the answers
differ: the POST reads the balances and returns them per chain, the GET returns
the stored row with `stale` and `did_revoked`. `total_usdc` is a number in the
first and a decimal string in the second.

The test `src/invariants/openapi-wallet-answers.test.ts` calls the real handlers
with and without a DID and for a revoked DID, reads `/openapi.json` as it is
served, and checks:

1. Every field of an answer is in the schema, with its type. Required fields are
   there.
2. Every field in the schema occurs in one of the answers.
3. Every route of `src/routes/wallet.ts` is in the document and part of the
   comparison.

A field that is added to an answer, renamed or removed changes the schema in the
same pull request.

## Limits

- Error answers, the request body and the prose of the descriptions are not
  compared.
- The database and the balance reads are stubbed. The stub returns `total_usdc`
  as a string, as node-postgres does for a `NUMERIC` column.

## Origin

ops FIX-OPENAPI-WALLET-ATTEST-1224. One schema for both routes named `ok`,
`address` and `signature`. Neither route returned any of them, and an
attestation is not signed.
