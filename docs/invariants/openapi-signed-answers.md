# Invariant: the OpenAPI document calls an answer signed when it is

Since 2026-12-24. When the description of a GET route says that its answer is
signed, the answer carries a `signature` that verifies. When the answer has no
signature, the description does not claim one.

The test `src/invariants/openapi-signed-answers.test.ts` reads `/openapi.json`
as it is served and calls the real handlers. It checks every route under
`/radar/` and every other GET route whose summary, description, `200` response
or schema says "signed", "JWS" or "EdDSA", or whose schema has a `signature`
field. For each of them it compares:

- the claim in the text with the signature in the answer, which must verify;
- the fields of the schema with the fields of the answer.

"not signed" counts as no claim. POST routes are not covered: they issue
credentials, whose proof is part of the credential.

## Origin

23.12.2026, internal finding: `GET /radar/operators` was described as "Operator
ranking (signed)" with the "same EdDSA-JWS signing as /radar/clusters". The
answer held `entries`, `total` and `_meta`. The handler never signed.

## Open

`GET /api/wallet/attest/{did}`: the schema `WalletAttestResult` names a
`signature`, the answer has none. The test skips this route and fails when the
description is corrected and the entry in `OPEN` is still there.

## Adding a route

A new GET route that signs its answer says so in the OpenAPI document. The test
then fails until the route is mounted in it.
