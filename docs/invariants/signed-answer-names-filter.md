# Invariant: a signed answer names the filter that produced it

Since 2026-12-23. A signed payload travels without the request that led to it.
When the caller can narrow the result through the query, the signed payload
says how: it carries the applied value of every query parameter the handler
reads.

- The values are the ones the handler used, after defaults and limits. Text
  from the caller is not signed.
- A `limit` lies between 1 and 100. A larger value is cut to 100; zero, a
  negative value or text gives the default.
- A condition the server adds, such as the day `open_only` is measured
  against, belongs in the same field.

The test `src/invariants/signed-answer-names-filter.test.ts` finds every route
handler that reads the query and reaches `createJWS(`, directly or through a
named function. It fails when a handler has no row below, when the parameters
of a row differ from those the handler reads, or when a parameter is missing
from the signed field. The same file checks the behaviour of each route.

The scan covers query parameters. Routes that sign a request body fall under
`holder-binding-before-signing.md`.

## Origin

23.12.2026, internal finding: `GET /radar/clusters?min_wallets=999999` returned
a signed `count: 0` with an empty list. The payload held `generated`, `count`
and `markets`, so the token read as "there are no clusters".

24.12.2026 (ops FIX-RADAR-LIMIT-1223): `limit=-5` cut the last five markets off
the list, and the signed filter named `limit: -5`.

## Adding a route

A new handler that signs an answer and reads the query needs a row here and a
behaviour test in the same change. `field` is the key in the signed payload.

## Table

| file | route | query parameters | field |
|---|---|---|---|
| src/routes/radar.ts | /clusters | limit, min_wallets, open_only, sort | filters |
