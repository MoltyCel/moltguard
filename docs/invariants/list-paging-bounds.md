# Invariant: a list route keeps `limit`, `offset` and `page` in bounds

Since 2026-12-25. The caller chooses how much of a list to get. PostgreSQL
refuses a negative or missing number behind `LIMIT` and `OFFSET`, so an
unchecked value ends in a 500.

- `limit` lies between 1 and 100. A larger value is cut to 100.
- `offset` is 0 or more, `page` is 1 or more. Values above 2^53 - 1 are cut to
  that.
- Anything else (below the minimum, text, empty) gives the default of the
  route.

The functions are in `src/lib/paging.ts`: `pageLimit()`, `pageOffset()` and
`pageNumber()`. A handler passes the query value straight into them:
`pageLimit(c.req.query('limit'))`.

The test `src/invariants/list-paging-bounds.test.ts` searches all sources and
fails when

1. a query parameter named `limit`, `offset` or `page` is read in any other way,
2. the query is read in a way the scan cannot name (`c.req.query()` as a whole,
   a parameter name from a variable, `queries()`, `searchParams`),
3. a route that reads one of the three has no row below, or a row has no route,
4. a route of the table answers a value out of bounds with anything but 200, or
   passes it on to the database,
5. `src/openapi/spec.ts` does not name the bounds for a parameter of the table.

## Limits

The scan goes by the names `limit`, `offset` and `page`. A page size under
another name, such as `per_page`, or in a request body is not found.

## Origin

24.12.2026, internal finding while working on ops FIX-RADAR-LIMIT-1223:
`GET /api/flags?limit=-5` and `GET /prediction/leaderboard?limit=-5` answered
500. So did `limit=abc`, `page=0`, `offset=-1` and an offset beyond the range of
a bigint.

## Table

`path` is the one in the OpenAPI document.

| file | route | path | parameters |
|---|---|---|---|
| src/routes/flags.ts | GET /api/flags | /api/flags | limit, page |
| src/routes/prediction.ts | GET /leaderboard | /prediction/leaderboard | limit, offset |
| src/routes/radar.ts | GET /clusters | /radar/clusters | limit |
