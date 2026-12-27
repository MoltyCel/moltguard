# Invariant: the public flag routes show market flags only

`GET /api/flags`, `GET /api/flags/:flagId` and `GET /api/flags/track-record` read
a row only when both hold:

- `market_id` is a numeric id of the Polymarket Gamma API, in the form of
  `ID_PARAM_ROUTES['GET /api/market/check']` (`src/middleware/x402-prices.ts`).
- `flag_id` starts with `flag-`.

A hidden row is missing from the list and from its total, answers 404 by its id,
and does not count as settled. The condition is `PUBLIC_FLAG` in
`src/routes/flags.ts`.

`POST /api/flags/record` answers 400 `invalid_market_id` to any other market id
and gives its rows an id that starts with `flag-`, so it stores nothing that stays
hidden. Herald (moltrust-api `agents/herald_v3.py`) writes to the table directly
and uses the same prefix.

`src/invariants/flag-rows-public.test.ts` checks that every statement in `src/`
that reads `flag_records` or `outcome_records` carries the condition, and runs the
routes against PostgreSQL.

## Limits

- The rows stay in the table. This is about what the routes show.
- Whether the question belongs to the market is not checked.
- A question can contain `<`, as in "Will X post <40 tweets". The answer is JSON,
  and a page that shows it has to escape it.

## Origin

ops FIX-FLAGS-TESTZEILEN-1224. On 2026-12-24 the list carried 23 of 711 rows from
our own test runs. 22 had a market id like `test-123`. One had the id of a real
market and markup as its question, so the form of the market id is not enough.
All 23 were written by `POST /api/flags/record` before it asked for a token, and
their ids start with `flag_`.
