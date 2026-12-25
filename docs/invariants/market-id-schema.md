# Invariant: the OpenAPI document states the market id the routes accept

Since 2026-12-23. A route that takes a market id in its path checks the form of
that id and answers anything else with 400 `invalid_market_id`. The OpenAPI
document (`src/openapi/spec.ts`, served as `/openapi.json`) carries the same
`pattern`, a description of the id and the 400.

| Route | Form |
|---|---|
| `/api/market/check`, `/api/market/check-free` | numeric id of the Polymarket Gamma API |
| `/prediction/integrity`, `/radar/market` | condition id, `0x` and 64 hex characters |

The forms are defined in `ID_PARAM_ROUTES` (`src/middleware/x402-prices.ts`).
The test `src/invariants/market-id-schema.test.ts` reads the document from the
route that serves it and compares every entry of `ID_PARAM_ROUTES`, and
`check-free`, with it. A new entry there without a `pattern` in the document
fails.

Each of these ids also has an `example` that the route answers with 402.
Directories fill the path from it. The examples are set when the document is
served (`src/openapi/market-examples.ts`). The bazaar extension of the 402 shows
an example for the same ids (`src/services/x402-bazaar.ts`), which catalogues
and buyers copy. `/radar/market` sells only the markets in `radar_store.json`,
and a market leaves that store when it closes, so both read its example from the
store (`src/lib/radar-markets.ts`). The test
`src/invariants/market-id-example.test.ts` sends both examples of every entry of
`ID_PARAM_ROUTES` through the x402 middleware and expects 402.

While the radar data is older than 12 hours, `/radar/market` answers 503 for
every id (`radar-data-fresh.md`), the example included. The document of
moltrust-api (`https://api.moltrust.ch/openapi.json`) copies the paid routes and
can show an older example. An entry in a catalogue is written when a payment
settles and keeps its example until the next one.

The first test does not see a route that checks an id without `ID_PARAM_ROUTES`, and
it does not read the pages on moltrust.ch.

## Origin

ops DEFEKT-MOLTGUARD-MARKTID-1223. The document gave the id of
`/api/market/check` as a plain string. A condition id sent there on 2026-12-23
got a 400.

ops FIX-OPENAPI-BEISPIEL-1223 added the examples on 2026-12-24. Without one,
x402apis.com sent a value of its own, got 400 and listed two of the three paid
routes as "Needs input".

ops FIX-BAZAAR-RADAR-BEISPIEL-1224 added the 402 on 2026-12-24. Its radar
example was a fixed market that ends on 2027-01-01.
