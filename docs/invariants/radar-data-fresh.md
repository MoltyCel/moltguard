# Invariant: MoltRadar serves no data older than 12 hours

Since 2026-12-23. The refresh runs every six hours. When it stops, the routes
stop answering instead of signing and selling the last store.

1. Every route that answers from `radar_store.json` answers 503
   `radar_data_stale` once `generated` is more than 12 hours old or unreadable.
2. `GET /radar/market/:id` is refused before a price is quoted. Nothing is
   settled.
3. A refresh that cannot read its source fails and leaves the live store alone.
   A failed read is never counted as "no positions".
4. A thinner store is held back only while the live store is young enough to be
   served, and is compared with the markets that are still open. An empty store
   is never published.

The test `src/invariants/radar-data-fresh.test.ts` checks 1 against every route
of the radar router, so a new route needs no entry here. It checks 2 through the
x402 middleware, and 3 and 4 by running `scripts/moltradar-cron.sh` against a
stand-in for the registry and for Polymarket.

The limit is `RADAR_MAX_AGE_HOURS` in `src/lib/radar-fresh.ts` and
`MAX_AGE_HOURS` in `scripts/moltradar_gate.py`; the test compares both.

## Origin

23.12.2026, ops DEFEKT-RADAR-STAND-1223. `GET /radar/clusters` was signed with
`generated: 2026-11-02T18:04:18Z`. Polymarket had retired Data API v1 that day
(410 Gone). The scripts read every failure as an empty wallet, the resulting
store had no markets, the gate kept the old one with exit code 3, and
`moltradar.service` counts 3 as success. The gate compared with all 71 markets
of the old store, most of which had closed, so a later repair could have failed
at it as well.
