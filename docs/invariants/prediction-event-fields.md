# Invariant: a prediction event names no field the sync never fills

Since 2026-12-23. `GET /prediction/wallet/:address` lists the last events of a
wallet in `recentEvents`. Every field of an event has a source:
`POST /prediction/wallet-link` stores a value for it when the Polymarket entry
carries one.

The test `src/invariants/prediction-event-fields.test.ts` checks:

1. The sync runs over one entry in which every value it reads is set. The read
   route then returns that event, and no field of it is empty.
2. Every column named in the INSERT got a value in the same run.
3. No property in `src/` is set to a fixed `undefined`. A condition with
   `undefined` on one side is allowed.

A new field in the answer needs a value in the sync first. If Polymarket does
not supply it, the field stays out of the answer.

## Limits

- The entry in the test was recorded from Polymarket on 2026-12-23. Whether
  Polymarket still sends that shape is checked by `prediction-sync.md`.
- A field can still be empty for a single event if its entry lacks the value.
- A fixed `null` or empty string is seen in the answer of this route (check 1)
  and in its INSERT (check 2), not elsewhere in `src/`.

## Origin

ops FIX-PREDICTION-LEER-1223. The sync set `market_question`, `outcome` and
`amount_out` to `undefined` for every event, and the answer carried the first two
as `question` and `outcome`, always null. Both left the answer, and came back the
same day with ops DEFEKT-PREDICTION-SYNC-1223: the data API v2 names the market
question and the chosen side.
