# Invariant: a served prediction score comes from the parts it names

Since 2026-12-24. An answer that names a prediction score takes it from the four
parts `calculatePredictionScore` has today: `roi`, `volume`, `sampleSize` and
`recency`. This holds for `GET /prediction/leaderboard`,
`GET /prediction/wallet/:address`, `GET /prediction/integrity/:market_id`,
`POST /prediction/wallet-link` and `POST /vc/prediction/issue`.

1. `currentScore()` in `src/services/prediction-scoring.ts` computes the score of
   a stored row from its four stored parts. Any other stored part is left out of
   the score and of the breakdown.
2. Every function in `src/services/prediction-db.ts` that returns a wallet row
   passes it through `currentScore()`.
3. The leaderboard and the market route sort by the same number.
   `CURRENT_SCORE_SQL` in `prediction-db.ts` is written out with the same
   weights, because `invariants/sql-statements.ts` cannot follow an import.

## Checked by

`src/invariants/prediction-score-parts.test.ts` runs the leaderboard, the profile, the market route and the credential route over
rows as the live leaderboard served them on 2026-12-24. It fails when an answer
names another part, when a score differs from its parts, when the order differs
from the scores shown, when a weight in the SQL differs from the calculation, or
when another file under `src/` reads `prediction_score` in SQL.

`src/middleware/issuance-proof.ts` is allowed to read the column. It only asks
whether the score is 0, and a wallet with trades has at least 2 either way.

## Limits

- The stored rows are unchanged. `prediction_score` in the database still holds
  the old number until the wallet is synced again. The free route
  `/prediction/integrity/{market_id}` in moltrust-api reads the column itself. It
  lists wallets with an event on the market. A sync that stores such an event also
  stores the score by today's parts.
- `recency` is the value of the last sync.
- The test evaluates the ORDER BY expression itself; it has no Postgres. That
  PostgreSQL accepts the statements is asked by `db-role.test.ts`.

## Origin

ops FIX-PREDICTION-ALTSCORE-1223. Until 2026-11-11 a win rate made up 30 % of the
score. It came from a fixed quota, because no trade outcome was ever read. The
calculation dropped it, the rows stored before kept it, and all eight wallets on
the leaderboard still showed it on 2026-12-24.
