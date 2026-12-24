# Invariant: a prediction credential names where its figures come from

Since 2026-12-24.

1. `platform` is always `polymarket`, the only source the sync reads. It is a
   constant (`PLATFORM` in `src/services/prediction-platform.ts`), in every answer
   under `/prediction/` that has the field and in the credential. The type of a
   stored wallet has no `platform`, so code that reads the column does not
   compile.
2. A request that names another platform gets 400 `unsupported_platform`.
   `POST /prediction/wallet-link` stores nothing then, and a paid
   `POST /vc/prediction/issue` is refused before settlement.
3. `period.from` is the wallet's first trade, because `trackRecord` covers its
   whole history. It is read from Polymarket when the credential is issued. If
   there is no usable answer, the credential is issued without `from`. No other
   date takes its place. `period.to` is the last sync.

## Checked by

- `src/invariants/prediction-credential-source.test.ts` runs both routes: other
  platforms, a wallet stored under another name, the first trade, and five ways
  in which Polymarket does not name it.
- `src/middleware/issuance-proof.test.ts` covers the refusal before settlement.
- `src/scripts/check_prediction_sync.ts` asks the live API once a day for the
  first trade of a wallet whose trades date from 2024. It reports when
  Polymarket no longer sorts by `sort_direction`, which would put a later trade
  into `from`.

## Limits

- Credentials issued before 2026-12-24 keep the registration date in
  `period.from` until they expire, 90 days after issuance.
- The column `platform` can still hold another name for wallets registered
  before. Nothing reads it.

## Origin

ops FIX-PREDICTION-VC-ANGABEN-1223. `period.from` was the day the wallet was
registered with MolTrust, while the figures covered its whole history.
`platform` was the text the caller had sent to `wallet-link`: a wallet
registered with `kalshi` got Polymarket figures signed under that name.
