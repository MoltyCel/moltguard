# Invariant: the wallet sync delivers, and no credential is signed over an old one

Since 2026-12-23.

1. `POST /prediction/wallet-link` reads what the Polymarket data API sends
   today. One entry is stored per wallet and market, with the market question
   and the chosen side.
2. A sync that brought nothing changes no record. An answer without the expected
   fields counts as no answer, never as zero. The caller sees which case it was
   in `syncStatus`.
3. `POST /vc/prediction/issue` signs a track record only when its last sync is at
   most 7 days old (`MAX_RECORD_AGE_DAYS` in `src/services/prediction-freshness.ts`).
   Seven days is the first step at which the score lowers `recency`. A paid
   request is refused before settlement.

## Checked by

- `src/invariants/prediction-sync.test.ts` runs the route against answers
  recorded on 2026-12-23. They lie unchanged in
  `src/services/fixtures/polymarket/`, next to the 410 that v1 answers with.
- `src/services/polymarket-wallet.test.ts` covers sold positions, several wallets
  of one account and answers in another shape.
- `src/routes/prediction.holder-binding.test.ts` and
  `src/middleware/issuance-proof.test.ts` cover the 7 days.
- `src/scripts/check_prediction_sync.ts` runs the same reader against the live
  API for one wallet whose trades date from 2024, and compares its first trade
  (`prediction-credential-source.md`). The daily selftest on the
  server calls it (`c-prediction-sync-delivers` in moltrust-api). CI does not:
  a Polymarket outage must not turn a pull request red.

## Limits

- Events cover the last 1000 trades of a wallet. Bets, volume and result cover
  its whole history.
- `position` counts shares bought and sold. A position that was merged or
  redeemed keeps the side of its trades.
- Polymarket adds up the wallets of one account. Such a wallet gets
  `shared_account` and no record, because the result is not its own.
- The live check does not write. That the database takes the record is tested
  with a stub only.

## Origin

ops DEFEKT-PREDICTION-SYNC-1223. Polymarket retired its data API v1 on
2026-11-02. Every sync failed from then on, nothing reported it, and the credential
route went on signing the figures of the last sync that had worked.
