# Invariant: a prediction answer shows a DID only with a proven binding

Since 2026-12-25. An answer names the DID of a wallet only when the binding was
proven: the wallet signed for the DID, and the key of the DID signed the same
nonce.

`POST /prediction/wallet-link` has asked for both proofs since 2026-12-16
(`holder-binding-before-signing.md`). Before that it stored any DID text for any
wallet. `linked_at` tells the two apart: `setLinkedDid()` is the only statement
that writes a binding, and it writes the time with it. Bindings count from
2026-12-17T00:00:00Z on, the first full day with the check.

| Route | A wallet with an unproven binding |
|---|---|
| `GET /prediction/leaderboard` | is not listed |
| `GET /prediction/wallet/{address}` | `linked_did` is null |
| `GET /prediction/integrity/{market_id}` | is tracked with `did` null and not counted in `verifiedWallets` |
| `POST /prediction/wallet-link` without a DID | `linked_did` is null |

`provenBinding()` in `src/services/prediction-binding.ts` takes an unproven DID
out of a row, and every function of `src/services/prediction-db.ts` that returns
a wallet passes the row through it. The leaderboard also asks in SQL, so that a
page has as many entries as its limit.

A wallet gets its DID back as soon as its holder binds it with both proofs.
Registering it again without a DID changes nothing.

## Checked by

`src/invariants/leaderboard-proven-binding.test.ts`

- reads every SQL statement in `src/`: one statement writes a binding and sets
  `linked_at` with it, every list of wallets asks for `linked_at`, and only
  `prediction-db.ts` reads the DID of a wallet, together with `linked_at`;
- sends the eight rows of the leaderboard of 2026-12-25 through the mounted
  routes and PostgreSQL and expects no DID in any answer, then binds one with
  both proofs and expects it in all of them.

The free route `/prediction/integrity/{market_id}` in moltrust-api has the same
rule in SQL. `c-prediction-score-same-in-both` there compares it with the
deployed `provenBinding()` once a day.

## Limits

- The rows stay in the database as they were stored.
- A test wallet bound with both proofs, or registered without a DID, is a wallet
  like any other and is listed.

## Origin

ops FIX-LEADERBOARD-TESTDATEN-1223. On 2026-12-25 all eight entries of the live
leaderboard were left over from tests on 2026-10-22 and 2026-10-23, among them
`did:moltrust:i6007w0`, which is not a well-formed DID. None of these bindings
had been proven. The profile of that wallet went on naming the DID, and the
market route counted any stored DID as verified, until ops
FIX-PREDICTION-ALTBINDUNG-1225.
