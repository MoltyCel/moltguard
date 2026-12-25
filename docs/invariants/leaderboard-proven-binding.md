# Invariant: the leaderboard shows a DID only with a proven binding

Since 2026-12-25. `GET /prediction/leaderboard` lists a wallet that is bound to
a DID only when the binding was proven: the wallet signed for the DID, and the
key of the DID signed the same nonce. A wallet without a DID is listed as before.

`POST /prediction/wallet-link` has asked for both proofs since 2026-12-16
(`holder-binding-before-signing.md`). Before that it stored any DID text for any
wallet. `linked_at` tells the two apart: `setLinkedDid()` is the only statement
that writes a binding, and it writes the time with it. The leaderboard takes
bindings from 2026-12-17T00:00:00Z on, the first full day with the check.

A hidden wallet comes back as soon as its holder binds it with both proofs.
Registering it again without a DID changes nothing.

## Checked by

`src/invariants/leaderboard-proven-binding.test.ts`

- reads every SQL statement in `src/`: one statement writes a binding and sets
  `linked_at` with it, and every list of wallets asks for `linked_at`;
- sends the eight rows of 2026-12-25 through the mounted route and PostgreSQL
  and expects none of them, then binds one with both proofs and expects it.

## Limits

- The rows stay in the database. `GET /prediction/wallet/{address}` still shows
  the stored DID of a wallet somebody asks for by address.
- `GET /prediction/integrity/{market_id}` joins the wallets to the events of one
  market and does not ask when a binding was made.
- A test wallet bound with both proofs, or registered without a DID, is a wallet
  like any other and is listed.

## Origin

ops FIX-LEADERBOARD-TESTDATEN-1223. On 2026-12-25 all eight entries of the live
leaderboard were left over from tests on 2026-10-22 and 2026-10-23, among them
`did:moltrust:i6007w0`, which is not a well-formed DID. None of these bindings
had been proven.
