# Invariant: a wallet is rated only when it was read

Since 2026-12-25. These answers say something about a wallet on Base:

| route | settles |
|---|---|
| `GET /api/agent/score/{address}` | after the answer |
| `GET /api/agent/detail/{address}` | before the handler |
| `GET /api/sybil/scan/{address}` | before the handler |
| `POST /api/credential/issue` | before the handler |
| `GET /api/agent/score-free/{address}` | free |

They need the transactions, the balances and the ERC-8004 registration of the
wallet. If one of these reads fails, the answer is 503 `wallet_data_unavailable`,
without a score and without a finding.

- **Nothing is charged.** Where the payment settles first,
  `src/middleware/wallet-before-settle.ts` reads the wallet between the check of the
  payment and its settlement, and the handler answers with that reading. The claim on
  the payment is given back, so the same payment can be sent again. A made-up payment
  does not get as far as a read.
- **Nothing is remembered.** The caches hold what was read, never a failed read.
- **Nothing is replaced.** No reader has a default value. Every one throws
  `WalletUnavailable` (`src/lib/wallet-unavailable.ts`). The two purchase checks in
  `shopping.ts` and `travel.ts` went on with a score of 50 when the score failed; they
  throw as well. Both routes are switched off at the moment.
- **An empty history is an answer** when the source gives one: a wallet that was never
  used gets 200, score 0 and `zero_transactions`. It is a failed read when the chain
  contradicts it, that is when a plain account has a nonce above 0 and the index has no
  transaction from it.

The history comes from moltrust-api on this host (`app/base_history.py` there), which
reads Ankr. Its check `c-base-history-readable` asks that source every hour.

The test `src/invariants/wallet-history-read.test.ts` runs the service from
`src/index.ts` with real payments and lets the history or the Base node fail in six
ways. It also checks that every priced route with a wallet reads it before it settles
or settles after its answer, and that the OpenAPI document names the 503.

## Limits

- An index that is behind and misses some of the transactions is not noticed, only one
  that has none.
- `txCount` is exact up to 1000 transactions. Above that it is the larger of 1000 and
  the nonce. The score is full at 500.
- The MolTrust profile behind an ERC-8004 id (`src/services/moltrust.ts`) is not part of
  this. If it cannot be read, the answer has no credential bonus.
- A payment that an earlier request has already submitted is past refusing. If the
  wallet cannot be read then, the answer can be collected with the same payment for an
  hour (paid-answer-lost.md).

## Origin

ops DEFEKT-BLOCKSCOUT-403-1225. `base.blockscout.com` began to answer with 403. The
reader caught the error and went on with zeros, so active wallets got the score 0, and
the paid Sybil scan called them HIGH RISK.
