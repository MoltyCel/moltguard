# Invariant: a wallet score needs a balance from every chain

Since 2026-12-25. `POST /api/wallet/attest` adds up the USDC balances on Base and
Polygon and derives `wallet_score` from the sum. It gives a score only when both
chains answered.

- If a chain cannot be read, the answer is 503 `balance_unavailable`, without a
  balance and without a score. Nothing is written to `wallet_attestations`; a
  stored row stays as it was. The error goes to the log under the reference in
  the message.
- A balance of 0 that a chain reports is a result. The answer is 200 with a
  score of 0, and with a `did` the row is replaced.

The trust score in moltrust-api reads the stored score as a bonus for 30 minutes.
A failed read stored as 0 takes the bonus from an agent whose wallet is full.

The holder proof is checked before the balances are read, so its nonce is used up
when the 503 comes. The message says that a retry needs a new challenge.

The test `src/invariants/wallet-balance-read.test.ts` runs the real route and the
real viem client and lets the endpoint of one chain or of both fail: no
connection, HTTP 503, a JSON-RPC error, an empty result. It also checks that the
OpenAPI document names the 503.

## Limits

- It covers this route. Balance reads elsewhere are not part of it.
- An endpoint that answers with a wrong number is not noticed.

## Origin

ops DEFEKT-WALLET-ATTEST-RPC-1225. The route caught every error of the balance
read and went on with 0.
