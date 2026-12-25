# Invariant: one source for the payment network

Since 2026-12-23. Chain id, CAIP-2 id, USDC contract and the signing domain of
that contract stand in `src/network.ts`. The 402 offer, the check of a payment,
the settlement call, `PAYMENT-RESPONSE`, the receipt and `/api/info` read them
from there. A payment that names another network or another token than the offer
is refused before settlement.

`MOLTGUARD_NETWORK` chooses the network:

| value | network |
|---|---|
| unset or empty | Base mainnet |
| `eip155:8453` | Base mainnet |
| `eip155:84532` | Base Sepolia, for test runs; the payments are worth nothing |
| anything else | the service does not start |

A missing `BASE_ADDR` does not change the network. Priced routes then answer
500, because there is no address to be paid at.

The test `src/invariants/payment-network.test.ts` starts the service on each
network, signs the offer it gets and pays with it. It also searches `src/` for
chain ids and USDC contracts outside `network.ts`. The exceptions are listed in
the test, each with its reason. It does not check `public/` or the pages on
moltrust.ch.

## Origin

x402-conformance 1.7.0, check R0 (ops X402-CONF-1212): the offer named Base
mainnet from its own constants, the check read `CONFIG.network`, and
`CONFIG.network` went to Base Sepolia when `BASE_ADDR` was missing. Fixed in
ops X402-CONF-FIX-1213.
