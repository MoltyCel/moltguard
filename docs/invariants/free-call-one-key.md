# Invariant: one verified proof buys one free call

Since 2026-12-22. The free-call counter (`src/services/free-tier.ts`) refuses a
proof it has already counted, in every spelling the verifier accepts. The key
in `x402_free_calls.proof_sha256` is therefore built from what was verified,
never from the header text:

| proof | key function | sha256 over |
|---|---|---|
| gate proof (`x-moltrust-proof`) | `gateProofKey` | the 64 signature bytes, encoded again as unpadded base64url |
| wallet signature (`x-moltrust-wallet-signature`) | `walletProofKey` | the signed message: method, path, address, timestamp |
| API key | none | not a one-time proof; counted against the DID |

The base64url decoder ignores spare bits, padding, foreign characters and the
difference between `+/` and `-_`. An ECDSA signature recovers to the same
address as (r, s) and (r, n - s), with v as 27/28 or 0/1. All of these are the
same proof.

The test `src/invariants/free-call-one-key.test.ts` checks three things:

1. Through the real middleware, a gate proof used once is `replayed` in six
   spellings, and a wallet signature in five.
2. A second proof by the same caller is a second free call, and a changed
   signature is no proof.
3. Every `proofHash` in `src/services/free-tier.ts` comes from a key function in
   the table. A new kind of proof fails the test until it has a key function,
   a row here and its spellings in the test.

## Origin

On 2026-12-22 a lab run showed that `proof_sha256` was the hash of the header
text. One proof, sent in ten spellings, used up the ten monthly free calls of
the DID it belonged to; a wallet signature could be used four times. It takes
an overheard proof, the same method and path, and at most 300 seconds, and it
costs the owner free calls, no money.
