# Invariant: envelope patterns cost at most length times length

Since 2027-01-01. `POST /vc/aae/evaluate` takes an envelope, and with it the
patterns, from any caller.

1. **One way in.** Only `src/lib/aae.ts` takes `evaluate` from `@moltrust/aae`.
   Everything else calls `evaluateAAE()`, which matches the patterns with
   `src/lib/action-pattern.ts` before it asks the library.
2. **Cost.** Matching takes at most pattern length times value length steps,
   whatever the wildcards are. Values have up to 2048 characters, the patterns of
   an envelope together up to 16384. Anything longer is a 400.
3. **Same verdict.** For generated patterns and values `evaluateAAE()` answers
   what `evaluate()` answers.

The test is `src/invariants/aae-pattern-cost.test.ts`.

## Origin

Review before a release of `@moltrust/aae`, 2027-01-01.
