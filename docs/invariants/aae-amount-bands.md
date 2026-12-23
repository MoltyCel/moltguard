# Invariant: envelope limits decide the amount band

Since 2026-12-22. For every envelope MoltGuard builds with `resolveAAE()`
(`src/lib/aae.ts`), the installed `@moltrust/aae` `evaluate()` returns the
amount band the envelope's own limits name:

| amount                                             | answer                    |
|----------------------------------------------------|---------------------------|
| `<= autonomousThreshold`                           | `permitted`, no flags     |
| `> autonomousThreshold` and `<= approvalThreshold` | `requiresStepUp`          |
| `> approvalThreshold` or `> requireHumanApprovalAbove` | `requiresHumanApproval` |

The test `src/invariants/aae-amount-bands.test.ts` checks two things:

1. `package.json` does not allow an `@moltrust/aae` below 1.1.1, the first
   version that reads `autonomousThreshold`.
2. Over 300 envelopes from `resolveAAE()` with generated limits (fixed seed,
   reproducible), `evaluate()` puts every boundary amount and one random amount
   into the band of the table. A mismatch fails with limits, amount and both
   answers.

`src/routes/aae.amount-bands.test.ts` checks the same bands through
`POST /vc/aae/evaluate`.

`stepUpThreshold` has no band of its own; `@moltrust/aae` 1.1.1 marks it
deprecated.

## Origin

On 2026-12-21 an external report showed that `POST /vc/aae/evaluate` answered
`permitted` without `requiresStepUp` for amounts between `autonomousThreshold`
and `stepUpThreshold` (101 to 1000 with the default limits). `@moltrust/aae`
up to 1.1.0 never read `autonomousThreshold`; 1.1.1 fixes it, and MoltGuard
was still on 1.0.0. Nothing tied MoltGuard's answer to the limits in the
envelope; this file is that check.
