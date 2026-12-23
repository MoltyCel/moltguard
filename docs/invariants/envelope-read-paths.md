# Invariant: envelope fields are read where resolveAAE puts them

Since 2026-12-21. Every path at which MoltGuard code reads a field of an
authorization envelope exists in an envelope built by `resolveAAE()`
(`src/lib/aae.ts`).

The test `src/invariants/envelope-read-paths.test.ts` checks two things:

1. Each path in `ENVELOPE_READS` (`src/routes/governance.ts`) resolves to a
   defined value in an envelope from `resolveAAE()`.
2. Every property chain in `src/**/*.ts` (tests and `src/lib/aae.ts` excluded)
   that runs through `.mandate.` or `.constraints.` names a path that exists
   in the same envelope, built with every optional part filled in. A chain that
   reaches a path the envelope does not have fails the test with file and line.

The scan follows property chains only. A read through a local alias
(`const c = aae.constraints; c.deniedActions`) escapes it, which is how the
second wrong read below went unnoticed. Route code therefore reads envelope
fields through `ENVELOPE_READS`, not through aliases.

A new envelope field that a route reads goes into the envelope first
(`narrowAAE`), then into the reading code. If a route needs a field that
`resolveAAE()` does not write, the test fails until it does.

## Origin

On 2026-12-21 `POST /governance/validate-capabilities` was found reading
`aae.constraints.autonomousThreshold` and `aae.constraints.deniedActions`.
`resolveAAE()` writes the threshold under `constraints.limits` and the denials
under `mandate`. Both reads returned undefined: the spend limit fell back to the
score default (10000 from score 75) instead of the envelope's 100, and the
mandate's denied actions were never applied. The route has been switched off
since 2026-10-05, so no attestation was signed with these values. Nothing
compared the paths a route reads with the envelope it gets; this file is that
check.
