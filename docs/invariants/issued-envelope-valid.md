# Invariant: an envelope MoltGuard issues passes validate()

Since 2026-12-23. When the caller sends no envelope of its own, every
authorization envelope MoltGuard puts into a credential passes `validate()` from
the installed `@moltrust/aae`, and its `validity` lasts as long as the
credential. The envelope is part of the signed payload. The AgentTrustCredential
has none (assessment-no-mandate.md).

`resolveAAE()` (`src/lib/aae.ts`) keeps this for `constraints.duration.ttl`. The
library accepts at most 604800 seconds (7 days), credentials run up to a year and
longer. The signed `ttl` is therefore the lifetime of the credential or
`MAX_TTL`, whichever is smaller. `validity.expiresAt` keeps the full lifetime,
and `evaluate()` reads only `expiresAt`.

The test `src/invariants/issued-envelope-valid.test.ts` checks:

1. The envelope of each issuer, taken from the real issuing function, passes
   `validate()` and expires with its credential.
2. `resolveAAE()` returns a valid envelope for lifetimes from one second to ten
   years.
3. `MAX_TTL` is the limit of the installed library: `validate()` accepts it and
   refuses one second more. If a new version of the library raises the limit,
   this test fails and the constant is raised or removed.
4. Every `resolveAAE(` call in the sources has an issuer in the test, and no
   other file calls `defaultAAE(` or `buildDefaultAAE(`.
5. The payload of each issuer's JWS carries the same envelope as the response,
   with the credential's subject as `validity.holderBinding` and MolTrust as
   issuer. MoltGuard stores only skill credentials, so for the others the signed
   payload is all a verifier has.

## Limits

A caller may narrow the envelope. A `ttl` above `MAX_TTL` and within the lifetime
of the credential is signed as `MAX_TTL`. Other values from the caller are
checked for being narrower, and some of those `validate()` still refuses: a `ttl`
of 0 or a fraction, an hour window that ends at 24, thresholds in the wrong
order, days or hours without a time zone.

Credentials signed before this change keep the `ttl` they were signed with. The
envelope lookup answers 422 `invalid_envelope` for them.

Travel credentials signed before 2026-12-23 carry the envelope next to the
signature. It proves nothing, and `@moltrust/sdk` does not read it.

## Origin

`GET /vc/aae/envelope` refused every skill credential in production on
2026-12-23. The issuer signed a `ttl` of 7776000 (90 days), and the route, like
`@moltrust/sdk`, runs `validate()`. The tests of the route had built their
envelopes with one hour.
