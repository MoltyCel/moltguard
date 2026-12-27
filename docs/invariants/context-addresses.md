# Invariant: the contexts a credential names are published

Since 2026-12-25. `@context` in a W3C Verifiable Credential lists addresses of
JSON-LD contexts, files that say what each field means. A verifier that works
with JSON-LD loads them, and without them it refuses the credential.

`config/contexts` holds a copy of every context of ours the code names, under the
path of its address: `config/contexts/schemas/skill/v1` is
`https://moltrust.ch/schemas/skill/v1`. The files are published from
moltrust-web.

The test `src/invariants/context-addresses.test.ts` checks:

1. Every address on moltrust.ch in the sources that ends in a version has a file
   there.
2. Each kind of credential that names one, issued by its real function, goes
   through a JSON-LD processor in safe mode. A field or type the context does not
   define fails.

moltrust-api checks every hour that the published files are these copies
(`c-context-urls-resolve`).

## A new field or a new context

A published context never changes, because a verifier may have stored it. A new
field in a credential therefore needs a new version: publish
`schemas/<name>/v2` in moltrust-web, copy it to `config/contexts`, then name it
in the code. In that order: until the file is live, credentials would name an
address that answers 404. The old version stays in both places, since credentials
already issued name it. The new one keeps the address of every term it takes over,
so a field means the same in both: `schemas/salesguard/v2` is v1 with
`brandVerification`.

Inside `authorizationEnvelope`, `brandVerification`, `travelers`, `findings` and
`anchor` a new field needs none. The contexts take these as JSON values, whatever
they hold.

## Limits

- `PredictionTrackCredential` names no context of ours, so its fields have no
  definition. The test does not cover it.
- A `null` in a credential has no counterpart in JSON-LD and drops out there. The
  signature in `proof.jws` covers the JSON and is not affected.

## Origin

ops DEFEKT-VC-KONTEXT-404-1225. The credentials for SalesGuard, buyer agents,
travel agents, skills and wallets, and the trust proofs, named six addresses that
answered 404.
