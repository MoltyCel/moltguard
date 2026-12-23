# Invariant: a verdict on a credential asks whether its subject is revoked

Since 2026-12-23. A credential keeps its signature and its expiry when the DID
it was issued to is revoked. Every place in MoltGuard that checks the signature
of a credential (`verifyJWS(`) or reads an issued one (`getVCByHash(`,
`getVCsByAuthor(`) therefore either

1. asks the registry for the revocation of the subject before it answers
   (`asks`), or
2. stands in the table below as `disabled`, with the `OFF` switch in front of
   the route, or as `exempt` with a reason.

A revoked subject makes the answer negative and names the revocation. When the
registry cannot be read there is no verdict: 503, with `valid` or `verified`
set to null.

The test `src/invariants/verdict-asks-revocation.test.ts` finds the call sites
in `src/` and fails when one has no row, when a row has no call site, when an
`asks` site answers without the lookup, or when a `disabled` route has lost its
`OFF` guard. Behaviour: `src/routes/credential.revoked-subject.test.ts` and
`src/routes/skill.revoked-author.test.ts`.

## Origin

23.12.2026, external report: `POST /api/credential/verify` answered
`valid: true` for a credential whose subject DID had been revoked. The route
checked MoltGuard's signature and the expiry. `POST /credentials/verify` in
moltrust-api already refuses in this case, with the same field
`subject_revoked`.

## Adding a call site

A new call needs a row here in the same change. `where` is the route path, or
the name of the function that holds the call. `lookup` is the call that asks
the registry. A `disabled` row names the route file that carries the switch.

## Table

| file | where | call | rule | lookup or route file | reason |
|---|---|---|---|---|---|
| src/routes/credential.ts | /api/credential/verify | verifyJWS( | asks | revocationOf( | subject from the signed payload: `sub`, or `credentialSubject.id` |
| src/routes/skill.ts | /skill/verify/:skillHash | getVCByHash( | asks | revocationOf( | subject is the author of the skill |
| src/services/envelope-lookup.ts | findSkillCredential | verifyJWS( | asks | didRevoked( | the lookup sits in `lookupEnvelope`, the only caller; see `envelope-lookup-bound.md` |
| src/routes/skill.ts | /vc/skill/issue | getVCByHash( | exempt | - | refuses a second credential for the same hash with 409; holder binding has run before |
| src/routes/skill.ts | /skill/verify/did/:did | getVCsByAuthor( | exempt | - | lists the stored credentials of a DID and gives no verdict on them |
| src/services/credential.ts | verifyAttestation | verifyJWS( | exempt | - | authorization attestation, not a credential; no route calls it |
| src/services/shopping.ts | verifyShoppingTransaction | verifyJWS( | disabled | src/routes/shopping.ts | switched off on 2026-10-05; needs the lookup before it is switched on again |
| src/services/travel.ts | verifyTravelTransaction | verifyJWS( | disabled | src/routes/travel.ts | switched off on 2026-10-05; needs the lookup before it is switched on again |
