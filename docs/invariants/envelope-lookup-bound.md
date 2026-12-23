# Invariant: an envelope is returned only to the DID it is bound to

Since 2026-12-23. `GET /vc/aae/envelope?credentialId=&did=` answers 200 only if
all of the following hold, and otherwise with an error code and no part of the
envelope:

1. the credential was issued to `did`;
2. the envelope's `validity.holderBinding` equals `did`;
3. the credential is stated as not revoked, and the DID is not revoked;
4. the credential has not expired, and `issuedAt <= now < expiresAt` holds for
   the envelope;
5. for a credential stored as a JWS, the signature verifies, its subject is the
   DID of the row, and the envelope is the one from the signed payload;
6. the envelope matches the AAE schema.

The test `src/invariants/envelope-lookup-bound.test.ts` checks:

1. 224 combinations of store, subject, envelope, revocation of the credential
   and of the DID, expiry and signature. The answer is 200 exactly where the
   six conditions hold (two cases, one per store), and every refusal carries a
   reason.
2. The route answers through `lookupEnvelope()`
   (`src/services/envelope-lookup.ts`), runs no query of its own, and that file
   has one success result.

A new kind of credential goes into `find()` and into the matrix of the test. If
it has its own revocation status, the status goes into `revoked`.

## Limits

The route shows that the envelope belongs to the DID that was asked about. It
does not show that the caller controls that DID; `GET /vc/challenge` and
`POST /vc/verify-binding` do.

`skill_credentials` has no revocation column. A skill credential stops being
returned when it expires or when the DID of its holder is revoked.

Buyer agent, travel agent, prediction and SalesGuard credentials are signed and
handed out without being stored, so no id leads to them here.

## Origin

`@moltrust/sdk` lets an integrator require that an agent's envelope allows an
action. The agent names its DID and a credential id in request headers. The only
lookup by credential id, `GET /vc/aae/evaluate`, does not compare the credential
with a DID, so an agent could have named the credential of another agent with a
wider mandate. The SDK therefore did not use it and refused every agent from
1.1.2 on. This route closes that gap, and the comparison has to stay in it.
