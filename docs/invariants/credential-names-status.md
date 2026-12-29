# Invariant: a credential we sign names its place in the status lists

Since 2026-12-26. Whoever checks one of our credentials without asking us sees a
revocation only in the list the credential names. Every credential MoltGuard signs
therefore carries `credentialStatus` (W3C Bitstring Status List v1.0) with one position
in two lists of moltrust-api:

| list | bit is 1 when | can it end |
|---|---|---|
| `https://api.moltrust.ch/status-lists/revocation/<n>` | this credential was revoked | no |
| `https://api.moltrust.ch/status-lists/suspension/<n>` | the DID of its subject was revoked | yes |

- The entry is inside the signed payload of the JWS and, unchanged, beside it.
- The position is reserved before the signature, at moltrust-api
  (`POST /internal/credential-status/reserve`, `src/services/credential-status.ts`).
  Without one nothing is signed: 503 `credential_status_unavailable`.
- A paid route reserves between the check of the payment and its settlement
  (`src/middleware/status-before-settle.ts`), so that answer costs nothing.
- Our own checks follow the revocation of the credential as well:
  `POST /api/credential/verify`, `GET /skill/verify/{skillHash}`,
  `GET /vc/aae/envelope`, `GET /salesguard/reseller/verify/{did}` and
  `GET /salesguard/verify/{product_id}`. No verdict when it cannot be read. Of a product or reseller credential we keep only a hash, so it is
  asked for under the id of its row.

A credential is revoked with `POST /credentials/revoke` in moltrust-api, by the `id` of
an entry in its `credentialStatus`.

`src/invariants/credential-names-status.test.ts` issues every kind through its route,
with and without a register, paid and unpaid, and reads every place in the sources that
calls `createJWS(`: it reserves a position, or it stands in the test as a statement
that is no credential. In moltrust-api the hourly check `c-status-list-matches-register`
compares the published lists with the register and the stored skill credentials.

## Limits

- The lists are signed by `did:web:api.moltrust.ch`, our credentials by
  `did:web:moltrust.ch`. The standard allows that. A library that expects one issuer
  for both has to be told, for example `verifyMatchingIssuers: false` in
  `@digitalbazaar/vc-bitstring-status-list`.
- The registry revokes `did:moltrust:` DIDs. An AgentTrustCredential is issued to a
  wallet (`did:pkh:`) and a product credential to a brand (`did:web:`), so these show a
  revocation of the credential only.
- Credentials from before have no status and keep that until they expire.

## Origin

ops STATUSLISTE-MG-1223. Until then `credentialStatus` appeared nowhere in this
repository, and a verifier that checked signature and expiry accepted a revoked
credential for up to 365 days.
