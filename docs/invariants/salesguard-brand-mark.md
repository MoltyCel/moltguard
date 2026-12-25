# Invariant: SalesGuard says whether a brand is proven

Since 2026-12-23. `POST /salesguard/brand/register` gives an API key to anyone
who sends a name and a domain. The key shows that later requests come from the
same registrant. No check shows that the registrant owns the name or the domain.

Therefore:

1. Every payload MoltGuard signs for a brand (`ProductProvenanceCredential`,
   `AuthorizedResellerCredential`) carries `brandVerified` and
   `brandVerificationNote` in the signed subject.
2. Every JSON answer that names a brand carries `brand_verified` and
   `brand_verification_note`.
3. `GET /salesguard/verify/{product_id}` answers `verified: true` and
   `risk_level: LOW` only for a proven brand. A record of an unproven brand is
   `verified: false`, `risk_level: MEDIUM`.
4. A product ID without a record answers `verified: false`, `status: unknown`,
   `risk_level: null` (since 2026-12-25). The missing record shows that nobody
   registered the ID. The answer draws no conclusion about the product from it.

The values come from one constant, `UNPROVEN_BRAND` in
`src/schemas/SalesguardCredentials.ts`. There is no proof of a brand yet, so it
is false for every brand, including those registered before this change. A change
that adds a proof (DNS record or a file on the domain) replaces the constant
with the stored result and updates this file and its test.

The test `src/invariants/salesguard-brand-mark.test.ts` registers a brand
without proof through the mounted routes and checks points 1 to 4. It also reads
the sources: only `salesguard-db.ts` queries the brand tables, only the
SalesGuard service and routes use it, each `createJWS(` there comes with the
mark, and neither file contains a literal `verified: true`.

## Limits

`GET /salesguard/reseller/verify/{reseller_did}` still answers `authorized: true`
for an unexpired authorization of a reseller whose DID is not revoked. That says
the registrant of the named brand authorized the reseller, and has to be read
together with `brand_verified`.

Credentials signed before this change have no mark and stay valid under their
signature until they expire, at most one year after issuance for product
provenance. A reader should treat a missing `brandVerified` as false.

## Origin

Internal finding, 2026-12-23 (ops DIFF-SICHTUNG-1216). A caller without an
account registered a brand under someone else's name and domain, received a
signed product provenance credential and a signed reseller authorization naming
that brand, and the public check answered `verified: true`, `risk_level: LOW`.

Point 4: internal finding, 2026-12-23 (ops FIX-SALESGUARD-TEXT-1223). The route
answered any unregistered ID with `risk_level: HIGH` and "This product may be
counterfeit".
