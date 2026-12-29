# Invariant: SalesGuard says whether a brand is proven

Since 2026-12-23. `POST /salesguard/brand/register` gives an API key to anyone
who sends a name and a domain. The key shows that later requests come from the
same registrant. It does not show that the registrant owns the name or the
domain. Since 2026-12-25 a brand can prove its domain.

What MoltGuard says about a brand:

1. Every payload MoltGuard signs for a brand (`ProductProvenanceCredential`,
   `AuthorizedResellerCredential`) carries `brandVerified` and
   `brandVerificationNote` in the signed subject. While a proof counts,
   `brandVerification` names the domain, the method, the time of the proof and
   its end.
2. Every JSON answer that names a brand by its name carries `brand_verified` and
   `brand_verification_note`, and `brand_verification` while a proof counts.
3. `GET /salesguard/verify/{product_id}` answers `verified: true` and
   `risk_level: LOW` only when the caller names a domain with `?domain=` and a
   brand that has proven this domain has a record whose credential is not
   revoked. Every other answer with a record is `verified: false`,
   `risk_level: MEDIUM`; when the revocation cannot be read, it is a 503.
4. A product ID without a record, or without one by a brand that has proven the
   domain asked about, answers `verified: false`, `status: unknown`,
   `risk_level: null` (since 2026-12-25). The answer draws no conclusion about the
   product from the missing record.

How a brand is proven:

5. The brand asks for a one-time value and publishes it as a TXT record at
   `_moltrust-challenge.<domain>` or in
   `https://<domain>/.well-known/moltrust-brand-verification.txt`. The value
   belongs to this brand, counts for 7 days and once. A new one replaces it.
6. The proof counts for 180 days. The brand repeats it with a new value at any
   time; until that succeeds the earlier proof keeps its end. Without a proof
   that counts, the brand is unproven again in points 1 to 3. A domain has one
   proven brand: a new proof by another brand ends the earlier one, so whoever
   controls the domain now can end the proof of whoever controlled it before.
7. The file is read through the address check of `src/services/skillFetch.ts`: on
   a public address, port 443, without following a redirect. A brand gets one
   check in 30 seconds. The domain has to be a plain host name.
8. Product IDs belong to the brand that registered them. Two brands can use the
   same ID; `records` lists the brands that have it, the 50 oldest records at most
   (`more_records` says that there are others), and with `?domain=` only the brand
   that has proven that domain.

`brandMark()` in `src/services/brand-proof.ts` turns the stored proof into the
mark. It is the only code that says a brand is proven.

The test `src/invariants/salesguard-brand-mark.test.ts` registers a brand
without proof through the mounted routes and checks points 1 to 4. It also reads
the sources: only `salesguard-db.ts` queries the brand tables, only the
SalesGuard service and routes use it, each `createJWS(` there comes with the
mark, neither file contains a literal `verified: true`, and one statement writes
the proof. `src/invariants/brand-domain-proof.test.ts` checks points 3 and 5 to 8
through the mounted routes and the real SQL on PostgreSQL. CI has a database for
it; without one that test fails there.

## Limits

The proof is about the domain. The brand name stays what the registrant wrote:
someone can register the name of a known brand with a domain of their own and
prove that domain. The signed note says so, and a reader compares the domain in
`brandVerification` with the domain of the brand they expect. This is why point 3
gives no verdict to a caller who names no domain.

A credential signed while a proof counted keeps `brandVerified: true` until it
expires, at most one year for product provenance and two for a reseller.
`brandVerification.expiresAt` in it says how far the proof reached.

A record says that the brand registered the ID. It says nothing about an item
that carries it.

`GET /salesguard/reseller/verify/{reseller_did}` still answers `authorized: true`
for an unexpired authorization of a reseller whose DID is not revoked. That says
the registrant of the named brand authorized the reseller, and has to be read
together with `brand_verified` and the domain of the brand. Beside `authorized`,
`brand_verified` is true only for a caller who names the brand with `?brand=`; in
`authorizations` each entry has its own.

Credentials signed before 2026-12-23 have no mark and stay valid under their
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

Points 5 to 8: ops SALESGUARD-DOMAIN-NACHWEIS-1223. Until then no brand had a way
to be proven, and the first registration of a product ID blocked it for every
other brand.
