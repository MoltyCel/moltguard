# Invariant: one brand's entry never answers for another brand

Since 2026-12-25. `POST /salesguard/brand/register` gives a key to anyone, and a
key can enter an authorization for any reseller DID. The public check
`GET /salesguard/reseller/verify/{reseller_did}` is therefore built per brand:

1. The newest row of a brand is what that brand says today. It replaces the
   older rows of the same brand and no row of another.
2. With `?brand=<brand DID>` the answer depends on the rows of that brand only.
3. Without it, `authorizations` has one entry for every brand with a row, and
   `authorized` is true when at least one entry is in force. The single fields
   `brand`, `reseller_name`, `authorized_skus` and `expires_at` are filled only
   when there is one brand; with more they are null.
4. No statement that reads `resellers` by DID has a `LIMIT`.

The test `src/invariants/reseller-verify-per-brand.test.ts` checks point 4 on
the source and points 1 to 3 on generated tables, through the mounted route and
the real SQL on PostgreSQL. CI has a database for it; without one the test fails
there. `src/routes/salesguard.reseller-verify.test.ts` holds the reported cases.

## Limits

The check repeats what registrants of a brand have entered. `authorized: true`
without `?brand=` can rest on a brand that somebody registered for the purpose;
`brand_verified` of the entry says whether that brand has proven its domain
(salesguard-brand-mark.md). Beside `authorized` it is false for a caller who names
no brand. A caller that checks a seller for one brand names that brand.

The list has no upper bound, because a bound would let new brands push others
out. With `?brand=` there is at most one entry.

## Origin

External report of 2026-12-21, found again in our own review on 2026-12-24. The
lookup ended in `ORDER BY created_at DESC LIMIT 1` without regard to the brand.
An expired entry by an unrelated brand turned the answer about an authorized
reseller into `authorized: false`.
