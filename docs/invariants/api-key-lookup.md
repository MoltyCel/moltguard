# Invariant: an API key is looked up by its digest

Since 2026-12-23. The table `api_keys` belongs to moltrust-api. Two places here
read it: `planCovers` (`src/services/plan-coverage.ts`) and `apiKeyIdentity`
(`src/services/free-tier.ts`). The column `key` holds `sha256:` plus the
unpadded base64url SHA-256 of the key, or the key itself in a row that has not
been converted yet. Both reads go through `lookupForms`
(`src/lib/api-key-store.ts`), which returns the values to look for.

The test `src/invariants/api-key-lookup.test.ts` checks that

1. a key is found under both kinds of row, and another key under neither,
2. the content of a converted row, sent as a key, finds nothing,
3. no other file under `src/` touches `api_keys`, and the two that do compare
   the column through `lookupForms` and never write.

A lookup written as `key = $1` would find no converted row. Nothing fails
visibly in that case: the caller is quoted the price of a caller without a plan
or without free calls.

## Origin

ops FIX-APIKEY-HASH, found on 2026-12-23 while listing the readers of the table
before moltrust-api changed what it stores.
