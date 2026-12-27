# Invariant: an issued key is stored as its digest

Since 2026-12-25. MoltGuard issues two kinds of keys: `sg_…` for a brand
(`POST /salesguard/brand/register`, no expiry) and `mt_hack_…` for an event
(`POST /hackathon/register`, 72 hours). The key is in the answer of the
registration. `brands.api_key` and `hackathon_keys.api_key` hold `sha256:` plus
the unpadded base64url SHA-256 of it, the form of `src/lib/api-key-store.ts`.

`src/invariants/stored-keys-digest.test.ts` registers through the mounted routes
on a real PostgreSQL and checks that

1. the row holds the digest and no column holds the key,
2. the key opens the brand's account, also from a row that still holds the key
   itself, and after the conversion of that row,
3. no value of a row opens the account,
4. no other statement in `src/` writes or compares a key. A new one turns the
   test red; add it to the list together with its case for 1 to 3.

The table `api_keys` of moltrust-api has its own rule, `api-key-lookup.md`.

## Rows from before

`scripts/hash_stored_keys.mjs` converts them. Without `--apply` it only counts.
It keeps a way back until `--drop-rescue`, and `--restore` has to run before the
service goes back to a commit without the lookup by digest. Its test is
`src/invariants/hash-stored-keys.test.ts`.

The keys are 128 (`mt_hack_`) and 122 (`sg_`) random bits, so the digest needs
neither a salt nor a slow function. A key somebody entered by hand may be
guessable; the script counts those as `other_shape`.

## Origin

ops FIX-APIKEY-HASH-MG, found on 2026-12-23 while moltrust-api got the same rule.
