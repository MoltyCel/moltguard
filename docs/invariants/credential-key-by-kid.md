# Invariant: a signature is checked with the key it names

Since 2026-12-23. Every JWS MoltGuard issues carries a `kid`. `verifyJWS()`
takes the public key that `kid` names, from the list in
`src/crypto/credential-keys.ts`. A credential signed with the previous key
therefore stays valid after the signing key has been replaced.

- A `kid` that is missing, is not in the list, or belongs to a key whose
  variable is not set is refused, also when one of our keys made the signature.
- `createJWS()` signs only when the private key belongs to the `kid` it writes
  and the public key for it is configured.
- `proof.verificationMethod`, `/api/info` and the OpenAPI text take the `kid`
  from the same list. No other file under `src/`, `scripts/` or `public/` names a
  key; the page at `/guard/` loads the name from `/api/info`.

`MOLTGUARD_SIGNING_KID` chooses the key that signs: `moltguard-key-1` (default)
or `moltguard-key-2`. With any other value MoltGuard does not start. The steps
for a replacement are in `config/key_purposes.json` under
`credential-signature`.

`src/invariants/credential-key-by-kid.test.ts` replaces the key with two real
key pairs and checks each point above.

The scan covers code and the served pages. The examples in `docs/` contain the
name of the current key as text.

## Origin

ops MG-KID-WECHSEL-1223. `verifyJWS()` read one public key and ignored the
`kid`. After a replacement it would have refused every credential signed with
the old key, and new ones would have carried the old name, which stood in ten
files.
