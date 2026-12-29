# Invariant: MoltGuard writes no agent key

Since 2026-12-24. The column `agents.public_key_hex` holds the key in force of
a DID. It belongs to moltrust-api, which writes it in three places: the insert in
`POST /identity/register-pop`, the update in `POST /identity/rotate-key`, and
since 2026-12-25 the first key of a DID in `POST /identity/first-key`.
The rotation also stores the retired key in `agent_key_history`, from which the
DID document lists it as revoked, and raises the event `key_rotated`.

MoltGuard only reads the column. `POST /vc/register-key` answers

- 410 `key_replacement_moved` for a DID with a key on record. The field `use`
  names `POST https://api.moltrust.ch/identity/rotate-key`;
- 403 `first_registration_locked` for a DID without one. The field `use` names
  `POST https://api.moltrust.ch/identity/first-key`.

A refusal for a registered DID always names the call that does what was asked
for. The type `KeyRegistrationRefusal` in `src/services/challenge.ts` requires
`use` for 403 and 410, so the build fails without it.

The OpenAPI document marks the route `deprecated` and names its five refusals,
400, 403, 404, 410 and 422, and no success. A test in
`src/routes/challenge.register-key.test.ts` compares it with the route.

The test `src/invariants/agent-key-one-writer.test.ts` reads every string under
`src/` and every statement under `migrations/`. It fails on a statement that
names `public_key_hex` and writes, and on a write to `agents` whose columns are
filled in at run time. The behaviour of the route is covered by
`src/routes/challenge.register-key.test.ts`.

What it does not see: a statement put together from variables that names neither
the table nor the column, and a write from another repository or by hand.

## Origin

ops FIX-REGISTERKEY-1223, from an external report of 2026-12-23. The route
replaced a key on a signature by the key on record. It wrote no history row and
raised no event, so the retired key was missing from the DID document
afterwards. A second writer that repeats the bookkeeping would have to be kept
in step with the first one, so the route was closed.

ops GUARD-ERSTSCHLUESSEL-HINWEIS-1225 added `use` to the 403 on 2026-12-25.
Until then the answer pointed to an "owner channel" without an address.

ops FIX-OPENAPI-REGISTERKEY-1224: until 2026-12-28 the OpenAPI document promised
200 "Registered" for the closed route.
