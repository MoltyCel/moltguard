# Invariant: MoltGuard writes no agent key

Since 2026-12-24. The column `agents.public_key_hex` holds the key in force of
a DID. It belongs to moltrust-api, which writes it in two places: the insert in
`POST /identity/register-pop` and the update in `POST /identity/rotate-key`.
The rotation also stores the retired key in `agent_key_history`, from which the
DID document lists it as revoked, and raises the event `key_rotated`.

MoltGuard only reads the column. `POST /vc/register-key` answers

- 410 `key_replacement_moved` for a DID with a key on record. The field `use`
  names `POST https://api.moltrust.ch/identity/rotate-key`;
- 403 `first_registration_locked` for a DID without one, as before.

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
