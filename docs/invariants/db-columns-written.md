# Invariant: no database column is read that nobody writes

Since 2026-12-23. Every column that MoltGuard names in a query is filled by some
INSERT or UPDATE: in MoltGuard, or in another service that shares the database.

The test `src/invariants/db-columns-written.test.ts` reads every SQL text in
`src/` and compares the columns it reads (in SELECT, WHERE, JOIN, GROUP BY, ORDER
BY and RETURNING) with the columns some statement in `src/` fills. Columns filled
elsewhere stand in `WRITTEN_ELSEWHERE` with the file that fills them. An entry
that nobody reads any more fails the test.

Before adding an entry, find the statement that fills the column. A migration
that creates the column is not enough. A database default counts where the
default is the value, as for ids and creation times.

`STILL_UNWRITTEN` holds five columns that were found with this check and are
still read. They are plain output fields that answer null or 0. The list may only
get shorter.

## Limits

- `SELECT *` names no columns and is not checked.
- A column name put together at run time is not seen. In
  `src/services/envelope-lookup.ts` this is `skill_hash` or `id`.
- Whether an entry in `WRITTEN_ELSEWHERE` is still true in the other repository is
  not checked here.
- A column read in a statement over several tables passes if one of them has it,
  unless the statement names the table. A column taken out of a `WITH` step
  passes if any table in the statement has it.

## Origin

`GET /vc/aae/evaluate` and `POST /governance/validate-capabilities` read
`authorization_envelope` in `credentials` and `skill_credentials`. Both columns
exist, and no code in MoltGuard or moltrust-api ever filled them. The first route
found no envelope for any credential, the second judged every agent on its score
alone. The test of the second put the envelope into the column itself and was
green.
