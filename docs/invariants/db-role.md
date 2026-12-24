# Invariant: MoltGuard's database role reaches what its statements name

Since 2026-12-24. MoltGuard shares a database with moltrust-api. It has a role of
its own there, `moltguard`, that may do what MoltGuard's statements need.

- `ops/account/moltguard_role.sql` holds the role and all its rights. Where a
  table of the API holds more than MoltGuard asks for (`agents`, `api_keys`), the
  grant names the columns.
- The service creates no table. Its own tables come from
  `migrations/2026-09-19_skill_audits.sql` and
  `migrations/2026-12-24_moltguard_tables.sql`. PostgreSQL checks the right to
  create tables before it looks whether the table exists, so even
  `CREATE TABLE IF NOT EXISTS` on an existing table ends in an error without it.
- The role file refuses to finish if the role could reach a table without a grant
  of its own, for example through a grant to everyone.

A change that adds a statement on a new table or column also needs a line in the
role file, and the file has to be applied again before the deploy. The test
`src/invariants/db-role.test.ts` fails until the line is there: it reads every
statement from the source and asks PostgreSQL 16 whether the role may run it. The
tables of moltrust-api it needs for that are in
`src/invariants/fixtures/shared-schema.sql`.

The test cannot see the server. Which role the running service uses is checked
there every day, by moltrust-api.

To run the database half on your machine, start an empty PostgreSQL 16 that takes
`postgres` without a password on any port except 5432, and set
`MOLTGUARD_TEST_PG`, for example to
`postgresql://postgres@127.0.0.1:5433/postgres`. Without it that half is skipped.

## Origin

ops FIX-MOLTGUARD-KONTO-1223, from the ASVS 5.0 review of 2026-12-21 (V13.2.2).
