# migrations

SQL that MoltGuard's own code depends on, versioned next to the code that
depends on it.

MoltGuard writes to the shared `moltstack` database rather than owning one, so a
migration here is not applied automatically and there is no runner. Each file
states in its header what it needs and how to apply it.

**Ownership matters more than usual.** Some tables in that database are owned by
the `postgres` role and the application role `moltstack` may not `ALTER` them:

```
moltstack=> ALTER TABLE payment_events ADD COLUMN path TEXT;
ERROR:  must be owner of table payment_events
```

There is no NOPASSWD route to the `postgres` role on the host, so those
migrations are applied by hand:

```
sudo -u postgres psql -d moltstack -f migrations/<file>.sql
```

MoltGuard creates no table itself (`docs/invariants/db-role.md`). Its own tables
are in `2026-09-19_skill_audits.sql`, `2026-12-24_moltguard_tables.sql` and
`2026-12-25_x402_kept_answers.sql`; a new database needs them, in this order,
before the first start, and `2026-12-25_brand_domain_proof.sql` after the tables
of moltrust-api. A new table or column that a
statement uses also needs its line in `ops/account/moltguard_role.sql`.

**Write code that survives an unapplied migration.** `recordPaymentEvent`
attempts the insert with `path` and falls back to the older shape on a `42703`
(undefined_column), because dropping a real payment over a reporting field is
the worse outcome. A migration that has not run yet should cost a degraded
field, never a lost row.

## Applied

| File | Applied | What |
|---|---|---|
| `2026-09-15_payment_events_path.sql` | 2026-09-15 | `payment_events.path` — which rail settled a payment (`transfer` or `eip3009`) |
| `2026-10-16_gate_decisions_invited.sql` | 2026-10-16 | `gate_decisions.invited` — the 402 carried a registration invite (G3) |
